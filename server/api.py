
from __future__ import annotations

import json
import os

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from verification import differential_test as dt

app = FastAPI(
    title="LEGACYCORE AI Local Verification API",
    version="0.2.0",
    description="Local-only differential verification service.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "https://curly-train-r4p79qg7q4p93xq9j-5173.app.github.dev",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


def _load_report() -> dict | None:
    try:
        with dt.REPORT_PATH.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else None
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError):
        raise HTTPException(
            status_code=500,
            detail="verification_report_unreadable",
        )


def _snapshot() -> dict:
    status = dt.get_run_status()

    if status.get("state") == "RUNNING":
        raise HTTPException(
            status_code=409,
            detail="verification_run_active",
        )

    if status.get("state") == "FAILED":
        raise HTTPException(
            status_code=409,
            detail=status.get("detail") or "last_verification_failed",
        )

    report = _load_report()

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="verification_report_not_found",
        )

    schema_valid = dt.validate_report_structure(report)
    policy_valid = dt.validate_report_policy(report)
    sha256_valid = dt.verify_report_sha256(report)

    run_id_valid = (
        status.get("state") == "COMPLETED"
        and status.get("run_id") == report.get("run_id")
    )

    reasons = (
        list(report.get("gate_reasons", []))
        if isinstance(report.get("gate_reasons"), list)
        else []
    )

    if not schema_valid:
        reasons.append("report_schema_invalid")

    if not policy_valid:
        reasons.append("report_policy_invalid")

    if not sha256_valid:
        reasons.append("report_sha256_invalid")

    if not run_id_valid:
        reasons.append("report_run_id_mismatch")

    report_valid = (
        schema_valid
        and policy_valid
        and sha256_valid
        and run_id_valid
    )

    decision = report.get("deployment_gate") if report_valid else "BLOCKED"

    if decision not in ("APPROVED", "BLOCKED"):
        decision = "BLOCKED"
        reasons.append("invalid_deployment_gate")

    return {
        "status": status,
        "schema_valid": schema_valid,
        "policy_valid": policy_valid,
        "sha256_valid": sha256_valid,
        "run_id_valid": run_id_valid,
        "report_valid": report_valid,
        "deployment_gate": decision,
        "gate_reasons": sorted(set(reasons)),
        "report": report,
    }


@app.get("/health")
def health() -> dict:
    try:
        if os.name == "nt":
            dt._load_portalocker_module()

        status = dt.get_run_status()
        lock_backend_ready = True

    except (RuntimeError, ImportError):
        status = dt.read_raw_run_status()
        lock_backend_ready = False

    return {
        "status": "ok" if lock_backend_ready else "degraded",
        "service": "legacycore-local-api",
        "rust_binary_ready": dt.RUST_BIN.is_file(),
        "report_exists": dt.REPORT_PATH.is_file(),
        "is_running": status.get("state") == "RUNNING",
        "run_state": status.get("state"),
        "lock_backend_ready": lock_backend_ready,
    }


@app.post("/run")
def run(
    scenarios_count: int = Query(
        default=10_000,
        ge=1,
        le=dt.MAX_SCENARIOS,
    ),
) -> dict:
    try:
        report = dt.run_differential_suite(scenarios_count)

    except dt.RunAlreadyActive:
        raise HTTPException(
            status_code=409,
            detail="verification_run_already_active",
        )

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"verification_failed:{exc}",
        )

    return {
        "run_id": report["run_id"],
        "deployment_gate": report["deployment_gate"],
        "gate_reasons": report["gate_reasons"],
        "report_sha256": report["report_sha256"],
    }


@app.get("/snapshot")
def snapshot() -> dict:
    return _snapshot()


@app.get("/report")
def report() -> dict:
    snapshot_obj = _snapshot()

    return {
        "sha256_valid": snapshot_obj["sha256_valid"],
        "report": snapshot_obj["report"],
    }


@app.get("/gate")
def gate() -> dict:
    snapshot_obj = _snapshot()

    return {
        "sha256_valid": snapshot_obj["sha256_valid"],
        "deployment_gate": snapshot_obj["deployment_gate"],
        "gate_reasons": snapshot_obj["gate_reasons"],
        "report_sha256": snapshot_obj["report"].get("report_sha256"),
    }


@app.get("/mismatches")
def mismatches() -> dict:
    snapshot_obj = _snapshot()
    report_obj = snapshot_obj["report"]

    return {
        "sha256_valid": snapshot_obj["sha256_valid"],
        "mismatches_count": report_obj.get("mismatches_count", 0),
        "sample_mismatches": report_obj.get("sample_mismatches", []),
    }
