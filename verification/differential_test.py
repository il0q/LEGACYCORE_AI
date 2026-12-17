"""Fail-closed differential runner, report publisher, and cross-process lock."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from legacy_emulator.cobol_interest import compute_cobol_interest
from verification.engine_v02 import (
    DENOMINATOR,
    MAX_ABS_BALANCE_CENTS,
    MAX_DAYS,
    MAX_RATE_BPS,
    compute_reference_interest,
    evaluate_boundary_suite,
    get_boundary_scenarios,
    run_formal_checks,
    validate_scenario,
)

SCHEMA_VERSION = "legacycore.verification-report.v2"
POLICY_VERSION = "legacycore.fail-closed.v2"
MAX_SCENARIOS = 100_000
RUST_BASENAME = "modern_rust"
RUST_BIN = ROOT_DIR / "modern_rust" / "target" / "release" / (RUST_BASENAME + (".exe" if os.name == "nt" else ""))
REPORTS_DIR = ROOT_DIR / "reports"
REPORT_PATH = REPORTS_DIR / "verification_report.json"
RUN_STATUS_PATH = REPORTS_DIR / "run_status.json"
LOCK_FILE = REPORTS_DIR / ".run.lock"

_UNIX_CONTENTION_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}


class RunAlreadyActive(RuntimeError):
    """Raised when another process already owns the verification lock."""


def _load_portalocker_module():
    import portalocker  # type: ignore
    return portalocker


class _OSFileLock:
    """Exclusive non-blocking lock; a fresh file handle is used per instance."""
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._fh = None
        self._portalocker = None
        try:
            self._portalocker = _load_portalocker_module()
        except ImportError as exc:
            if os.name == "nt":
                raise RuntimeError("portalocker_required_on_windows") from exc
        self._acquired = False

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a+b")
        if self._portalocker is not None:
            try:
                self._fh.seek(0)
                self._portalocker.lock(
                    self._fh,
                    self._portalocker.LOCK_EX | self._portalocker.LOCK_NB,
                )
            except Exception as exc:
                self._close_handle()
                already_locked = getattr(getattr(self._portalocker, "exceptions", None), "AlreadyLocked", ())
                lock_exception = getattr(getattr(self._portalocker, "exceptions", None), "LockException", ())
                if already_locked and isinstance(exc, already_locked):
                    raise RunAlreadyActive("verification_run_already_active") from exc
                if lock_exception and isinstance(exc, lock_exception):
                    raise OSError("portalocker_backend_error") from exc
                raise
        else:
            if os.name == "nt":
                self._close_handle()
                raise RuntimeError("portalocker_required_on_windows")
            import fcntl
            try:
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                self._close_handle()
                if exc.errno in _UNIX_CONTENTION_ERRNOS:
                    raise RunAlreadyActive("verification_run_already_active") from exc
                raise
        self._acquired = True

    def release(self) -> None:
        if not self._fh:
            return
        try:
            if self._acquired:
                if self._portalocker is not None:
                    self._portalocker.unlock(self._fh)
                else:
                    import fcntl
                    fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        finally:
            self._acquired = False
            self._close_handle()

    def _close_handle(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.release()
        return False


@contextlib.contextmanager
def acquire_run_lock() -> Iterator[_OSFileLock]:
    lock = _OSFileLock(LOCK_FILE)
    lock.acquire()
    try:
        yield lock
    finally:
        lock.release()


def is_run_lock_active() -> bool:
    try:
        with _OSFileLock(LOCK_FILE):
            return False
    except RunAlreadyActive:
        return True


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _write_json_atomic(target: Path, payload: dict) -> None:
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def read_raw_run_status() -> dict:
    try:
        with RUN_STATUS_PATH.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
        return value if isinstance(value, dict) else {"state": "UNKNOWN", "detail": "invalid_status_shape"}
    except FileNotFoundError:
        return {"state": "IDLE", "run_id": None, "detail": None}
    except (OSError, json.JSONDecodeError):
        return {"state": "UNKNOWN", "run_id": None, "detail": "run_status_unreadable"}


def set_run_status(state: str, run_id: str | None, detail: str | None = None) -> dict:
    value = {"state": state, "run_id": run_id, "detail": detail, "updated_at": _utc_now()}
    _write_json_atomic(RUN_STATUS_PATH, value)
    return value


def get_run_status(recover_stale: bool = True) -> dict:
    status = read_raw_run_status()
    if not recover_stale or status.get("state") != "RUNNING":
        return status

    # Acquire the lock before recovering stale state. A simple probe followed by
    # a status write has a TOCTOU race with a new run starting between the two.
    recovery_lock = _OSFileLock(LOCK_FILE)
    try:
        recovery_lock.acquire()
    except RunAlreadyActive:
        return status
    except (OSError, RuntimeError):
        return {**status, "state": "UNKNOWN", "detail": "lock_backend_unavailable"}

    try:
        latest = read_raw_run_status()
        if latest.get("state") == "RUNNING" and latest.get("run_id") == status.get("run_id"):
            return set_run_status(
                "FAILED", latest.get("run_id"), "verification_process_terminated_unexpectedly"
            )
        return latest
    finally:
        recovery_lock.release()


def compute_canonical_sha256(report_obj: dict) -> str:
    temp = dict(report_obj)
    temp["report_sha256"] = None
    canonical = json.dumps(
        temp, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_report_sha256(report_obj: dict) -> bool:
    stored = report_obj.get("report_sha256")
    if not isinstance(stored, str) or len(stored) != 64:
        return False
    try:
        int(stored, 16)
    except ValueError:
        return False
    return compute_canonical_sha256(report_obj) == stored


def validate_report_structure(report: dict) -> bool:
    if not isinstance(report, dict):
        return False
    required = {
        "schema_version", "policy_version", "run_id", "created_at", "total_scenarios",
        "evaluated_count", "mismatches_count", "unverified_count", "rust_errors_count",
        "duplicate_scenario_ids", "missing_scenario_ids", "unexpected_scenario_ids",
        "formal_checks", "boundary_tests", "policy", "deployment_gate", "gate_reasons", "report_sha256",
    }
    if not required.issubset(report):
        return False
    if report.get("schema_version") != SCHEMA_VERSION or report.get("policy_version") != POLICY_VERSION:
        return False
    if not isinstance(report.get("run_id"), str) or not report["run_id"]:
        return False
    for key in ("total_scenarios", "evaluated_count", "mismatches_count", "unverified_count", "rust_errors_count"):
        if type(report.get(key)) is not int or report[key] < 0:
            return False
    for key in ("duplicate_scenario_ids", "missing_scenario_ids", "unexpected_scenario_ids"):
        values = report.get(key)
        if not isinstance(values, list) or any(type(value) is not int or value < 0 for value in values):
            return False
        if values != sorted(set(values)):
            return False
    reasons = report.get("gate_reasons")
    if not isinstance(reasons, list) or any(not isinstance(value, str) or not value for value in reasons):
        return False
    if not isinstance(report.get("created_at"), str) or not report["created_at"]:
        return False
    if report["total_scenarios"] < 1 or report["evaluated_count"] > report["total_scenarios"]:
        return False
    if report["mismatches_count"] > report["evaluated_count"]:
        return False
    if report["evaluated_count"] + report["unverified_count"] > report["total_scenarios"]:
        return False
    if not isinstance(report.get("formal_checks"), dict) or not report["formal_checks"]:
        return False
    policy = report.get("policy")
    if not isinstance(policy, dict):
        return False
    if policy.get("formula_denominator") != DENOMINATOR or policy.get("max_rate_bps") != MAX_RATE_BPS:
        return False
    if policy.get("max_days") != MAX_DAYS or policy.get("max_abs_balance_cents") != MAX_ABS_BALANCE_CENTS:
        return False
    if policy.get("rounding_modes") != ["HALF_EVEN", "HALF_UP"]:
        return False
    if not all(type(value) is bool for value in report["formal_checks"].values()):
        return False
    boundary = report.get("boundary_tests")
    if not isinstance(boundary, dict):
        return False
    for key in ("total_boundary_cases", "passed_boundary_cases", "failed_boundary_cases"):
        if type(boundary.get(key)) is not int or boundary[key] < 0:
            return False
    if type(boundary.get("batch_integrity_ok")) is not bool:
        return False
    if boundary["passed_boundary_cases"] + boundary["failed_boundary_cases"] != boundary["total_boundary_cases"]:
        return False
    integrity = boundary.get("integrity_errors")
    if not isinstance(integrity, dict):
        return False
    for key in ("duplicate_ids", "missing_ids", "unexpected_ids"):
        values = integrity.get(key)
        if not isinstance(values, list) or any(type(value) is not int or value < 0 for value in values):
            return False
    if not isinstance(boundary.get("failures"), list):
        return False
    if report.get("deployment_gate") not in ("APPROVED", "BLOCKED"):
        return False
    return True


def validate_report_policy(report: dict) -> bool:
    if not validate_report_structure(report):
        return False
    boundary = report["boundary_tests"]
    formal_ok = all(report["formal_checks"].values())
    clean = (
        report["evaluated_count"] == report["total_scenarios"]
        and report["unverified_count"] == 0
        and report["mismatches_count"] == 0
        and report["rust_errors_count"] == 0
        and not report["duplicate_scenario_ids"]
        and not report["missing_scenario_ids"]
        and not report["unexpected_scenario_ids"]
        and formal_ok
        and boundary["total_boundary_cases"] == 23
        and boundary["passed_boundary_cases"] == 23
        and boundary["failed_boundary_cases"] == 0
        and boundary["batch_integrity_ok"] is True
        and not boundary.get("failures")
        and not any((boundary.get("integrity_errors") or {}).values())
    )
    expected_gate = "APPROVED" if clean else "BLOCKED"
    expected_reasons = set(report.get("gate_reasons", []))
    if report["deployment_gate"] != expected_gate:
        return False
    if clean and expected_reasons:
        return False
    if not clean and not expected_reasons:
        return False
    return True


def generate_scenarios(n: int = 10_000, seed: int = 42) -> list[dict]:
    if type(n) is not int or not 1 <= n <= MAX_SCENARIOS:
        raise ValueError(f"scenarios_count_out_of_range:1..{MAX_SCENARIOS}")
    rng = random.Random(seed)
    base = get_boundary_scenarios()
    scenarios = [dict(item) for item in base[:n]]
    while len(scenarios) < n:
        sid = len(scenarios)
        scenarios.append({
            "id": sid,
            "balance_cents": rng.randint(-MAX_ABS_BALANCE_CENTS, MAX_ABS_BALANCE_CENTS),
            "rate_bps": rng.randint(0, MAX_RATE_BPS),
            "days": rng.randint(0, MAX_DAYS),
            "rounding_mode": rng.choice(("HALF_EVEN", "HALF_UP")),
        })
    # Re-number the boundary prefix and generated cases into one contiguous ID sequence.
    for sid, scenario in enumerate(scenarios):
        scenario["id"] = sid
    return scenarios


def _validate_input_scenarios(scenarios: list[dict]) -> list[int]:
    if not isinstance(scenarios, list):
        raise ValueError("scenarios_must_be_list")
    if not scenarios:
        raise ValueError("scenarios_must_not_be_empty")
    ids: list[int] = []
    seen: set[int] = set()
    for item in scenarios:
        if not isinstance(item, dict):
            raise ValueError("scenario_must_be_object")
        sid = item.get("id")
        if type(sid) is not int or sid < 0 or sid > (2**63 - 1):
            raise ValueError("invalid_input_scenario_id")
        if sid in seen:
            raise ValueError("duplicate_input_scenario_id")
        seen.add(sid)
        ids.append(sid)
        validate_scenario(
            item.get("balance_cents"), item.get("rate_bps"), item.get("days"), item.get("rounding_mode")
        )
    return ids


def run_rust_batch(scenarios: list[dict]) -> tuple[dict[int, dict], list[int], list[int], list[int]]:
    expected_ids = _validate_input_scenarios(scenarios)
    if not RUST_BIN.is_file():
        raise FileNotFoundError(f"Rust binary not found at: {RUST_BIN}")
    payload = "".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n" for item in scenarios)
    try:
        proc = subprocess.run(
            [str(RUST_BIN)], input=payload, text=True, capture_output=True,
            check=False, timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("rust_batch_timeout") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"rust_batch_failed:{proc.returncode}:{(proc.stderr or '').strip()[:2000]}")

    expected_set = set(expected_ids)
    results: dict[int, dict] = {}
    duplicates: list[int] = []
    unexpected: list[int] = []
    for line_number, raw_line in enumerate((proc.stdout or "").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid_rust_json_at_line:{line_number}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"invalid_rust_result_shape_at_line:{line_number}")
        sid = item.get("id")
        if type(sid) is not int or sid < 0:
            raise ValueError(f"invalid_rust_result_id_at_line:{line_number}")
        if type(item.get("ok")) is not bool:
            raise ValueError(f"invalid_rust_result_ok_at_line:{line_number}")
        if "error" not in item:
            raise ValueError(f"missing_rust_result_error_field_at_line:{line_number}")
        if item["ok"]:
            if item.get("error") is not None:
                raise ValueError(f"invalid_rust_success_error_field_at_line:{line_number}")
            for key in ("interest_cents", "new_balance_cents"):
                if type(item.get(key)) is not int:
                    raise ValueError(f"invalid_rust_result_{key}_at_line:{line_number}")
        elif not isinstance(item.get("error"), str) or not item["error"]:
            raise ValueError(f"invalid_rust_error_payload_at_line:{line_number}")
        if sid not in expected_set:
            unexpected.append(sid)
        if sid in results:
            duplicates.append(sid)
        else:
            results[sid] = item

    missing = sorted(expected_set - set(results))
    return results, sorted(set(duplicates)), missing, sorted(set(unexpected))


def _pair(result: dict) -> dict[str, int]:
    return {"interest_cents": result["interest_cents"], "new_balance_cents": result["new_balance_cents"]}


def _run_formal_and_boundary(rust_fn) -> tuple[dict, dict]:
    formal = run_formal_checks()
    boundary = evaluate_boundary_suite(rust_fn)
    return formal, boundary


def run_differential_suite(n: int = 10_000, *, rust_runner=None) -> dict:
    if type(n) is not int or not 1 <= n <= MAX_SCENARIOS:
        raise ValueError(f"scenarios_count_out_of_range:1..{MAX_SCENARIOS}")
    runner = rust_runner or run_rust_batch
    run_id = str(uuid.uuid4())
    with acquire_run_lock():
        set_run_status("RUNNING", run_id)
        try:
            scenarios = generate_scenarios(n)
            rust_map, duplicate_ids, missing_ids, unexpected_ids = runner(scenarios)
            mismatches: list[dict] = []
            rust_errors: list[dict] = []
            unverified_count = 0
            evaluated_count = 0
            for sc in scenarios:
                sid = sc["id"]
                try:
                    reference = compute_reference_interest(
                        sc["balance_cents"], sc["rate_bps"], sc["days"], sc["rounding_mode"]
                    )
                    cobol = compute_cobol_interest(
                        sc["balance_cents"], sc["rate_bps"], sc["days"], sc["rounding_mode"]
                    )
                except Exception as exc:
                    unverified_count += 1
                    rust_errors.append({"scenario_id": sid, "error": f"python_reference_error:{exc}"})
                    continue
                rust = rust_map.get(sid)
                if rust is None:
                    unverified_count += 1
                    continue
                if rust.get("ok") is not True:
                    rust_errors.append({"scenario_id": sid, "input": sc, "error": rust.get("error")})
                    continue
                evaluated_count += 1
                rust_pair = _pair(rust)
                if not (reference == cobol == rust_pair):
                    mismatches.append({
                        "scenario_id": sid,
                        "input": sc,
                        "reference": reference,
                        "cobol": cobol,
                        "rust": rust_pair,
                    })

            formal, boundary = _run_formal_and_boundary(runner)
            reasons: list[str] = []
            if mismatches:
                reasons.append("differential_mismatches_detected")
            if rust_errors:
                reasons.append("rust_or_reference_execution_errors")
            if unverified_count:
                reasons.append("unverified_scenarios_present")
            if duplicate_ids or missing_ids or unexpected_ids:
                reasons.append("scenario_id_sequence_integrity_failed")
            if not formal or not all(formal.values()):
                reasons.append("formal_checks_failed")
            if not boundary.get("batch_integrity_ok"):
                reasons.append("boundary_batch_integrity_failed")
            if boundary.get("failed_boundary_cases") != boundary.get("total_boundary_cases") - boundary.get("passed_boundary_cases"):
                reasons.append("boundary_counts_inconsistent")
            if boundary.get("failed_boundary_cases") != 0:
                reasons.append("boundary_cases_failed")
            if boundary.get("total_boundary_cases") != 23:
                reasons.append("boundary_case_count_unexpected")

            report = {
                "schema_version": SCHEMA_VERSION,
                "policy_version": POLICY_VERSION,
                "run_id": run_id,
                "created_at": _utc_now(),
                "policy": {
                    "formula_denominator": DENOMINATOR,
                    "max_rate_bps": MAX_RATE_BPS,
                    "max_days": MAX_DAYS,
                    "max_abs_balance_cents": MAX_ABS_BALANCE_CENTS,
                    "rounding_modes": ["HALF_EVEN", "HALF_UP"],
                    "reference": "Python Decimal precision 80",
                    "cobol_model": "Python Decimal emulator; not native COBOL",
                    "rust_intermediate": "i128",
                },
                "total_scenarios": len(scenarios),
                "evaluated_count": evaluated_count,
                "mismatches_count": len(mismatches),
                "unverified_count": unverified_count,
                "rust_errors_count": len(rust_errors),
                "duplicate_scenario_ids": duplicate_ids,
                "missing_scenario_ids": missing_ids,
                "unexpected_scenario_ids": unexpected_ids,
                "formal_checks": formal,
                "boundary_tests": boundary,
                "deployment_gate": "BLOCKED" if reasons else "APPROVED",
                "gate_reasons": reasons,
                "sample_mismatches": mismatches[:25],
                "sample_rust_errors": rust_errors[:25],
                "report_sha256": None,
            }
            if not validate_report_structure(report) or not validate_report_policy(report):
                raise RuntimeError("generated_report_policy_invalid")
            report["report_sha256"] = compute_canonical_sha256(report)
            if not verify_report_sha256(report):
                raise RuntimeError("generated_report_sha256_invalid")
            _write_json_atomic(REPORT_PATH, report)
            with REPORT_PATH.open("r", encoding="utf-8") as handle:
                published = json.load(handle)
            if (
                not validate_report_structure(published)
                or not validate_report_policy(published)
                or not verify_report_sha256(published)
                or published.get("run_id") != run_id
            ):
                raise RuntimeError("published_report_verification_failed")
            set_run_status("COMPLETED", run_id, None)
            return published
        except Exception as exc:
            try:
                set_run_status("FAILED", run_id, str(exc)[:2000])
            except Exception:
                pass
            raise


def main() -> int:
    try:
        report = run_differential_suite(10_000)
    except Exception as exc:
        print(f"VERIFICATION_FAILED: {exc}", file=sys.stderr)
        return 1
    print(
        "Evaluated: {}/{} | Mismatches: {} | RustErrors: {} | Unverified: {} | "
        "Boundary: {}/{} | Gate: {}".format(
            report["evaluated_count"], report["total_scenarios"],
            report["mismatches_count"], report["rust_errors_count"],
            report["unverified_count"], report["boundary_tests"]["passed_boundary_cases"],
            report["boundary_tests"]["total_boundary_cases"], report["deployment_gate"],
        )
    )
    print(f"Report: {REPORT_PATH}")
    return 0 if report["deployment_gate"] == "APPROVED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
