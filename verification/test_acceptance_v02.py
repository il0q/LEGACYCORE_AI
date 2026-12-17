from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from legacy_emulator.cobol_interest import compute_cobol_interest
from server import api as api_mod
from verification import differential_test as dt
from verification.engine_v02 import (
    compute_reference_interest,
    evaluate_boundary_suite,
    get_boundary_scenarios,
    verify_z3_rounding_constraints,
)


def _matching_batch(scenarios: list[dict]):
    results = {}
    for sc in scenarios:
        ref = compute_reference_interest(
            sc["balance_cents"], sc["rate_bps"], sc["days"], sc["rounding_mode"]
        )
        results[sc["id"]] = {
            "id": sc["id"], "ok": True, "error": None,
            "interest_cents": ref["interest_cents"],
            "new_balance_cents": ref["new_balance_cents"],
        }
    return results, [], [], []


def _formal_ok() -> dict[str, bool]:
    return {
        "z3_midpoint_domain_nonempty": True,
        "z3_half_even_tie_to_even_even_quotient": True,
        "z3_half_even_tie_to_even_odd_quotient": True,
        "z3_half_up_positive_tie_away_from_zero": True,
        "z3_half_up_negative_tie_away_from_zero": True,
        "z3_i128_and_i64_bounds_respected": True,
        "z3_new_balance_within_i64": True,
    }


def _boundary_ok():
    return {
        "total_boundary_cases": 23,
        "passed_boundary_cases": 23,
        "failed_boundary_cases": 0,
        "batch_integrity_ok": True,
        "integrity_errors": {"duplicate_ids": [], "missing_ids": [], "unexpected_ids": []},
        "failures": [],
    }


def _bind_temp_paths(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(dt, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(dt, "REPORT_PATH", tmp_path / "verification_report.json")
    monkeypatch.setattr(dt, "RUN_STATUS_PATH", tmp_path / "run_status.json")
    monkeypatch.setattr(dt, "LOCK_FILE", tmp_path / ".run.lock")


def test_reference_formula_and_independent_decimal_emulator():
    expected = {"interest_cents": 10_000, "new_balance_cents": 20_000}
    assert compute_reference_interest(10_000, 10_000, 365, "HALF_EVEN") == expected
    assert compute_cobol_interest(10_000, 10_000, 365, "HALF_EVEN") == expected


def test_input_validation_rejects_bool_and_out_of_range():
    with pytest.raises(ValueError, match="balance_cents_must_be_integer"):
        compute_reference_interest(True, 100, 1)
    with pytest.raises(ValueError, match="rate_out_of_range"):
        compute_reference_interest(100, 20_001, 1)
    with pytest.raises(ValueError, match="days_out_of_range"):
        compute_reference_interest(100, 100, 366)


def test_boundary_suite_with_reference_matching_rust_mock():
    result = evaluate_boundary_suite(_matching_batch)
    assert result["total_boundary_cases"] == 23
    assert result["passed_boundary_cases"] == 23
    assert result["failed_boundary_cases"] == 0
    assert result["batch_integrity_ok"] is True


@pytest.mark.skipif(importlib.util.find_spec("z3") is None, reason="z3-solver is not installed")
def test_real_z3_rounding_constraints():
    checks = verify_z3_rounding_constraints()
    assert len(checks) == 7
    assert all(value is True for value in checks.values())


def test_input_scenario_ids_are_strict(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    fake_bin = tmp_path / "fake_rust.exe"
    fake_bin.write_bytes(b"placeholder")
    monkeypatch.setattr(dt, "RUST_BIN", fake_bin)
    valid = {"id": 0, "balance_cents": 100, "rate_bps": 500, "days": 1, "rounding_mode": "HALF_EVEN"}
    for invalid in (-1, "0", True, 1.5):
        item = dict(valid, id=invalid)
        with pytest.raises(ValueError, match="invalid_input_scenario_id"):
            dt.run_rust_batch([item])
    with pytest.raises(ValueError, match="duplicate_input_scenario_id"):
        dt.run_rust_batch([valid, dict(valid)])


def test_rust_batch_parsing_detects_duplicate_missing_unexpected(monkeypatch, tmp_path):
    fake_bin = tmp_path / "fake_rust.exe"
    fake_bin.write_bytes(b"placeholder")
    monkeypatch.setattr(dt, "RUST_BIN", fake_bin)
    scenarios = [
        {"id": 0, "balance_cents": 100, "rate_bps": 500, "days": 1, "rounding_mode": "HALF_EVEN"},
        {"id": 1, "balance_cents": 200, "rate_bps": 600, "days": 2, "rounding_mode": "HALF_UP"},
    ]
    out = [
        {"id": 0, "ok": True, "error": None, "interest_cents": 1, "new_balance_cents": 101},
        {"id": 0, "ok": True, "error": None, "interest_cents": 1, "new_balance_cents": 101},
        {"id": 9, "ok": True, "error": None, "interest_cents": 1, "new_balance_cents": 201},
    ]
    stdout = "\n".join(json.dumps(item) for item in out) + "\n"

    def fake_run(args, **kwargs):
        return subprocess.CompletedProcess(args=args, returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(dt.subprocess, "run", fake_run)
    results, duplicates, missing, unexpected = dt.run_rust_batch(scenarios)
    assert set(results) == {0, 9}
    assert duplicates == [0]
    assert missing == [1]
    assert unexpected == [9]


def test_rust_batch_rejects_bad_json_and_timeout(monkeypatch, tmp_path):
    fake_bin = tmp_path / "fake_rust.exe"
    fake_bin.write_bytes(b"placeholder")
    monkeypatch.setattr(dt, "RUST_BIN", fake_bin)
    sc = [{"id": 0, "balance_cents": 100, "rate_bps": 500, "days": 1, "rounding_mode": "HALF_EVEN"}]

    monkeypatch.setattr(dt.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 0, "{bad\n", ""))
    with pytest.raises(ValueError, match="invalid_rust_json_at_line"):
        dt.run_rust_batch(sc)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 30)
    monkeypatch.setattr(dt.subprocess, "run", timeout)
    with pytest.raises(RuntimeError, match="rust_batch_timeout"):
        dt.run_rust_batch(sc)


def test_ideal_run_and_api_snapshot_approved(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_rust_batch", _matching_batch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    client = TestClient(api_mod.app)
    result = client.post("/run?scenarios_count=20")
    assert result.status_code == 200
    assert result.json()["deployment_gate"] == "APPROVED"
    snap = client.get("/snapshot")
    assert snap.status_code == 200
    data = snap.json()
    assert data["schema_valid"] is True
    assert data["policy_valid"] is True
    assert data["sha256_valid"] is True
    assert data["run_id_valid"] is True
    assert data["report_valid"] is True
    assert data["deployment_gate"] == "APPROVED"
    assert data["gate_reasons"] == []


def test_mismatch_blocks_gate_and_preserves_valid_sha(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)

    def mismatch(scenarios):
        out, d, m, u = _matching_batch(scenarios)
        out[0]["interest_cents"] += 1
        return out, d, m, u

    monkeypatch.setattr(dt, "run_rust_batch", mismatch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    report = dt.run_differential_suite(5)
    assert report["deployment_gate"] == "BLOCKED"
    assert "differential_mismatches_detected" in report["gate_reasons"]
    assert dt.verify_report_sha256(report)


def test_sequence_integrity_failure_blocks_deployment(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)

    def faulty_runner(scenarios):
        results, duplicates, missing, unexpected = _matching_batch(scenarios)
        if len(scenarios) == 5:
            results.pop(4)
            return results, [0], [4], [99]
        return results, duplicates, missing, unexpected

    report = dt.run_differential_suite(5, rust_runner=faulty_runner)
    assert report["deployment_gate"] == "BLOCKED"
    assert "scenario_id_sequence_integrity_failed" in report["gate_reasons"]
    assert report["duplicate_scenario_ids"] == [0]
    assert report["missing_scenario_ids"] == [4]
    assert report["unexpected_scenario_ids"] == [99]


def test_concurrent_thread_run_is_rejected_and_first_thread_joins(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    entered = threading.Event()
    release = threading.Event()
    errors = []

    def slow(scenarios):
        entered.set()
        if not release.wait(5):
            raise TimeoutError("first_run_release_timeout")
        return _matching_batch(scenarios)

    monkeypatch.setattr(dt, "run_rust_batch", slow)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())

    def worker():
        try:
            dt.run_differential_suite(5)
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    try:
        assert entered.wait(5), "first_run_did_not_reach_rust_batch"
        with pytest.raises(dt.RunAlreadyActive):
            dt.run_differential_suite(5)
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    assert errors == []


def test_subprocess_lock_contention_and_recovery_after_kill(monkeypatch, tmp_path):
    if os.name == "nt" and importlib.util.find_spec("portalocker") is None:
        pytest.skip("portalocker is required on Windows")
    _bind_temp_paths(monkeypatch, tmp_path)
    ready = tmp_path / "ready.flag"
    script = tmp_path / "holder.py"
    script.write_text(
        "import sys,time\n"
        f"sys.path.insert(0,{str(ROOT_DIR)!r})\n"
        "from pathlib import Path\n"
        "from verification import differential_test as dt\n"
        f"dt.LOCK_FILE=Path({str(tmp_path / '.run.lock')!r})\n"
        f"dt.RUN_STATUS_PATH=Path({str(tmp_path / 'run_status.json')!r})\n"
        "with dt.acquire_run_lock():\n"
        " dt.set_run_status('RUNNING','child-run')\n"
        f" Path({str(ready)!r}).write_text('LOCKED',encoding='utf-8')\n"
        " time.sleep(60)\n",
        encoding="utf-8",
    )
    proc = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                raise AssertionError(f"child exited early: {out!r} {err!r}")
            if ready.exists():
                try:
                    if ready.read_text(encoding="utf-8").strip() == "LOCKED":
                        break
                except OSError:
                    pass
            time.sleep(0.02)
        else:
            raise AssertionError("child readiness timeout")
        assert dt.is_run_lock_active() is True
        with pytest.raises(dt.RunAlreadyActive):
            with dt.acquire_run_lock():
                pass
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and dt.is_run_lock_active():
        time.sleep(0.05)
    assert dt.is_run_lock_active() is False
    status = dt.get_run_status()
    assert status["state"] == "FAILED"
    assert status["detail"] == "verification_process_terminated_unexpectedly"


def test_policy_failure_marks_status_failed(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_rust_batch", _matching_batch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    monkeypatch.setattr(dt, "validate_report_policy", lambda _report: False)
    with pytest.raises(RuntimeError, match="generated_report_policy_invalid"):
        dt.run_differential_suite(5)
    assert dt.read_raw_run_status()["state"] == "FAILED"


def test_publish_verification_failure_marks_status_failed(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_rust_batch", _matching_batch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    original = dt.verify_report_sha256
    calls = 0

    def fail_second(report):
        nonlocal calls
        calls += 1
        return original(report) if calls == 1 else False

    monkeypatch.setattr(dt, "verify_report_sha256", fail_second)
    with pytest.raises(RuntimeError, match="published_report_verification_failed"):
        dt.run_differential_suite(5)
    assert dt.read_raw_run_status()["state"] == "FAILED"


def test_atomic_write_failure_marks_status_failed(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_rust_batch", _matching_batch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    original = dt._write_json_atomic

    def guarded(target, payload):
        if target == dt.REPORT_PATH:
            raise OSError("simulated_atomic_replace_failure")
        original(target, payload)

    monkeypatch.setattr(dt, "_write_json_atomic", guarded)
    with pytest.raises(OSError, match="simulated_atomic_replace_failure"):
        dt.run_differential_suite(5)
    assert dt.read_raw_run_status()["state"] == "FAILED"
    assert "simulated_atomic_replace_failure" in dt.read_raw_run_status()["detail"]


def test_stale_report_run_id_mismatch_is_blocked(monkeypatch, tmp_path):
    _bind_temp_paths(monkeypatch, tmp_path)
    monkeypatch.setattr(dt, "run_rust_batch", _matching_batch)
    monkeypatch.setattr(dt, "run_formal_checks", _formal_ok)
    monkeypatch.setattr(dt, "evaluate_boundary_suite", lambda _fn: _boundary_ok())
    dt.run_differential_suite(5)
    report_path = dt.REPORT_PATH
    report_obj = json.loads(report_path.read_text(encoding="utf-8"))
    report_obj["run_id"] = "stale_run_id"
    report_obj["report_sha256"] = dt.compute_canonical_sha256(report_obj)
    report_path.write_text(json.dumps(report_obj), encoding="utf-8")
    snap = TestClient(api_mod.app).get("/snapshot")
    assert snap.status_code == 200
    body = snap.json()
    assert body["run_id_valid"] is False
    assert body["sha256_valid"] is True
    assert body["report_valid"] is False
    assert body["deployment_gate"] == "BLOCKED"
    assert "report_run_id_mismatch" in body["gate_reasons"]


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific portalocker dependency check")
def test_missing_portalocker_on_windows_fails_closed(monkeypatch, tmp_path):
    monkeypatch.setattr(dt, "_load_portalocker_module", lambda: (_ for _ in ()).throw(ImportError()))
    with pytest.raises(RuntimeError, match="portalocker_required_on_windows"):
        dt._OSFileLock(tmp_path / ".lock")


def test_real_rust_binary_integration_when_built():
    if not dt.RUST_BIN.is_file():
        pytest.skip(f"Rust release binary not built: {dt.RUST_BIN}")
    scenarios = [
        {"id": 0, "balance_cents": 100_000, "rate_bps": 525, "days": 30, "rounding_mode": "HALF_EVEN"},
        {"id": 1, "balance_cents": -100, "rate_bps": 18_250, "days": 1, "rounding_mode": "HALF_UP"},
    ]
    rust_map, duplicates, missing, unexpected = dt.run_rust_batch(scenarios)
    assert duplicates == [] and missing == [] and unexpected == []
    for scenario in scenarios:
        result = rust_map[scenario["id"]]
        reference = compute_reference_interest(
            scenario["balance_cents"], scenario["rate_bps"], scenario["days"], scenario["rounding_mode"]
        )
        assert result["ok"] is True
        assert {"interest_cents": result["interest_cents"], "new_balance_cents": result["new_balance_cents"]} == reference
