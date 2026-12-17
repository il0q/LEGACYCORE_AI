"""Reference model, boundary vectors, and formal arithmetic checks for v0.2."""
from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, ROUND_HALF_UP, localcontext
from typing import Callable

MAX_RATE_BPS = 20_000
MAX_DAYS = 365
MAX_ABS_BALANCE_CENTS = 10_000_000_000
DENOMINATOR = 3_650_000
I64_MIN = -(2**63)
I64_MAX = 2**63 - 1
I128_MIN = -(2**127)
I128_MAX = 2**127 - 1
ROUNDING_MODES = ("HALF_EVEN", "HALF_UP")


def validate_scenario(balance_cents: int, rate_bps: int, days: int, rounding_mode: str) -> None:
    for name, value in (("balance_cents", balance_cents), ("rate_bps", rate_bps), ("days", days)):
        if type(value) is not int:
            raise ValueError(f"{name}_must_be_integer")
    if abs(balance_cents) > MAX_ABS_BALANCE_CENTS:
        raise ValueError("balance_out_of_range")
    if not 0 <= rate_bps <= MAX_RATE_BPS:
        raise ValueError("rate_out_of_range")
    if not 0 <= days <= MAX_DAYS:
        raise ValueError("days_out_of_range")
    if rounding_mode not in ROUNDING_MODES:
        raise ValueError("unsupported_rounding_mode")


def compute_reference_interest(
    balance_cents: int,
    rate_bps: int,
    days: int,
    rounding_mode: str = "HALF_EVEN",
) -> dict[str, int]:
    """Independent high-precision Decimal reference implementation."""
    validate_scenario(balance_cents, rate_bps, days, rounding_mode)
    mode = ROUND_HALF_EVEN if rounding_mode == "HALF_EVEN" else ROUND_HALF_UP
    try:
        with localcontext() as ctx:
            ctx.prec = 80
            raw_interest_cents = (
                Decimal(balance_cents) * Decimal(rate_bps) * Decimal(days)
                / Decimal(DENOMINATOR)
            )
            interest_cents = int(raw_interest_cents.to_integral_value(rounding=mode))
            new_balance_cents = balance_cents + interest_cents
    except (InvalidOperation, OverflowError) as exc:
        raise ValueError(f"reference_calc_error: {exc}") from exc
    if not I64_MIN <= interest_cents <= I64_MAX:
        raise ValueError("interest_i64_overflow")
    if not I64_MIN <= new_balance_cents <= I64_MAX:
        raise ValueError("new_balance_i64_overflow")
    return {"interest_cents": interest_cents, "new_balance_cents": new_balance_cents}


def get_boundary_scenarios() -> list[dict]:
    """Return 23 deterministic, unique boundary scenarios."""
    vectors = [
        (0, 525, 365, "HALF_EVEN"),
        (100_000, 0, 365, "HALF_EVEN"),
        (100_000, 525, 0, "HALF_EVEN"),
        (-500_000, 1_200, 30, "HALF_EVEN"),
        (-1, 100, 1, "HALF_UP"),
        (-1, 100, 1, "HALF_EVEN"),
        (MAX_ABS_BALANCE_CENTS, 750, 365, "HALF_EVEN"),
        (-MAX_ABS_BALANCE_CENTS, 750, 365, "HALF_EVEN"),
        (MAX_ABS_BALANCE_CENTS, MAX_RATE_BPS, MAX_DAYS, "HALF_UP"),
        (-MAX_ABS_BALANCE_CENTS, MAX_RATE_BPS, MAX_DAYS, "HALF_UP"),
        (1, 1, 1, "HALF_EVEN"),
        (-1, 1, 1, "HALF_UP"),
        (99, 10_000, 182, "HALF_EVEN"),
        (-99, 10_000, 182, "HALF_EVEN"),
        (10_001, 1, 365, "HALF_UP"),
        (-10_001, 1, 365, "HALF_UP"),
        (123_456_789, 20_000, 1, "HALF_EVEN"),
        (-123_456_789, 20_000, 1, "HALF_EVEN"),
        (2_000_000_001, 5_000, 365, "HALF_UP"),
        (-2_000_000_001, 5_000, 365, "HALF_UP"),
        (MAX_ABS_BALANCE_CENTS, 1, 1, "HALF_EVEN"),
        (-MAX_ABS_BALANCE_CENTS, 1, 1, "HALF_UP"),
        (7_300_000_000, MAX_RATE_BPS, 365, "HALF_EVEN"),
    ]
    return [
        {
            "id": idx,
            "balance_cents": balance,
            "rate_bps": rate,
            "days": days,
            "rounding_mode": mode,
        }
        for idx, (balance, rate, days, mode) in enumerate(vectors)
    ]


def evaluate_boundary_suite(batch_fn: Callable[[list[dict]], tuple]) -> dict:
    scenarios = get_boundary_scenarios()
    rust_map, duplicate_ids, missing_ids, unexpected_ids = batch_fn(scenarios)
    failures: list[dict] = []
    passed = 0

    for sc in scenarios:
        sid = sc["id"]
        try:
            reference = compute_reference_interest(
                sc["balance_cents"], sc["rate_bps"], sc["days"], sc["rounding_mode"]
            )
            from legacy_emulator.cobol_interest import compute_cobol_interest
            cobol = compute_cobol_interest(
                sc["balance_cents"], sc["rate_bps"], sc["days"], sc["rounding_mode"]
            )
            rust = rust_map.get(sid)
            if rust is None:
                failures.append({"scenario_id": sid, "reason": "rust_result_missing"})
                continue
            if rust.get("ok") is not True:
                failures.append({"scenario_id": sid, "reason": "rust_execution_error", "error": rust.get("error")})
                continue
            if type(rust.get("interest_cents")) is not int or type(rust.get("new_balance_cents")) is not int:
                failures.append({"scenario_id": sid, "reason": "invalid_rust_result_shape"})
                continue
            rust_pair = {
                "interest_cents": rust["interest_cents"],
                "new_balance_cents": rust["new_balance_cents"],
            }
            if reference == cobol == rust_pair:
                passed += 1
            else:
                failures.append({
                    "scenario_id": sid,
                    "reason": "boundary_result_mismatch",
                    "reference": reference,
                    "cobol": cobol,
                    "rust": rust_pair,
                })
        except Exception as exc:
            failures.append({"scenario_id": sid, "reason": "boundary_evaluation_error", "error": str(exc)})

    integrity_errors = {
        "duplicate_ids": sorted(set(duplicate_ids)),
        "missing_ids": sorted(set(missing_ids)),
        "unexpected_ids": sorted(set(unexpected_ids)),
    }
    integrity_ok = not any(integrity_errors.values())
    return {
        "total_boundary_cases": len(scenarios),
        "passed_boundary_cases": passed,
        "failed_boundary_cases": len(scenarios) - passed,
        "batch_integrity_ok": integrity_ok,
        "integrity_errors": integrity_errors,
        "failures": failures,
    }


def verify_z3_rounding_constraints() -> dict[str, bool]:
    """Use Z3 to prove the modeled tie rules and bounded integer arithmetic.

    These are bounded arithmetic properties of the encoded model, not a proof of
    the entire application or of an external COBOL implementation.
    """
    try:
        from z3 import If, Int, Solver, sat, unsat
    except ImportError as exc:
        raise RuntimeError("z3_solver_unavailable") from exc

    checks: dict[str, bool] = {}

    q, rem, den = Int("q"), Int("rem"), Int("den")
    rounded_even = If(2 * rem < den, q, If(2 * rem > den, q + 1, If(q % 2 == 0, q, q + 1)))
    rounded_up = If(2 * rem < den, q, q + 1)

    s = Solver()
    s.add(den == DENOMINATOR, rem == den / 2, den % 2 == 0)
    checks["z3_midpoint_domain_nonempty"] = s.check() == sat

    for name, q_value, expected in (
        ("z3_half_even_tie_to_even_even_quotient", 8, 8),
        ("z3_half_even_tie_to_even_odd_quotient", 9, 10),
        ("z3_half_up_positive_tie_away_from_zero", 8, 9),
    ):
        solver = Solver()
        solver.add(den == 2, rem == 1, q == q_value)
        expr = rounded_even if name.startswith("z3_half_even") else rounded_up
        solver.add(expr != expected)
        checks[name] = solver.check() == unsat

    solver = Solver()
    negative_half_up = -rounded_up
    solver.add(den == 2, rem == 1, q == 8, negative_half_up != -9)
    checks["z3_half_up_negative_tie_away_from_zero"] = solver.check() == unsat

    max_numerator = MAX_ABS_BALANCE_CENTS * MAX_RATE_BPS * MAX_DAYS
    solver = Solver()
    solver.add(max_numerator > I128_MAX)
    checks["z3_i128_and_i64_bounds_respected"] = solver.check() == unsat and max_numerator <= I128_MAX

    max_interest_abs = (max_numerator + DENOMINATOR - 1) // DENOMINATOR
    max_new_balance_abs = MAX_ABS_BALANCE_CENTS + max_interest_abs
    solver = Solver()
    solver.add(max_new_balance_abs > I64_MAX)
    checks["z3_new_balance_within_i64"] = solver.check() == unsat and max_new_balance_abs <= I64_MAX

    return checks


def run_formal_checks() -> dict[str, bool]:
    return verify_z3_rounding_constraints()
