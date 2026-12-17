"""Independent Decimal-based emulator for the legacy interest calculation.

This is a Python emulator, not a COBOL compiler or an execution of native COBOL.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN, ROUND_HALF_UP, localcontext

MAX_RATE_BPS = 20_000
MAX_DAYS = 365
MAX_ABS_BALANCE_CENTS = 10_000_000_000
I64_MIN = -(2**63)
I64_MAX = 2**63 - 1


def _validate_inputs(balance_cents: int, rate_bps: int, days: int, rounding_mode: str) -> None:
    for name, value in (("balance_cents", balance_cents), ("rate_bps", rate_bps), ("days", days)):
        if type(value) is not int:
            raise ValueError(f"{name}_must_be_integer")
    if abs(balance_cents) > MAX_ABS_BALANCE_CENTS:
        raise ValueError("balance_out_of_range")
    if not 0 <= rate_bps <= MAX_RATE_BPS:
        raise ValueError("rate_out_of_range")
    if not 0 <= days <= MAX_DAYS:
        raise ValueError("days_out_of_range")
    if rounding_mode not in ("HALF_EVEN", "HALF_UP"):
        raise ValueError("unsupported_rounding_mode")


def compute_cobol_interest(
    balance_cents: int,
    rate_bps: int,
    days: int,
    rounding_mode: str = "HALF_EVEN",
) -> dict[str, int]:
    """Emulate a cents-based legacy program using decimal currency arithmetic."""
    _validate_inputs(balance_cents, rate_bps, days, rounding_mode)
    mode = ROUND_HALF_EVEN if rounding_mode == "HALF_EVEN" else ROUND_HALF_UP
    try:
        with localcontext() as ctx:
            ctx.prec = 80
            balance = Decimal(balance_cents) / Decimal(100)
            annual_rate = Decimal(rate_bps) / Decimal(10_000)
            raw_interest = (balance * annual_rate * Decimal(days)) / Decimal(365)
            rounded_interest = raw_interest.quantize(Decimal("0.01"), rounding=mode)
            new_balance = (balance + rounded_interest).quantize(Decimal("0.01"), rounding=mode)
            interest_cents = int((rounded_interest * 100).to_integral_value(rounding=mode))
            new_balance_cents = int((new_balance * 100).to_integral_value(rounding=mode))
    except (InvalidOperation, OverflowError) as exc:
        raise ValueError(f"cobol_calc_error: {exc}") from exc

    if not I64_MIN <= interest_cents <= I64_MAX:
        raise ValueError("interest_i64_overflow")
    if not I64_MIN <= new_balance_cents <= I64_MAX:
        raise ValueError("new_balance_i64_overflow")
    return {"interest_cents": interest_cents, "new_balance_cents": new_balance_cents}
