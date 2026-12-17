use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, BufWriter, Write};

const MAX_RATE_BPS: i64 = 20_000;
const MAX_DAYS: i64 = 365;
const MAX_ABS_BALANCE_CENTS: i64 = 10_000_000_000;
const DENOMINATOR: i128 = 3_650_000;

#[derive(Debug, Deserialize)]
struct ScenarioInput {
    id: i64,
    balance_cents: i64,
    rate_bps: i64,
    days: i64,
    rounding_mode: String,
}

#[derive(Debug, Serialize)]
struct ScenarioOutput {
    id: i64,
    ok: bool,
    error: Option<String>,
    interest_cents: Option<i64>,
    new_balance_cents: Option<i64>,
}

fn failed(id: i64, message: &str) -> ScenarioOutput {
    ScenarioOutput {
        id,
        ok: false,
        error: Some(message.to_string()),
        interest_cents: None,
        new_balance_cents: None,
    }
}

fn round_ratio(numerator: i128, denominator: i128, mode: &str) -> Result<i128, &'static str> {
    if denominator <= 0 {
        return Err("invalid_denominator");
    }
    let negative = numerator < 0;
    let absolute = numerator.checked_abs().ok_or("numerator_abs_overflow")?;
    let quotient = absolute / denominator;
    let remainder = absolute % denominator;
    let twice_remainder = remainder.checked_mul(2).ok_or("rounding_overflow")?;

    let increment = if twice_remainder < denominator {
        false
    } else if twice_remainder > denominator {
        true
    } else {
        match mode {
            "HALF_UP" => true,
            "HALF_EVEN" => quotient % 2 != 0,
            _ => return Err("unsupported_rounding_mode"),
        }
    };

    let magnitude = if increment {
        quotient
            .checked_add(1)
            .ok_or("rounded_magnitude_overflow")?
    } else {
        quotient
    };
    if negative {
        magnitude.checked_neg().ok_or("rounded_value_overflow")
    } else {
        Ok(magnitude)
    }
}

fn eval_scenario(s: &ScenarioInput) -> ScenarioOutput {
    if s.id < 0 {
        return failed(s.id, "scenario_id_out_of_range");
    }
    if s.balance_cents.unsigned_abs() > MAX_ABS_BALANCE_CENTS as u64 {
        return failed(s.id, "balance_out_of_range");
    }
    if !(0..=MAX_RATE_BPS).contains(&s.rate_bps) {
        return failed(s.id, "rate_out_of_range");
    }
    if !(0..=MAX_DAYS).contains(&s.days) {
        return failed(s.id, "days_out_of_range");
    }
    if s.rounding_mode != "HALF_EVEN" && s.rounding_mode != "HALF_UP" {
        return failed(s.id, "unsupported_rounding_mode");
    }

    let numerator = (s.balance_cents as i128)
        .checked_mul(s.rate_bps as i128)
        .and_then(|v| v.checked_mul(s.days as i128));
    let numerator = match numerator {
        Some(value) => value,
        None => return failed(s.id, "i128_numerator_overflow"),
    };

    let interest = match round_ratio(numerator, DENOMINATOR, &s.rounding_mode) {
        Ok(value) => value,
        Err(message) => return failed(s.id, message),
    };
    let new_balance = match (s.balance_cents as i128).checked_add(interest) {
        Some(value) => value,
        None => return failed(s.id, "new_balance_i128_overflow"),
    };

    let interest_cents = match i64::try_from(interest) {
        Ok(value) => value,
        Err(_) => return failed(s.id, "interest_i64_overflow"),
    };
    let new_balance_cents = match i64::try_from(new_balance) {
        Ok(value) => value,
        Err(_) => return failed(s.id, "new_balance_i64_overflow"),
    };

    ScenarioOutput {
        id: s.id,
        ok: true,
        error: None,
        interest_cents: Some(interest_cents),
        new_balance_cents: Some(new_balance_cents),
    }
}

fn run() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut writer = BufWriter::new(stdout.lock());

    for (line_index, line_result) in stdin.lock().lines().enumerate() {
        let line = line_result.map_err(|e| format!("stdin_read_error:{}", e))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let input: ScenarioInput = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid_json_line_{}:{}", line_index + 1, e))?;
        let output = eval_scenario(&input);
        serde_json::to_writer(&mut writer, &output)
            .map_err(|e| format!("json_encode_error:{}", e))?;
        writer
            .write_all(b"\n")
            .map_err(|e| format!("stdout_write_error:{}", e))?;
    }
    writer
        .flush()
        .map_err(|e| format!("stdout_flush_error:{}", e))?;
    Ok(())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::round_ratio;

    #[test]
    fn half_even_tie_uses_even_quotient() {
        assert_eq!(round_ratio(17, 2, "HALF_EVEN").unwrap(), 8);
        assert_eq!(round_ratio(19, 2, "HALF_EVEN").unwrap(), 10);
    }

    #[test]
    fn half_up_ties_away_from_zero() {
        assert_eq!(round_ratio(17, 2, "HALF_UP").unwrap(), 9);
        assert_eq!(round_ratio(-17, 2, "HALF_UP").unwrap(), -9);
    }

    #[test]
    fn values_below_and_above_midpoint_round_correctly() {
        assert_eq!(round_ratio(16, 3, "HALF_UP").unwrap(), 5);
        assert_eq!(round_ratio(17, 3, "HALF_UP").unwrap(), 6);
    }
}
