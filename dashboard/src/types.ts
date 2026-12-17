export type Gate = "APPROVED" | "BLOCKED";

export interface HealthResponse {
  status: string;
  service: string;
  rust_binary_ready: boolean;
  report_exists: boolean;
  is_running: boolean;
  run_state: string;
  lock_backend_ready: boolean;
}

export interface ScenarioInput {
  id: number;
  balance_cents: number;
  rate_bps: number;
  days: number;
  rounding_mode: "HALF_EVEN" | "HALF_UP";
}

export interface InterestPair {
  interest_cents: number;
  new_balance_cents: number;
}

export interface MismatchItem {
  scenario_id: number;
  input: ScenarioInput;
  reference: InterestPair;
  cobol: InterestPair;
  rust: InterestPair;
}

export interface VerificationReport {
  schema_version: string;
  policy_version: string;
  run_id: string;
  created_at: string;
  total_scenarios: number;
  evaluated_count: number;
  mismatches_count: number;
  unverified_count: number;
  rust_errors_count: number;
  duplicate_scenario_ids: number[];
  missing_scenario_ids: number[];
  unexpected_scenario_ids: number[];
  formal_checks: Record<string, boolean>;
  boundary_tests: {
    total_boundary_cases: number;
    passed_boundary_cases: number;
    failed_boundary_cases: number;
    batch_integrity_ok: boolean;
    integrity_errors: Record<string, number[]>;
    failures: unknown[];
  };
  deployment_gate: Gate;
  gate_reasons: string[];
  report_sha256: string | null;
  sample_mismatches: MismatchItem[];
  sample_rust_errors: unknown[];
}

export interface Snapshot {
  status: { state: string; run_id: string | null; detail: string | null };
  schema_valid: boolean;
  policy_valid: boolean;
  sha256_valid: boolean;
  run_id_valid: boolean;
  report_valid: boolean;
  deployment_gate: Gate;
  gate_reasons: string[];
  report: VerificationReport;
}
