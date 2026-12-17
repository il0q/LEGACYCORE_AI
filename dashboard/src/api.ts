
import type { HealthResponse, Snapshot } from "./types";

const API_BASE =
  import.meta.env.VITE_API_BASE ??
  "https://curly-train-r4p79qg7q4p93xq9j-8000.app.github.dev";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    cache: "no-store",
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });

  const body = await response.json().catch(() => ({}));

  if (!response.ok) {
    const detail =
      typeof body === "object" && body !== null && "detail" in body
        ? String((body as { detail: unknown }).detail)
        : `HTTP ${response.status}`;

    throw new Error(`${response.status}: ${detail}`);
  }

  return body as T;
}

export const fetchHealth = () => request<HealthResponse>("/health");

export const fetchSnapshot = () => request<Snapshot>("/snapshot");

export const runVerification = (count = 10_000) =>
  request<{
    run_id: string;
    deployment_gate: string;
    gate_reasons: string[];
    report_sha256: string;
  }>(`/run?scenarios_count=${count}`, {
    method: "POST",
  });
