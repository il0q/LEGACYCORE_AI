import { useCallback, useEffect, useState } from "react";
import { fetchHealth, fetchSnapshot, runVerification } from "./api";
import type { HealthResponse, Snapshot } from "./types";

function formatNumber(value: number | undefined): string {
  return typeof value === "number" ? value.toLocaleString() : "—";
}

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [online, setOnline] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [language, setLanguage] = useState<"ar" | "en">("ar");

  const rtl = language === "ar";
  const t = rtl
    ? {
        title: "LEGACYCORE AI", subtitle: "مركز التحقق والتدقيق",
        refresh: "تحديث", run: "تشغيل 10,000 سيناريو", running: "جارٍ التحقق...",
        connection: "اتصال الخادم", rust: "ملف Rust التنفيذي", gate: "بوابة النشر",
        scenarios: "السيناريوهات", evaluated: "تم تقييمها", mismatches: "الاختلافات",
        errors: "أخطاء التنفيذ", boundaries: "الحالات الحدية", formal: "فحوص Z3",
        sha: "سلامة SHA-256", reasons: "أسباب الحظر", noReport: "لا يوجد تقرير بعد. شغّل التحقق لبدء اختبار حقيقي.",
        connected: "متصل", disconnected: "غير متصل", ready: "جاهز", missing: "غير موجود",
        valid: "سليمة", invalid: "غير سليمة", noReasons: "لا توجد أسباب حظر.",
      }
    : {
        title: "LEGACYCORE AI", subtitle: "Verification & Audit Center",
        refresh: "Refresh", run: "Run 10,000 scenarios", running: "Verifying...",
        connection: "API connection", rust: "Rust binary", gate: "Deployment gate",
        scenarios: "Scenarios", evaluated: "Evaluated", mismatches: "Mismatches",
        errors: "Execution errors", boundaries: "Boundary cases", formal: "Z3 checks",
        sha: "SHA-256 integrity", reasons: "Block reasons", noReport: "No report yet. Run verification to start a real test.",
        connected: "Connected", disconnected: "Disconnected", ready: "Ready", missing: "Missing",
        valid: "Valid", invalid: "Invalid", noReasons: "No block reasons.",
      };

  const load = useCallback(async () => {
    setError("");
    try {
      const h = await fetchHealth();
      setHealth(h);
      setOnline(true);
      try {
        setSnapshot(await fetchSnapshot());
      } catch (snapshotError) {
        setSnapshot(null);
        if (!(snapshotError instanceof Error && snapshotError.message.includes("404:"))) {
          setError(snapshotError instanceof Error ? snapshotError.message : String(snapshotError));
        }
      }
    } catch (err) {
      setOnline(false);
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => { void load(); }, 5_000);
    return () => window.clearInterval(timer);
  }, [load]);

  const handleRun = async () => {
    setRunning(true);
    setNotice("");
    setError("");
    try {
      const result = await runVerification(10_000);
      setNotice(`${result.deployment_gate} · ${result.run_id}`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const report = snapshot?.report;
  const displayedGate = snapshot?.report_valid ? snapshot.deployment_gate : "BLOCKED";
  const shaValid = snapshot?.sha256_valid === true && snapshot?.report_valid === true;
  const totalErrors = (report?.rust_errors_count ?? 0) + (report?.unverified_count ?? 0);

  return (
    <main dir={rtl ? "rtl" : "ltr"} className="page-shell">
      <header className="topbar">
        <div>
          <div className="brand-line"><span className="brand-mark">LC</span><h1>{t.title}</h1><span className="version">v0.2</span></div>
          <p className="muted">{t.subtitle} · 127.0.0.1:8000</p>
        </div>
        <div className="actions">
          <button className="button quiet" onClick={() => setLanguage(rtl ? "en" : "ar")}>{rtl ? "English" : "العربية"}</button>
          <button className="button quiet" onClick={() => void load()} disabled={running}>{t.refresh}</button>
          <button className="button primary" onClick={() => void handleRun()} disabled={!online || running || !health?.rust_binary_ready || !health?.lock_backend_ready}>
            {running ? t.running : t.run}
          </button>
        </div>
      </header>

      {error && <div className="alert error">{error}</div>}
      {notice && <div className="alert notice">{notice}</div>}

      <section className="status-grid">
        <article className="panel"><span className="label">{t.connection}</span><strong className={online ? "positive" : "negative"}>{online ? t.connected : t.disconnected}</strong><small>{health?.run_state ?? "UNKNOWN"}</small></article>
        <article className="panel"><span className="label">{t.rust}</span><strong className={health?.rust_binary_ready ? "positive" : "negative"}>{health?.rust_binary_ready ? t.ready : t.missing}</strong><small>{health?.lock_backend_ready ? "Lock backend ready" : "Lock backend unavailable"}</small></article>
        <article className="panel"><span className="label">{t.gate}</span><strong className={displayedGate === "APPROVED" ? "positive" : "negative"}>{displayedGate}</strong><small>{snapshot?.status?.state ?? "NO REPORT"}</small></article>
        <article className="panel"><span className="label">{t.sha}</span><strong className={shaValid ? "positive" : "negative"}>{shaValid ? t.valid : t.invalid}</strong><small className="hash">{report?.report_sha256 ?? "—"}</small></article>
      </section>

      {!report ? <section className="panel empty-state">{t.noReport}</section> : <>
        <section className="metrics-grid">
          <Metric label={t.scenarios} value={formatNumber(report.total_scenarios)} hint={`${t.evaluated}: ${formatNumber(report.evaluated_count)}`} />
          <Metric label={t.mismatches} value={formatNumber(report.mismatches_count)} tone={report.mismatches_count ? "negative" : "positive"} />
          <Metric label={t.errors} value={formatNumber(totalErrors)} tone={totalErrors ? "negative" : "positive"} />
          <Metric label={t.boundaries} value={`${formatNumber(report.boundary_tests.passed_boundary_cases)} / ${formatNumber(report.boundary_tests.total_boundary_cases)}`} />
        </section>
        <section className="content-grid">
          <article className="panel"><h2>{t.formal}</h2><div className="check-list">
            {Object.entries(report.formal_checks).map(([name, passed]) => <div className="check-row" key={name}><span>{name.replace(/_/g, " ")}</span><b className={passed ? "positive" : "negative"}>{passed ? "PASS" : "FAIL"}</b></div>)}
          </div></article>
          <article className="panel"><h2>{t.reasons}</h2>{snapshot?.gate_reasons.length ? <ul className="reason-list">{snapshot.gate_reasons.map((reason) => <li key={reason}>{reason}</li>)}</ul> : <p className="muted">{t.noReasons}</p>}
            <div className="metadata"><span>Run ID</span><code>{report.run_id}</code><span>Created</span><code>{report.created_at}</code></div>
          </article>
        </section>
        <section className="panel"><h2>Sample differential mismatches</h2>{report.sample_mismatches.length === 0 ? <p className="muted">No mismatch samples recorded.</p> : <div className="table-wrap"><table><thead><tr><th>ID</th><th>Inputs</th><th>Reference</th><th>COBOL emulator</th><th>Rust</th></tr></thead><tbody>{report.sample_mismatches.map((item) => <tr key={item.scenario_id}><td>{item.scenario_id}</td><td>{item.input.balance_cents} · {item.input.rate_bps} · {item.input.days} · {item.input.rounding_mode}</td><td>{item.reference.interest_cents} / {item.reference.new_balance_cents}</td><td>{item.cobol.interest_cents} / {item.cobol.new_balance_cents}</td><td>{item.rust.interest_cents} / {item.rust.new_balance_cents}</td></tr>)}</tbody></table></div>}</section>
      </>}
      <footer>Fail-closed verification · Python Decimal reference · Rust i128 arithmetic · Z3 modeled constraints</footer>
    </main>
  );
}

function Metric({ label, value, hint, tone = "default" }: { label: string; value: string; hint?: string; tone?: string }) {
  return <article className="panel metric"><span className="label">{label}</span><strong className={tone}>{value}</strong>{hint && <small>{hint}</small>}</article>;
}
