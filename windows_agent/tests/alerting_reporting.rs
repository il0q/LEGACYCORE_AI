use legacycore_windows_agent::detection::{
    DetectionAlert, DetectionEvidence, DetectionStatus, Severity,
};
use legacycore_windows_agent::event_log::EventLogWriter;
use legacycore_windows_agent::fim::{FileEventType, FileIntegrityEvent, ScanCause};
use std::fs;
use std::path::Path;
use std::process::Command;

fn write_log(path: &Path, fim_state: &str, dropped: u64, complete: bool) {
    let mut writer = EventLogWriter::create(path).unwrap();
    writer.write_session_start(100).unwrap();
    writer
        .write_status(&DetectionStatus::new("process_inventory", "snapshot_only", None).unwrap())
        .unwrap();
    let fim_status =
        DetectionStatus::new("fim", fim_state, Some("synthetic test source".to_owned()))
            .unwrap()
            .with_queue_counts(dropped, dropped);
    writer.write_status(&fim_status).unwrap();

    let event = FileIntegrityEvent {
        timestamp_unix_ms: 125,
        path: "/explicit/root/fixture.txt".to_owned(),
        event_type: FileEventType::Created,
        sha256: Some("c".repeat(64)),
    };
    let source_sequence = writer
        .write_file_event(&event, ScanCause::PeriodicRescan)
        .unwrap();
    let alert = DetectionAlert {
        rule_id: "fim.file_change".to_owned(),
        rule_version: 1,
        severity: Severity::Info,
        reason: "A file change was observed in an explicitly configured directory".to_owned(),
        timestamp_utc_unix_ms: event.timestamp_unix_ms,
        evidence: DetectionEvidence {
            source: "fim".to_owned(),
            scan_cause: Some(ScanCause::PeriodicRescan.as_str().to_owned()),
            event_type: Some(event.event_type),
            file_path: Some(event.path),
            sha256: event.sha256,
            process: None,
            process_snapshot_only: None,
        },
    };
    writer.write_alert(&alert, Some(source_sequence)).unwrap();
    writer.write_session_end(150, complete).unwrap();
}

fn agent_binary() -> &'static str {
    env!("CARGO_BIN_EXE_legacycore-windows-agent")
}

#[test]
fn report_cli_exports_bounded_summary_and_status_reads_same_local_log() {
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("session.jsonl");
    let report_path = temp.path().join("report.json");
    write_log(&log_path, "monitoring", 0, true);

    let report_result = Command::new(agent_binary())
        .args([
            "report",
            "--event-log",
            log_path.to_str().unwrap(),
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(report_result.status.success());
    assert!(report_result.stdout.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["coverage_state"], "last_session_completed");
    assert_eq!(report["alert_count"], 1);
    assert_eq!(report["severity_counts"]["info"], 1);
    assert_eq!(report["records_by_type"]["fim_event"], 1);

    let status_result = Command::new(agent_binary())
        .args(["status", "--event-log", log_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(status_result.status.success());
    let status: serde_json::Value = serde_json::from_slice(&status_result.stdout).unwrap();
    assert_eq!(status["schema_version"], 3);
    assert_eq!(status["coverage_state"], "last_session_completed");
    assert_eq!(status["component_health"].as_array().unwrap().len(), 3);

    let second_export = Command::new(agent_binary())
        .args([
            "report",
            "--event-log",
            log_path.to_str().unwrap(),
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!second_export.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&fs::read(&report_path).unwrap()).unwrap()
            ["alert_count"],
        1
    );
}

#[test]
fn degraded_or_incomplete_logs_never_produce_a_clean_coverage_state() {
    let temp = tempfile::tempdir().unwrap();
    let degraded = temp.path().join("degraded.jsonl");
    write_log(&degraded, "degraded", 4, false);

    let result = Command::new(agent_binary())
        .args(["status", "--event-log", degraded.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let status: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(status["coverage_state"], "degraded");
    let fim = status["component_health"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["source"] == "fim")
        .unwrap();
    assert_eq!(fim["dropped_notifications"]["state"], "exact");
    assert_eq!(fim["dropped_notifications"]["value"], 4);
    assert_eq!(fim["loss_assessment"]["status"], "known");
    assert!(fim["detail"]
        .as_str()
        .unwrap()
        .contains("not counts of file changes lost"));
    assert!(status["warnings"].as_array().unwrap().len() >= 2);
}

#[test]
fn event_log_path_collision_fails_before_monitoring_and_preserves_existing_file() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watch");
    fs::create_dir(&root).unwrap();
    let log_path = temp.path().join("already-exists.jsonl");
    fs::write(&log_path, b"preserve this file").unwrap();

    let result = Command::new(agent_binary())
        .args([
            "detect",
            "--watch-dir",
            root.to_str().unwrap(),
            "--event-log",
            log_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    let status: serde_json::Value =
        serde_json::from_slice(result.stdout.split(|byte| *byte == b'\n').next().unwrap()).unwrap();
    assert_eq!(status["record_type"], "status");
    assert_eq!(status["source"], "event_log");
    assert_eq!(status["state"], "degraded");
    assert_eq!(fs::read(log_path).unwrap(), b"preserve this file");
}

#[test]
fn corrupted_event_log_is_rejected_without_partial_report() {
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("corrupted.jsonl");
    let report_path = temp.path().join("report.json");
    fs::write(
        &log_path,
        b"{\"schema_version\":1,\"sequence\":1,\"timestamp_utc_unix_ms\":1,\"record_type\":\"session_start\",\"payload\":{\"state\":\"started\"}}\ninvalid-json\n",
    )
    .unwrap();

    let result = Command::new(agent_binary())
        .args([
            "report",
            "--event-log",
            log_path.to_str().unwrap(),
            "--output",
            report_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(!report_path.exists());
}
