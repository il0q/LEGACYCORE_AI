use legacycore_windows_agent::detection::DetectionStatus;
use legacycore_windows_agent::event_log::EventLogWriter;
use serde_json::Value;
use std::process::Command;

fn write_complete_log(path: &std::path::Path) {
    let mut writer = EventLogWriter::create(path).unwrap();
    writer.write_session_start(1_000).unwrap();
    writer
        .write_status(&DetectionStatus::new("process_inventory", "unsupported", None).unwrap())
        .unwrap();
    writer
        .write_status(&DetectionStatus::new("fim", "monitoring", None).unwrap())
        .unwrap();
    writer.write_session_end(2_000, true).unwrap();
}

#[test]
fn intelligence_command_emits_versioned_json_to_stdout() {
    let temp = tempfile::tempdir().unwrap();
    let event_log = temp.path().join("session.jsonl");
    write_complete_log(&event_log);

    let output = Command::new(env!("CARGO_BIN_EXE_legacycore-windows-agent"))
        .arg("intelligence")
        .arg("--event-log")
        .arg(&event_log)
        .output()
        .unwrap();

    assert!(output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["source_log_count"], 1);
    assert_eq!(report["sessions"][0]["session_complete"], true);
    assert_eq!(report["sessions"][0]["coverage"]["state"], "limited");
}

#[test]
fn intelligence_output_creates_a_new_file_without_overwriting() {
    let temp = tempfile::tempdir().unwrap();
    let event_log = temp.path().join("session.jsonl");
    let report_path = temp.path().join("intelligence.json");
    write_complete_log(&event_log);

    let first = Command::new(env!("CARGO_BIN_EXE_legacycore-windows-agent"))
        .arg("intelligence")
        .arg("--event-log")
        .arg(&event_log)
        .arg("--output")
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(first.status.success());
    let original = std::fs::read(&report_path).unwrap();
    let parsed: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(parsed["schema_version"], 3);

    let second = Command::new(env!("CARGO_BIN_EXE_legacycore-windows-agent"))
        .arg("intelligence")
        .arg("--event-log")
        .arg(&event_log)
        .arg("--output")
        .arg(&report_path)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert_eq!(std::fs::read(&report_path).unwrap(), original);
}

#[test]
fn report_can_embed_intelligence_without_changing_legacy_report_mode() {
    let temp = tempfile::tempdir().unwrap();
    let event_log = temp.path().join("session.jsonl");
    write_complete_log(&event_log);

    let legacy = Command::new(env!("CARGO_BIN_EXE_legacycore-windows-agent"))
        .arg("report")
        .arg("--event-log")
        .arg(&event_log)
        .output()
        .unwrap();
    assert!(legacy.status.success());
    let legacy_report: Value = serde_json::from_slice(&legacy.stdout).unwrap();
    assert!(legacy_report.get("report").is_none());
    assert!(legacy_report.get("intelligence").is_none());
    assert_eq!(legacy_report["schema_version"], 3);

    let combined = Command::new(env!("CARGO_BIN_EXE_legacycore-windows-agent"))
        .arg("report")
        .arg("--event-log")
        .arg(&event_log)
        .arg("--intelligence")
        .output()
        .unwrap();
    assert!(combined.status.success());
    let combined_report: Value = serde_json::from_slice(&combined.stdout).unwrap();
    assert_eq!(combined_report["schema_version"], 3);
    assert_eq!(combined_report["report"]["schema_version"], 3);
    assert_eq!(combined_report["intelligence"]["schema_version"], 3);
}

#[test]
fn cli_help_flags_work_for_root_and_analysis_commands() {
    let binary = env!("CARGO_BIN_EXE_legacycore-windows-agent");
    let cases = [
        (vec!["--help"], "Usage:"),
        (vec!["-h"], "Usage:"),
        (vec!["intelligence", "--help"], "intelligence --event-log"),
        (vec!["intelligence", "-h"], "--output <NEW_PATH>"),
        (vec!["report", "--help"], "report --event-log"),
        (vec!["report", "-h"], "--intelligence"),
    ];

    for (arguments, expected_text) in cases {
        let output = Command::new(binary).args(&arguments).output().unwrap();
        assert!(
            output.status.success(),
            "help failed for {arguments:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(expected_text),
            "help output for {arguments:?} did not contain {expected_text:?}"
        );
        assert!(output.stderr.is_empty());
    }
}
