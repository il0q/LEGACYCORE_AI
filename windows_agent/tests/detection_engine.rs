use legacycore_windows_agent::detection::{
    DetectionEngine, DetectionRecord, DetectionStatus, Severity,
};
use legacycore_windows_agent::fim::{
    FileEventType, FileIntegrityEvent, FileIntegrityMonitor, ScanCause,
};
use legacycore_windows_agent::ProcessInfo;
use std::fs;
use std::time::{Duration, Instant};

fn write_rules(dir: &std::path::Path, rules: &str) -> std::path::PathBuf {
    let path = dir.join("rules.toml");
    fs::write(&path, rules).unwrap();
    path
}

fn toml_string(value: &std::path::Path) -> String {
    toml::Value::String(value.to_string_lossy().into_owned()).to_string()
}

#[cfg(windows)]
fn create_windows_junction(link: &std::path::Path, target: &std::path::Path) {
    let output = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "could not create test junction: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(windows)]
fn extended_windows_path(path: &std::path::Path) -> std::path::PathBuf {
    let path = path.to_string_lossy();
    let lowercase = path.to_ascii_lowercase();
    if lowercase.starts_with(r"\\?\") {
        std::path::PathBuf::from(path.as_ref())
    } else if let Some(path) = path.strip_prefix(r"\\") {
        std::path::PathBuf::from(format!(r"\\?\UNC\{path}"))
    } else {
        std::path::PathBuf::from(format!(r"\\?\{path}"))
    }
}

#[test]
fn configured_extension_rule_is_low_severity_and_allowlist_is_scoped() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    let approved = root.join("approved");
    let approved_sibling = root.join("approved-sibling");
    fs::create_dir_all(&approved).unwrap();
    fs::create_dir_all(&approved_sibling).unwrap();
    let rules = write_rules(
        temp.path(),
        &format!(
            r#"
schema_version = 1
[[rules]]
id = "file.extension"
version = 1
kind = "file_extension"
severity = "low"
reason = "Synthetic extension review"
event_types = ["created"]
extensions = [".ps1"]
[[rules]]
id = "file.extension.audit"
version = 1
kind = "file_extension"
severity = "info"
reason = "Independent extension audit"
event_types = ["created"]
extensions = [".ps1"]
[[allowlists]]
rule_id = "file.extension"
kind = "path_prefix"
value = {}
"#,
            toml_string(&approved)
        ),
    );
    let mut engine = DetectionEngine::load(Some(&rules), std::slice::from_ref(&root)).unwrap();

    let allowed = FileIntegrityEvent {
        timestamp_unix_ms: 10,
        path: approved.join("sample.ps1").to_string_lossy().into_owned(),
        event_type: FileEventType::Created,
        sha256: Some("a".repeat(64)),
    };
    let allowed_alerts = engine
        .match_file_event(&allowed, ScanCause::Notification)
        .unwrap();
    assert_eq!(allowed_alerts.len(), 1);
    assert_eq!(allowed_alerts[0].rule_id, "file.extension.audit");

    let not_allowed = FileIntegrityEvent {
        path: approved_sibling
            .join("sample.ps1")
            .to_string_lossy()
            .into_owned(),
        ..allowed
    };
    let alerts = engine
        .match_file_event(&not_allowed, ScanCause::Notification)
        .unwrap();
    assert_eq!(alerts.len(), 2);
    let scoped_alert = alerts
        .iter()
        .find(|alert| alert.rule_id == "file.extension")
        .unwrap();
    assert_eq!(scoped_alert.severity, Severity::Low);
    assert_eq!(
        scoped_alert.evidence.file_path.as_deref(),
        Some(not_allowed.path.as_str())
    );
    assert!(alerts
        .iter()
        .any(|alert| alert.rule_id == "file.extension.audit"));
}

#[cfg(windows)]
#[test]
fn path_allowlist_does_not_follow_junctions_in_normal_or_extended_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    let approved = root.join("approved");
    let junction = root.join("approved-link");
    fs::create_dir_all(&approved).unwrap();
    create_windows_junction(&junction, &approved);

    let rules = write_rules(
        temp.path(),
        &format!(
            r#"
schema_version = 1
[[rules]]
id = "file.extension"
version = 1
kind = "file_extension"
severity = "low"
reason = "Synthetic extension review"
event_types = ["created"]
extensions = [".ps1"]
[[allowlists]]
rule_id = "file.extension"
kind = "path_prefix"
value = {}
"#,
            toml_string(&approved)
        ),
    );
    let mut engine = DetectionEngine::load(Some(&rules), std::slice::from_ref(&root)).unwrap();
    let linked_file = junction.join("sample.ps1");

    for path in [linked_file.clone(), extended_windows_path(&linked_file)] {
        let event = FileIntegrityEvent {
            timestamp_unix_ms: 10,
            path: path.to_string_lossy().into_owned(),
            event_type: FileEventType::Created,
            sha256: Some("a".repeat(64)),
        };
        let alerts = engine
            .match_file_event(&event, ScanCause::Notification)
            .unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "file.extension");
    }
}

#[test]
fn rejects_allowlist_outside_explicit_roots_and_unknown_fields() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let rules = write_rules(
        temp.path(),
        &format!(
            r#"
schema_version = 1
[[rules]]
id = "file.event"
version = 1
kind = "file_event"
severity = "info"
reason = "Synthetic event"
event_types = ["created"]
[[allowlists]]
rule_id = "file.event"
kind = "path_prefix"
value = {}
"#,
            toml_string(&outside)
        ),
    );
    assert!(DetectionEngine::load(Some(&rules), std::slice::from_ref(&root)).is_err());

    let rules = write_rules(
        temp.path(),
        r#"
schema_version = 1
unexpected = true
[[rules]]
id = "file.event"
version = 1
kind = "file_event"
severity = "info"
reason = "Synthetic event"
event_types = ["created"]
"#,
    );
    assert!(DetectionEngine::load(Some(&rules), &[root]).is_err());
}

#[test]
fn periodic_scan_detects_persistent_changes_and_preserves_fim_json_fields() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    fs::create_dir_all(&root).unwrap();
    let mut monitor = FileIntegrityMonitor::new(std::slice::from_ref(&root)).unwrap();

    let changed = root.join("synthetic.txt");
    fs::write(&changed, b"synthetic content").unwrap();
    let events = monitor.scan_for_changes().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, FileEventType::Created);

    let json = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(
        json["timestamp_unix_ms"].as_u64(),
        Some(events[0].timestamp_unix_ms as u64)
    );
    assert_eq!(
        json["path"],
        fs::canonicalize(&changed)
            .unwrap()
            .to_string_lossy()
            .as_ref()
    );
    assert_eq!(json["event_type"], "created");
    assert!(json["sha256"].as_str().is_some());

    let mut engine = DetectionEngine::load(None, std::slice::from_ref(&root)).unwrap();
    let alert = engine
        .match_file_event(&events[0], ScanCause::PeriodicRescan)
        .unwrap()
        .remove(0);
    assert_eq!(alert.severity, Severity::Info);
    assert_eq!(
        alert.evidence.scan_cause.as_deref(),
        Some("periodic_rescan")
    );
    let record = DetectionRecord::Alert(alert);
    assert_eq!(
        serde_json::to_value(record).unwrap()["record_type"],
        "alert"
    );
}

#[test]
fn process_rule_is_snapshot_only_and_status_is_machine_readable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    fs::create_dir(&root).unwrap();
    let rules = write_rules(
        temp.path(),
        r#"
schema_version = 1
[[rules]]
id = "process.name"
version = 3
kind = "process_name_match"
severity = "low"
reason = "Synthetic process name match"
process_names = ["sample.exe"]
"#,
    );
    let mut engine = DetectionEngine::load(Some(&rules), std::slice::from_ref(&root)).unwrap();
    let process = ProcessInfo {
        pid: 19,
        parent_pid: 1,
        executable_name: "sample.exe".to_owned(),
    };
    let alerts = engine.match_process_snapshot(&[process], 1234);
    assert_eq!(alerts.len(), 1);
    let json = serde_json::to_value(&alerts[0]).unwrap();
    assert_eq!(json["evidence"]["process_snapshot_only"], true);
    assert_eq!(json["timestamp_utc_unix_ms"], 1234);

    let status = DetectionStatus::new("fim", "degraded", Some("synthetic test status".to_owned()))
        .unwrap()
        .with_queue_counts(2, 5);
    let json = serde_json::to_value(DetectionRecord::Status(status)).unwrap();
    assert_eq!(json["record_type"], "status");
    assert_eq!(json["dropped_notifications"], 2);
    assert_eq!(json["dropped_paths"], 5);
}

#[test]
fn duplicate_alerts_are_suppressed_with_a_visible_counter() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("watched");
    fs::create_dir(&root).unwrap();
    let mut engine = DetectionEngine::load(None, &[root]).unwrap();
    let event = FileIntegrityEvent {
        timestamp_unix_ms: 50,
        path: "/synthetic/file.txt".to_owned(),
        event_type: FileEventType::Modified,
        sha256: Some("b".repeat(64)),
    };
    let alert = engine
        .match_file_event(&event, ScanCause::Notification)
        .unwrap()
        .remove(0);
    let now = Instant::now();
    assert!(engine.should_emit(&alert, now));
    assert!(!engine.should_emit(&alert, now + Duration::from_secs(1)));
    assert_eq!(engine.suppressed_repeats(), 1);
}
