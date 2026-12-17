use crate::event_log::{EventLogError, EventLogReader};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_INPUT_LOGS: usize = 64;
const MAX_TOTAL_INPUT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RULE_SUMMARIES: usize = 4096;
const MAX_COMPONENTS: usize = 32;
const MAX_ALERT_SAMPLES: usize = 256;
const MAX_ALERT_SAMPLE_BYTES: usize = 4 * 1024 * 1024;
const FIM_STALE_AFTER_MS: u128 = 120_000;

#[derive(Debug)]
pub enum ReportError {
    EventLog(EventLogError),
    InvalidInput(String),
    LimitExceeded(String),
    Clock(std::time::SystemTimeError),
}

impl fmt::Display for ReportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EventLog(error) => write!(formatter, "{error}"),
            Self::InvalidInput(message) => write!(formatter, "invalid report input: {message}"),
            Self::LimitExceeded(message) => write!(formatter, "report limit exceeded: {message}"),
            Self::Clock(error) => write!(formatter, "system clock error: {error}"),
        }
    }
}

impl Error for ReportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EventLog(error) => Some(error),
            Self::Clock(error) => Some(error),
            Self::InvalidInput(_) | Self::LimitExceeded(_) => None,
        }
    }
}

impl From<EventLogError> for ReportError {
    fn from(error: EventLogError) -> Self {
        Self::EventLog(error)
    }
}

#[derive(Debug, Serialize)]
pub struct SecurityReport {
    pub schema_version: u32,
    pub generated_at_utc_unix_ms: u128,
    pub source_log_count: usize,
    pub coverage_state: String,
    pub complete_sessions: usize,
    pub incomplete_sessions: usize,
    pub alert_count: u64,
    pub severity_counts: SeverityCounts,
    pub rule_counts: BTreeMap<String, u64>,
    pub records_by_type: BTreeMap<String, u64>,
    pub component_health: Vec<ComponentHealth>,
    pub alert_samples: Vec<Value>,
    pub alert_samples_omitted: u64,
    pub warnings: Vec<String>,
    pub interpretation: &'static str,
}

#[derive(Debug, Default, Serialize)]
pub struct SeverityCounts {
    pub info: u64,
    pub low: u64,
    pub medium: u64,
    pub high: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ComponentHealth {
    pub source: String,
    pub state: String,
    pub last_observed_utc_unix_ms: u128,
    pub age_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub dropped_notifications: u64,
    pub dropped_paths: u64,
}

pub fn build_report(log_paths: &[PathBuf]) -> Result<SecurityReport, ReportError> {
    if log_paths.is_empty() {
        return Err(ReportError::InvalidInput(
            "at least one --event-log is required".to_owned(),
        ));
    }
    if log_paths.len() > MAX_INPUT_LOGS {
        return Err(ReportError::LimitExceeded(format!(
            "at most {MAX_INPUT_LOGS} input logs are supported"
        )));
    }
    let generated_at = utc_now_unix_ms()?;
    let mut report = SecurityReport {
        schema_version: 1,
        generated_at_utc_unix_ms: generated_at,
        source_log_count: log_paths.len(),
        coverage_state: "unknown".to_owned(),
        complete_sessions: 0,
        incomplete_sessions: 0,
        alert_count: 0,
        severity_counts: SeverityCounts::default(),
        rule_counts: BTreeMap::new(),
        records_by_type: BTreeMap::new(),
        component_health: Vec::new(),
        alert_samples: Vec::new(),
        alert_samples_omitted: 0,
        warnings: Vec::new(),
        interpretation: "This report summarizes local agent observations; it is not proof of system-wide safety.",
    };
    let mut latest_components = BTreeMap::<String, ComponentHealth>::new();
    let mut sample_bytes = 0usize;
    let mut has_degraded_status = false;
    let mut has_unsupported_source = false;
    let mut total_input_bytes = 0u64;

    for path in log_paths {
        let mut reader = EventLogReader::open(path)?;
        let mut previous_bytes_read = 0u64;
        while let Some(record) = reader.next_record()? {
            let current_bytes_read = reader.bytes_read();
            total_input_bytes = total_input_bytes
                .checked_add(current_bytes_read.saturating_sub(previous_bytes_read))
                .ok_or_else(|| {
                    ReportError::LimitExceeded("aggregate input log size overflow".to_owned())
                })?;
            previous_bytes_read = current_bytes_read;
            if total_input_bytes > MAX_TOTAL_INPUT_BYTES {
                return Err(ReportError::LimitExceeded(
                    "aggregate input logs exceed 512 MiB".to_owned(),
                ));
            }
            increment_count(&mut report.records_by_type, &record.record_type);
            match record.record_type.as_str() {
                "alert" => collect_alert(&mut report, &record.payload, &mut sample_bytes)?,
                "source_status" => {
                    let component = parse_component_health(
                        &record.payload,
                        record.timestamp_utc_unix_ms,
                        generated_at,
                    )?;
                    has_degraded_status |= component.state == "degraded"
                        || component.dropped_notifications > 0
                        || component.dropped_paths > 0;
                    has_unsupported_source |= component.state == "unsupported";
                    if !latest_components.contains_key(&component.source)
                        && latest_components.len() >= MAX_COMPONENTS
                    {
                        return Err(ReportError::LimitExceeded(format!(
                            "more than {MAX_COMPONENTS} component sources in input logs"
                        )));
                    }
                    match latest_components.get(&component.source) {
                        Some(previous)
                            if previous.last_observed_utc_unix_ms
                                > component.last_observed_utc_unix_ms => {}
                        _ => {
                            latest_components.insert(component.source.clone(), component);
                        }
                    }
                }
                "session_start" => {
                    insert_component(
                        &mut latest_components,
                        ComponentHealth {
                            source: "event_log".to_owned(),
                            state: "recording".to_owned(),
                            last_observed_utc_unix_ms: record.timestamp_utc_unix_ms,
                            age_seconds: generated_at
                                .saturating_sub(record.timestamp_utc_unix_ms)
                                .checked_div(1000)
                                .unwrap_or_default()
                                .min(u64::MAX as u128)
                                as u64,
                            detail: None,
                            dropped_notifications: 0,
                            dropped_paths: 0,
                        },
                    )?;
                }
                "session_end" => {
                    let complete = record
                        .payload
                        .get("complete")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    insert_component(
                        &mut latest_components,
                        ComponentHealth {
                            source: "event_log".to_owned(),
                            state: if complete { "closed" } else { "incomplete" }.to_owned(),
                            last_observed_utc_unix_ms: record.timestamp_utc_unix_ms,
                            age_seconds: generated_at
                                .saturating_sub(record.timestamp_utc_unix_ms)
                                .checked_div(1000)
                                .unwrap_or_default()
                                .min(u64::MAX as u128)
                                as u64,
                            detail: None,
                            dropped_notifications: 0,
                            dropped_paths: 0,
                        },
                    )?;
                }
                "fim_event" => {}
                other => {
                    return Err(ReportError::InvalidInput(format!(
                        "unsupported record type {other:?}"
                    )));
                }
            }
        }
        if reader.session_complete() {
            report.complete_sessions += 1;
        } else {
            report.incomplete_sessions += 1;
        }
    }

    for component in latest_components.values_mut() {
        if component.source == "fim"
            && component.state == "monitoring"
            && component.age_seconds as u128 * 1000 > FIM_STALE_AFTER_MS
        {
            component.state = "stale".to_owned();
            has_degraded_status = true;
        }
    }
    if report.incomplete_sessions > 0 {
        report.warnings.push(
            "One or more sessions lack a complete, successful session_end record.".to_owned(),
        );
    }
    if has_degraded_status {
        report.warnings.push(
            "Monitoring reported degraded health or lost events; results are incomplete."
                .to_owned(),
        );
    }
    if has_unsupported_source {
        report
            .warnings
            .push("At least one telemetry source was unsupported and was not observed.".to_owned());
    }
    if !latest_components.contains_key("process_inventory") {
        report.warnings.push(
            "No process inventory status was recorded; process coverage is unknown.".to_owned(),
        );
    }
    report.component_health = latest_components.into_values().collect();
    report.coverage_state = if has_degraded_status {
        "degraded".to_owned()
    } else if report.incomplete_sessions > 0 {
        "incomplete".to_owned()
    } else if has_unsupported_source {
        "limited".to_owned()
    } else {
        "last_session_completed".to_owned()
    };
    Ok(report)
}

fn collect_alert(
    report: &mut SecurityReport,
    payload: &Value,
    sample_bytes: &mut usize,
) -> Result<(), ReportError> {
    let rule_id = payload
        .get("rule_id")
        .and_then(Value::as_str)
        .ok_or_else(|| ReportError::InvalidInput("alert is missing rule_id".to_owned()))?;
    let severity = payload
        .get("severity")
        .and_then(Value::as_str)
        .ok_or_else(|| ReportError::InvalidInput("alert is missing severity".to_owned()))?;
    report.alert_count = report.alert_count.saturating_add(1);
    match severity {
        "info" => report.severity_counts.info = report.severity_counts.info.saturating_add(1),
        "low" => report.severity_counts.low = report.severity_counts.low.saturating_add(1),
        "medium" => report.severity_counts.medium = report.severity_counts.medium.saturating_add(1),
        "high" => report.severity_counts.high = report.severity_counts.high.saturating_add(1),
        other => {
            return Err(ReportError::InvalidInput(format!(
                "alert has unsupported severity {other:?}"
            )));
        }
    }
    if !report.rule_counts.contains_key(rule_id) && report.rule_counts.len() >= MAX_RULE_SUMMARIES {
        return Err(ReportError::LimitExceeded(format!(
            "more than {MAX_RULE_SUMMARIES} distinct rule IDs in input logs"
        )));
    }
    let count = report.rule_counts.entry(rule_id.to_owned()).or_default();
    *count = count.saturating_add(1);

    if report.alert_samples.len() >= MAX_ALERT_SAMPLES {
        report.alert_samples_omitted = report.alert_samples_omitted.saturating_add(1);
        return Ok(());
    }
    let encoded = serde_json::to_vec(payload)
        .map_err(|error| ReportError::InvalidInput(format!("invalid alert JSON: {error}")))?;
    if sample_bytes.saturating_add(encoded.len()) > MAX_ALERT_SAMPLE_BYTES {
        report.alert_samples_omitted = report.alert_samples_omitted.saturating_add(1);
        return Ok(());
    }
    *sample_bytes += encoded.len();
    report.alert_samples.push(payload.clone());
    Ok(())
}

fn parse_component_health(
    payload: &Value,
    timestamp: u128,
    generated_at: u128,
) -> Result<ComponentHealth, ReportError> {
    let source = payload
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| ReportError::InvalidInput("status record is missing source".to_owned()))?;
    let state = payload
        .get("state")
        .and_then(Value::as_str)
        .ok_or_else(|| ReportError::InvalidInput("status record is missing state".to_owned()))?;
    let detail = payload
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let dropped_notifications = optional_u64(payload, "dropped_notifications")?;
    let dropped_paths = optional_u64(payload, "dropped_paths")?;
    let age_seconds = generated_at
        .saturating_sub(timestamp)
        .checked_div(1000)
        .unwrap_or_default()
        .min(u64::MAX as u128) as u64;
    Ok(ComponentHealth {
        source: source.to_owned(),
        state: state.to_owned(),
        last_observed_utc_unix_ms: timestamp,
        age_seconds,
        detail,
        dropped_notifications,
        dropped_paths,
    })
}

fn insert_component(
    components: &mut BTreeMap<String, ComponentHealth>,
    component: ComponentHealth,
) -> Result<(), ReportError> {
    if !components.contains_key(&component.source) && components.len() >= MAX_COMPONENTS {
        return Err(ReportError::LimitExceeded(format!(
            "more than {MAX_COMPONENTS} component sources in input logs"
        )));
    }
    match components.get(&component.source) {
        Some(previous)
            if previous.last_observed_utc_unix_ms > component.last_observed_utc_unix_ms => {}
        _ => {
            components.insert(component.source.clone(), component);
        }
    }
    Ok(())
}

fn optional_u64(payload: &Value, field: &str) -> Result<u64, ReportError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value.as_u64().ok_or_else(|| {
            ReportError::InvalidInput(format!("status field {field} must be an unsigned integer"))
        }),
    }
}

fn increment_count(counts: &mut BTreeMap<String, u64>, key: &str) {
    let count = counts.entry(key.to_owned()).or_default();
    *count = count.saturating_add(1);
}

fn utc_now_unix_ms() -> Result<u128, ReportError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(ReportError::Clock)?
        .as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{DetectionAlert, DetectionEvidence, DetectionStatus, Severity};
    use crate::event_log::EventLogWriter;
    use crate::fim::{FileEventType, FileIntegrityEvent, ScanCause};

    fn write_sample_log(path: &std::path::Path, state: &str, complete: bool) {
        let mut writer = EventLogWriter::create(path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(
                &DetectionStatus::new("process_inventory", "snapshot_only", None).unwrap(),
            )
            .unwrap();
        writer
            .write_status(&DetectionStatus::new("fim", state, None).unwrap())
            .unwrap();
        let event_sequence = writer
            .write_file_event(
                &FileIntegrityEvent {
                    timestamp_unix_ms: 2,
                    path: "/watched/sample.txt".to_owned(),
                    event_type: FileEventType::Created,
                    sha256: Some("b".repeat(64)),
                },
                ScanCause::PeriodicRescan,
            )
            .unwrap();
        let alert = DetectionAlert {
            rule_id: "fim.file_change".to_owned(),
            rule_version: 1,
            severity: Severity::Info,
            reason: "Synthetic observed change".to_owned(),
            timestamp_utc_unix_ms: 2,
            evidence: DetectionEvidence {
                source: "fim".to_owned(),
                scan_cause: Some("periodic_rescan".to_owned()),
                event_type: Some(FileEventType::Created),
                file_path: Some("/watched/sample.txt".to_owned()),
                sha256: Some("b".repeat(64)),
                process: None,
                process_snapshot_only: None,
            },
        };
        writer.write_alert(&alert, Some(event_sequence)).unwrap();
        writer.write_session_end(3, complete).unwrap();
    }

    #[test]
    fn summarizes_alerts_and_marks_degraded_sessions() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("session.jsonl");
        write_sample_log(&path, "degraded", false);

        let report = build_report(&[path]).unwrap();
        assert_eq!(report.alert_count, 1);
        assert_eq!(report.severity_counts.info, 1);
        assert_eq!(report.rule_counts["fim.file_change"], 1);
        assert_eq!(report.coverage_state, "degraded");
        assert_eq!(report.incomplete_sessions, 1);
        assert!(!report.alert_samples.is_empty());
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn completed_session_with_unsupported_source_is_limited_not_clean() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("session.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(&DetectionStatus::new("process_inventory", "unsupported", None).unwrap())
            .unwrap();
        writer.write_session_end(3, true).unwrap();

        let report = build_report(&[path]).unwrap();
        assert_eq!(report.coverage_state, "limited");
        assert_eq!(report.complete_sessions, 1);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("unsupported")));
    }
}
