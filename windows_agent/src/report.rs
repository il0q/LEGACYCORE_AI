use crate::event_log::{EventLogError, EventLogReader};
use crate::intelligence::coverage::{CounterObservation, LossAssessment, LossIndicator};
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_notifications: Option<CounterObservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_paths: Option<CounterObservation>,
    pub loss_assessment: LossAssessment,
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
        schema_version: 3,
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
    let mut has_missing_fim_status = false;
    let mut total_input_bytes = 0u64;

    for path in log_paths {
        let mut reader = EventLogReader::open(path)?;
        let mut previous_bytes_read = 0u64;
        let mut last_record_timestamp = None;
        let mut fim_status_seen = false;
        while let Some(record) = reader.next_record()? {
            last_record_timestamp = Some(record.timestamp_utc_unix_ms);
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
                    fim_status_seen |= component.source == "fim";
                    has_degraded_status |= component.state == "degraded"
                        || counter_is_positive_or_saturated(component.dropped_notifications)
                        || counter_is_positive_or_saturated(component.dropped_paths);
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
                            dropped_notifications: None,
                            dropped_paths: None,
                            loss_assessment: LossAssessment::no_evidence(),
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
                            dropped_notifications: None,
                            dropped_paths: None,
                            loss_assessment: if complete {
                                LossAssessment::no_evidence()
                            } else {
                                LossAssessment::Unknown {
                                    reason: "The session ended without a complete marker."
                                        .to_owned(),
                                    indicators: vec![LossIndicator::IncompleteSession],
                                }
                            },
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
        if !fim_status_seen {
            has_missing_fim_status = true;
            let timestamp = last_record_timestamp.unwrap_or(generated_at);
            insert_component(
                &mut latest_components,
                ComponentHealth {
                    source: "fim".to_owned(),
                    state: "unknown".to_owned(),
                    last_observed_utc_unix_ms: timestamp,
                    age_seconds: generated_at
                        .saturating_sub(timestamp)
                        .checked_div(1000)
                        .unwrap_or_default()
                        .min(u64::MAX as u128) as u64,
                    detail: Some("No FIM status was recorded in this event log.".to_owned()),
                    dropped_notifications: None,
                    dropped_paths: None,
                    loss_assessment: LossAssessment::Unknown {
                        reason: "FIM did not provide a usable coverage status, so loss cannot be assessed."
                            .to_owned(),
                        indicators: vec![LossIndicator::SourceUnavailable],
                    },
                },
            )?;
        }
        if reader.session_complete() {
            report.complete_sessions += 1;
        } else {
            report.incomplete_sessions += 1;
            let timestamp = last_record_timestamp.unwrap_or(generated_at);
            insert_component(
                &mut latest_components,
                ComponentHealth {
                    source: "event_log".to_owned(),
                    state: "incomplete".to_owned(),
                    last_observed_utc_unix_ms: timestamp,
                    age_seconds: generated_at
                        .saturating_sub(timestamp)
                        .checked_div(1000)
                        .unwrap_or_default()
                        .min(u64::MAX as u128) as u64,
                    detail: Some(
                        "The log lacks a successful complete session_end record; total event loss is unknown."
                            .to_owned(),
                    ),
                    dropped_notifications: None,
                    dropped_paths: None,
                    loss_assessment: LossAssessment::Unknown {
                        reason: "The session is incomplete, so total event loss is unknown."
                            .to_owned(),
                        indicators: vec![LossIndicator::IncompleteSession],
                    },
                },
            )?;
        }
    }

    for component in latest_components.values_mut() {
        if component.source == "fim"
            && component.state == "monitoring"
            && component.age_seconds as u128 * 1000 > FIM_STALE_AFTER_MS
        {
            component.state = "stale".to_owned();
            component.loss_assessment = LossAssessment::Unknown {
                reason: "The last FIM monitoring status is older than the freshness limit."
                    .to_owned(),
                indicators: vec![LossIndicator::SourceUnavailable],
            };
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
    if has_missing_fim_status {
        report.warnings.push(
            "One or more event logs contain no FIM status; FIM coverage and loss are unknown."
                .to_owned(),
        );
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
    let mut detail = payload
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let dropped_notifications = optional_counter(payload, "dropped_notifications")?;
    let dropped_paths = optional_counter(payload, "dropped_paths")?;
    if counter_is_positive_or_saturated(dropped_notifications)
        || counter_is_positive_or_saturated(dropped_paths)
    {
        let explanation =
            "Dropped notification/path counters are queue metrics, not counts of file changes lost.";
        match detail.as_mut() {
            Some(existing) => {
                existing.push(' ');
                existing.push_str(explanation);
            }
            None => detail = Some(explanation.to_owned()),
        }
    }
    if dropped_notifications.is_some_and(CounterObservation::is_saturated)
        || dropped_paths.is_some_and(CounterObservation::is_saturated)
    {
        let explanation = "A saturated counter is a lower bound; its exact total is unknown.";
        match detail.as_mut() {
            Some(existing) => {
                existing.push(' ');
                existing.push_str(explanation);
            }
            None => detail = Some(explanation.to_owned()),
        }
    }
    let loss_assessment =
        component_loss_assessment(source, state, dropped_notifications, dropped_paths);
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
        loss_assessment,
    })
}

fn component_loss_assessment(
    source: &str,
    state: &str,
    dropped_notifications: Option<CounterObservation>,
    dropped_paths: Option<CounterObservation>,
) -> LossAssessment {
    let indicators = counter_loss_indicators(dropped_notifications, dropped_paths);
    if state == "incomplete" {
        let mut indicators = indicators;
        indicators.push(LossIndicator::IncompleteSession);
        LossAssessment::Unknown {
            reason: "The session is incomplete, so total event loss is unknown.".to_owned(),
            indicators,
        }
    } else if state == "degraded" && indicators.is_empty() {
        LossAssessment::Unknown {
            reason: "The source reported degraded coverage without a positive loss counter."
                .to_owned(),
            indicators: vec![LossIndicator::SourceDegraded],
        }
    } else if source == "fim" && matches!(state, "unsupported" | "unavailable" | "unknown") {
        let mut indicators = indicators;
        indicators.push(LossIndicator::SourceUnavailable);
        LossAssessment::Unknown {
            reason: "FIM did not provide a usable coverage status, so loss cannot be assessed."
                .to_owned(),
            indicators,
        }
    } else if indicators.iter().any(is_saturated_counter_indicator) {
        LossAssessment::Unknown {
            reason: "A FIM queue counter saturated at u64::MAX; its exact total is unknown."
                .to_owned(),
            indicators,
        }
    } else if indicators.is_empty() {
        LossAssessment::no_evidence()
    } else {
        LossAssessment::Known { indicators }
    }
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

fn optional_counter(
    payload: &Value,
    field: &str,
) -> Result<Option<CounterObservation>, ReportError> {
    let value = match payload.get(field) {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            ReportError::InvalidInput(format!("status field {field} must be an unsigned integer"))
        })?),
    };
    let saturation_field = format!("{field}_saturated");
    let saturated = match payload.get(&saturation_field) {
        None | Some(Value::Null) => None,
        Some(value) => Some(value.as_bool().ok_or_else(|| {
            ReportError::InvalidInput(format!("status field {saturation_field} must be a boolean"))
        })?),
    };
    if value.is_none() && saturated.is_some() {
        return Err(ReportError::InvalidInput(format!(
            "{saturation_field} appears without {field}"
        )));
    }
    Ok(value.map(|value| CounterObservation::from_recorded_value(value, saturated)))
}

fn counter_is_positive_or_saturated(counter: Option<CounterObservation>) -> bool {
    matches!(
        counter,
        Some(CounterObservation::Exact { value: 1.. }) | Some(CounterObservation::Saturated { .. })
    )
}

fn counter_loss_indicators(
    dropped_notifications: Option<CounterObservation>,
    dropped_paths: Option<CounterObservation>,
) -> Vec<LossIndicator> {
    let mut indicators = Vec::new();
    if let Some(counter) = dropped_notifications {
        match counter {
            CounterObservation::Exact { value: 0 } => {}
            CounterObservation::Exact { value } => {
                indicators.push(LossIndicator::DroppedNotifications { count: value });
            }
            CounterObservation::Saturated { lower_bound } => {
                indicators.push(LossIndicator::DroppedNotificationsSaturated { lower_bound });
            }
        }
    }
    if let Some(counter) = dropped_paths {
        match counter {
            CounterObservation::Exact { value: 0 } => {}
            CounterObservation::Exact { value } => {
                indicators.push(LossIndicator::DroppedPaths { count: value });
            }
            CounterObservation::Saturated { lower_bound } => {
                indicators.push(LossIndicator::DroppedPathsSaturated { lower_bound });
            }
        }
    }
    indicators
}

fn is_saturated_counter_indicator(indicator: &LossIndicator) -> bool {
    matches!(
        indicator,
        LossIndicator::DroppedNotificationsSaturated { .. }
            | LossIndicator::DroppedPathsSaturated { .. }
    )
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
    use crate::fim::{FileEventType, FileIntegrityEvent, QueueOverflow, ScanCause};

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

    #[test]
    fn reports_preserve_absent_zero_and_positive_queue_counters() {
        let temp = tempfile::tempdir().unwrap();
        let cases = [
            ("absent", None, None),
            ("zero", Some(0), Some(0)),
            ("positive", Some(3), Some(2)),
        ];

        for (name, notifications, paths) in cases {
            let path = temp.path().join(format!("{name}.jsonl"));
            let mut writer = EventLogWriter::create(&path).unwrap();
            writer.write_session_start(1).unwrap();
            let state = if notifications.is_some_and(|count| count > 0) {
                "degraded"
            } else {
                "monitoring"
            };
            let mut status = DetectionStatus::new("fim", state, None).unwrap();
            if let (Some(notifications), Some(paths)) = (notifications, paths) {
                status = status.with_queue_counts(notifications, paths);
            }
            writer.write_status(&status).unwrap();
            writer.write_session_end(2, true).unwrap();

            let report = build_report(&[path]).unwrap();
            let fim = report
                .component_health
                .iter()
                .find(|component| component.source == "fim")
                .unwrap();
            assert_eq!(
                fim.dropped_notifications,
                notifications.map(|value| CounterObservation::Exact { value })
            );
            assert_eq!(
                fim.dropped_paths,
                paths.map(|value| CounterObservation::Exact { value })
            );

            let json = serde_json::to_value(fim).unwrap();
            assert_eq!(
                json.get("dropped_notifications")
                    .and_then(|value| value.get("value"))
                    .and_then(Value::as_u64),
                notifications
            );
            assert_eq!(
                json.get("dropped_paths")
                    .and_then(|value| value.get("value"))
                    .and_then(Value::as_u64),
                paths
            );
            match notifications {
                Some(count) if count > 0 => {
                    assert_eq!(json["loss_assessment"]["status"], "known");
                    assert!(fim
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.contains("not counts of file changes lost")));
                }
                _ => assert_eq!(json["loss_assessment"]["status"], "no_evidence"),
            }
            if notifications.is_some() {
                assert_eq!(json["dropped_notifications"]["state"], "exact");
            } else {
                assert!(json.get("dropped_notifications").is_none());
            }
        }
    }

    #[test]
    fn saturated_queue_counters_are_rendered_as_lower_bounds_with_unknown_loss() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("saturated.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(
                &DetectionStatus::new("fim", "degraded", None)
                    .unwrap()
                    .with_queue_overflow(QueueOverflow {
                        dropped_notifications: u64::MAX,
                        dropped_paths: u64::MAX,
                        dropped_notifications_saturated: true,
                        dropped_paths_saturated: true,
                    }),
            )
            .unwrap();
        writer.write_session_end(2, true).unwrap();

        let report = build_report(&[path]).unwrap();
        let fim = report
            .component_health
            .iter()
            .find(|component| component.source == "fim")
            .unwrap();
        assert_eq!(
            fim.dropped_notifications,
            Some(CounterObservation::Saturated {
                lower_bound: u64::MAX
            })
        );
        assert_eq!(
            fim.dropped_paths,
            Some(CounterObservation::Saturated {
                lower_bound: u64::MAX
            })
        );
        assert!(matches!(
            &fim.loss_assessment,
            LossAssessment::Unknown { .. }
        ));

        let json = serde_json::to_value(fim).unwrap();
        assert_eq!(json["dropped_notifications"]["state"], "saturated");
        assert_eq!(json["dropped_notifications"]["lower_bound"], u64::MAX);
        assert!(fim
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("exact total is unknown")));
    }

    #[test]
    fn degraded_status_without_a_drop_counter_reports_unknown_loss() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("degraded.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(
                &DetectionStatus::new("fim", "degraded", Some("watcher error".to_owned())).unwrap(),
            )
            .unwrap();
        writer.write_session_end(2, true).unwrap();

        let report = build_report(&[path]).unwrap();
        let fim = report
            .component_health
            .iter()
            .find(|component| component.source == "fim")
            .unwrap();
        assert_eq!(fim.dropped_notifications, None);
        assert_eq!(fim.dropped_paths, None);
        assert_eq!(
            serde_json::to_value(fim).unwrap()["loss_assessment"]["status"],
            "unknown"
        );
    }

    #[test]
    fn incomplete_session_report_marks_event_log_loss_unknown() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("incomplete.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(&DetectionStatus::new("fim", "monitoring", None).unwrap())
            .unwrap();

        let report = build_report(&[path]).unwrap();
        assert_eq!(report.incomplete_sessions, 1);
        let event_log = report
            .component_health
            .iter()
            .find(|component| component.source == "event_log")
            .unwrap();
        assert_eq!(event_log.state, "incomplete");
        assert!(matches!(
            &event_log.loss_assessment,
            LossAssessment::Unknown { .. }
        ));
    }

    #[test]
    fn missing_fim_status_is_reported_as_unknown_coverage() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("no-fim-status.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        writer.write_session_end(2, true).unwrap();

        let report = build_report(&[path]).unwrap();
        let fim = report
            .component_health
            .iter()
            .find(|component| component.source == "fim")
            .unwrap();
        assert_eq!(fim.state, "unknown");
        assert!(matches!(
            &fim.loss_assessment,
            LossAssessment::Unknown { .. }
        ));
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("FIM status")));
    }
}
