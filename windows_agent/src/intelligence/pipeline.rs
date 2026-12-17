use super::alert::{build_intelligence_alerts, AlertBuildError, IntelligenceAlert};
use super::behavior::{BehaviorAnalysis, BehaviorConfig, BehaviorEngine, BehaviorError};
use super::confidence::{ConfidenceAssessment, ConfidenceLevel};
use super::correlation::{correlate_events, CorrelationError, MAX_CORRELATIONS_PER_SESSION};
use super::coverage::{CoverageAssessment, CoverageSource, CoverageState, SourceCoverage};
use super::model::{EventCorrelation, EventReference, ModelError, SessionId, UnifiedEvent};
use crate::event_log::{EventLogError, EventLogReader, EventLogRecord, EVENT_LOG_SCHEMA_VERSION};
use crate::fim::{FileEventType, FileIntegrityEvent};
use crate::ProcessInfo;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const INTELLIGENCE_REPORT_SCHEMA_VERSION: u32 = 1;
const MAX_INPUT_LOGS: usize = 64;
const MAX_TOTAL_INPUT_BYTES: u64 = 512 * 1024 * 1024;
const MAX_RECORDS_PER_LOG: usize = 100_000;
const MAX_LEGACY_ALERT_SAMPLES: usize = 32;

#[derive(Debug)]
pub enum IntelligenceError {
    EventLog(EventLogError),
    Behavior(BehaviorError),
    Correlation(CorrelationError),
    AlertBuild(AlertBuildError),
    Model(ModelError),
    InvalidInput(String),
    LimitExceeded(String),
    Json(serde_json::Error),
    Clock(std::time::SystemTimeError),
}

impl fmt::Display for IntelligenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EventLog(error) => write!(formatter, "{error}"),
            Self::Behavior(error) => write!(formatter, "{error}"),
            Self::Correlation(error) => write!(formatter, "{error}"),
            Self::AlertBuild(error) => write!(formatter, "{error}"),
            Self::Model(error) => write!(formatter, "{error}"),
            Self::InvalidInput(message) => {
                write!(formatter, "invalid intelligence input: {message}")
            }
            Self::LimitExceeded(message) => {
                write!(formatter, "intelligence limit exceeded: {message}")
            }
            Self::Json(error) => write!(formatter, "could not encode intelligence data: {error}"),
            Self::Clock(error) => write!(formatter, "system clock error: {error}"),
        }
    }
}

impl Error for IntelligenceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::EventLog(error) => Some(error),
            Self::Behavior(error) => Some(error),
            Self::Correlation(error) => Some(error),
            Self::AlertBuild(error) => Some(error),
            Self::Model(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Clock(error) => Some(error),
            Self::InvalidInput(_) | Self::LimitExceeded(_) => None,
        }
    }
}

impl From<EventLogError> for IntelligenceError {
    fn from(error: EventLogError) -> Self {
        Self::EventLog(error)
    }
}

impl From<BehaviorError> for IntelligenceError {
    fn from(error: BehaviorError) -> Self {
        Self::Behavior(error)
    }
}

impl From<CorrelationError> for IntelligenceError {
    fn from(error: CorrelationError) -> Self {
        Self::Correlation(error)
    }
}

impl From<AlertBuildError> for IntelligenceError {
    fn from(error: AlertBuildError) -> Self {
        Self::AlertBuild(error)
    }
}

impl From<ModelError> for IntelligenceError {
    fn from(error: ModelError) -> Self {
        Self::Model(error)
    }
}

impl From<serde_json::Error> for IntelligenceError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<std::time::SystemTimeError> for IntelligenceError {
    fn from(error: std::time::SystemTimeError) -> Self {
        Self::Clock(error)
    }
}

#[derive(Debug, Serialize)]
pub struct IntelligenceReport {
    pub schema_version: u32,
    pub generated_at_utc_unix_ms: u128,
    pub source_log_count: usize,
    pub coverage_state: CoverageState,
    pub incomplete_sessions: usize,
    pub sessions: Vec<SessionIntelligenceReport>,
    pub interpretation: &'static str,
}

impl IntelligenceReport {
    pub fn has_incomplete_or_degraded_sessions(&self) -> bool {
        self.sessions.iter().any(|session| {
            !session.session_complete || session.coverage.state() == CoverageState::Degraded
        })
    }
}

#[derive(Debug, Serialize)]
pub struct SessionIntelligenceReport {
    pub session_id: SessionId,
    pub source_log_schema_version: u32,
    pub session_complete: bool,
    pub coverage: CoverageAssessment,
    pub confidence: ConfidenceAssessment,
    pub behavior: BehaviorAnalysis,
    pub correlations: Vec<EventCorrelation>,
    pub alerts: Vec<IntelligenceAlert>,
    pub legacy_alert_count: usize,
    pub legacy_alerts: Vec<LegacyAlertReference>,
    pub legacy_alerts_omitted: usize,
    pub data_loss: DataLossIndicators,
    pub limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct LegacyAlertReference {
    pub alert_record: EventReference,
    pub source_record: EventReference,
    pub rule_id: String,
    pub severity: String,
    pub evidence_source: String,
}

#[derive(Debug, Serialize)]
pub struct DataLossIndicators {
    pub dropped_notifications: u64,
    pub dropped_paths: u64,
    pub accepted_late_events: usize,
    pub rejected_late_events: usize,
    pub path_details_truncated: bool,
    pub correlations_truncated: bool,
    pub session_incomplete: bool,
}

#[derive(Default)]
struct StatusSummary {
    fim_seen: bool,
    fim_state: Option<String>,
    fim_degraded: bool,
    dropped_notifications: u64,
    dropped_paths: u64,
    process_seen: bool,
    process_state: Option<String>,
    process_statuses: BTreeMap<u64, RawProcessStatus>,
    event_log_degraded: bool,
}

struct RawProcessStatus {
    sequence: u64,
    timestamp: u128,
    state: String,
}

struct RawAlert {
    sequence: u64,
    timestamp: u128,
    source_sequence: u64,
    rule_id: String,
    severity: String,
    evidence_source: String,
    process: Option<ProcessInfo>,
}

pub fn analyze_event_logs(log_paths: &[PathBuf]) -> Result<IntelligenceReport, IntelligenceError> {
    analyze_event_logs_with_config(log_paths, BehaviorConfig::default())
}

pub fn analyze_event_logs_with_config(
    log_paths: &[PathBuf],
    config: BehaviorConfig,
) -> Result<IntelligenceReport, IntelligenceError> {
    if log_paths.is_empty() {
        return Err(IntelligenceError::InvalidInput(
            "at least one --event-log is required".to_owned(),
        ));
    }
    if log_paths.len() > MAX_INPUT_LOGS {
        return Err(IntelligenceError::LimitExceeded(format!(
            "at most {MAX_INPUT_LOGS} input logs are supported"
        )));
    }

    let behavior_engine = BehaviorEngine::new(config.clone())?;
    let mut total_input_bytes = 0u64;
    let mut sessions = Vec::with_capacity(log_paths.len());
    let mut session_ids = HashSet::new();

    for path in log_paths {
        let session = analyze_one_log(path, &behavior_engine, &config)?;
        total_input_bytes = total_input_bytes
            .checked_add(session.input_bytes)
            .ok_or_else(|| {
                IntelligenceError::LimitExceeded("aggregate input size overflow".to_owned())
            })?;
        if total_input_bytes > MAX_TOTAL_INPUT_BYTES {
            return Err(IntelligenceError::LimitExceeded(
                "aggregate input logs exceed 512 MiB".to_owned(),
            ));
        }
        if !session_ids.insert(session.report.session_id.clone()) {
            return Err(IntelligenceError::InvalidInput(
                "the same event-log session was supplied more than once".to_owned(),
            ));
        }
        sessions.push(session.report);
    }

    let generated_at = utc_now_unix_ms()?;
    let incomplete_sessions = sessions
        .iter()
        .filter(|session| !session.session_complete)
        .count();
    let coverage_state =
        aggregate_coverage(sessions.iter().map(|session| session.coverage.state()));
    Ok(IntelligenceReport {
        schema_version: INTELLIGENCE_REPORT_SCHEMA_VERSION,
        generated_at_utc_unix_ms: generated_at,
        source_log_count: log_paths.len(),
        coverage_state,
        incomplete_sessions,
        sessions,
        interpretation: "Local deterministic analysis of recorded observations; no alerts is not proof of system-wide safety.",
    })
}

struct AnalyzedLog {
    report: SessionIntelligenceReport,
    input_bytes: u64,
}

fn analyze_one_log(
    path: &std::path::Path,
    behavior_engine: &BehaviorEngine,
    config: &BehaviorConfig,
) -> Result<AnalyzedLog, IntelligenceError> {
    let mut reader = EventLogReader::open(path)?;
    let mut hasher = Sha256::new();
    let mut record_count = 0usize;
    let mut file_events = Vec::new();
    let mut alerts = Vec::new();
    let mut statuses = StatusSummary::default();

    while let Some(record) = reader.next_record()? {
        record_count = record_count.saturating_add(1);
        if record_count > MAX_RECORDS_PER_LOG {
            return Err(IntelligenceError::LimitExceeded(format!(
                "event log contains more than {MAX_RECORDS_PER_LOG} records"
            )));
        }
        hasher.update(serde_json::to_vec(&record)?);
        hasher.update(*b"\n");

        match record.record_type.as_str() {
            "fim_event" => {
                if file_events.len() >= config.max_events_per_session {
                    return Err(IntelligenceError::LimitExceeded(format!(
                        "event log contains more than {} FIM events",
                        config.max_events_per_session
                    )));
                }
                file_events.push((record.sequence, parse_file_event(&record)?));
            }
            "source_status" => collect_status(&record, &mut statuses)?,
            "alert" => {
                if alerts.len() >= config.max_events_per_session {
                    return Err(IntelligenceError::LimitExceeded(format!(
                        "event log contains more than {} alert records",
                        config.max_events_per_session
                    )));
                }
                alerts.push(parse_alert(&record)?);
            }
            "session_start" | "session_end" => {}
            other => {
                return Err(IntelligenceError::InvalidInput(format!(
                    "unsupported event-log record type {other:?}"
                )));
            }
        }
    }

    let input_bytes = reader.bytes_read();
    let session_complete = reader.session_complete();
    let digest = hasher.finalize();
    let session_id = SessionId::new(format!("log-{}", to_hex(&digest)))?;
    let process_targets = alerts
        .iter()
        .filter(|alert| alert.evidence_source == "process_inventory_snapshot")
        .map(|alert| alert.source_sequence)
        .collect::<HashSet<_>>();

    let mut events = Vec::with_capacity(file_events.len() + alerts.len() + process_targets.len());
    let mut behavior_events = Vec::with_capacity(file_events.len());
    for (sequence, event) in &file_events {
        let normalized = UnifiedEvent::from_file_event(
            EventReference::new(session_id.clone(), *sequence)?,
            event,
        )?;
        behavior_events.push(normalized.clone());
        events.push(normalized);
    }

    for target_sequence in process_targets {
        let status = statuses
            .process_statuses
            .get(&target_sequence)
            .ok_or_else(|| {
                IntelligenceError::InvalidInput(
                    "process alert refers to a missing snapshot status record".to_owned(),
                )
            })?;
        events.push(UnifiedEvent::from_source_status(
            EventReference::new(session_id.clone(), status.sequence)?,
            status.timestamp,
            "process_inventory".to_owned(),
            status.state.clone(),
        )?);
    }

    let mut legacy_alerts = Vec::with_capacity(alerts.len());
    for alert in &alerts {
        let reference = EventReference::new(session_id.clone(), alert.sequence)?;
        let source_reference = EventReference::new(session_id.clone(), alert.source_sequence)?;
        let normalized = UnifiedEvent::from_detection_alert(
            reference.clone(),
            alert.timestamp,
            alert.rule_id.clone(),
            alert.severity.clone(),
            alert.evidence_source.clone(),
            alert.process.as_ref(),
            None,
        )?
        .with_verified_explicit_link(source_reference.clone())?;
        events.push(normalized);
        legacy_alerts.push(LegacyAlertReference {
            alert_record: reference,
            source_record: source_reference,
            rule_id: alert.rule_id.clone(),
            severity: alert.severity.clone(),
            evidence_source: alert.evidence_source.clone(),
        });
    }

    if events.len() > config.max_events_per_session {
        return Err(IntelligenceError::LimitExceeded(format!(
            "normalized session has {} events; maximum is {}",
            events.len(),
            config.max_events_per_session
        )));
    }

    let base_coverage = build_source_coverage(&statuses, session_complete)?;
    let behavior =
        behavior_engine.analyze_session(&session_id, &behavior_events, &base_coverage)?;
    let correlation_analysis = correlate_events(
        &events,
        config.window_ms,
        config.max_path_bytes,
        MAX_CORRELATIONS_PER_SESSION,
    )?;
    let path_details_truncated = behavior
        .windows()
        .iter()
        .any(|window| window.path_details_truncated());
    let coverage = finalize_coverage(
        base_coverage,
        behavior.rejected_late_events(),
        path_details_truncated,
        correlation_analysis.truncated(),
    )?;
    let alerts = build_intelligence_alerts(
        &session_id,
        &behavior,
        &coverage,
        correlation_analysis.correlations(),
        &behavior_events,
    )?;
    let mut limitations = coverage.reasons().to_vec();
    if behavior_events.is_empty() {
        limitations.push(
            "No FIM events were available for behavioral analysis; inactivity cannot be inferred."
                .to_owned(),
        );
    }
    if behavior.rejected_late_events() > 0 {
        limitations.push(format!(
            "{} late FIM event(s) fell outside the configured allowance and were excluded.",
            behavior.rejected_late_events()
        ));
    }
    if path_details_truncated {
        limitations
            .push("One or more file paths exceeded the configured retention budget.".to_owned());
    }
    if correlation_analysis.truncated() {
        limitations
            .push("The correlation output or retained context-key budget was reached.".to_owned());
    }
    if !session_complete {
        limitations
            .push("The event log lacks a successful complete session_end record.".to_owned());
    }

    let confidence = overall_confidence(&alerts)?;
    let accepted_late_events = behavior.accepted_late_events();
    let rejected_late_events = behavior.rejected_late_events();
    let legacy_alert_count = legacy_alerts.len();
    let legacy_alerts_omitted = legacy_alert_count.saturating_sub(MAX_LEGACY_ALERT_SAMPLES);
    legacy_alerts.truncate(MAX_LEGACY_ALERT_SAMPLES);

    Ok(AnalyzedLog {
        input_bytes,
        report: SessionIntelligenceReport {
            session_id,
            source_log_schema_version: EVENT_LOG_SCHEMA_VERSION,
            session_complete,
            coverage,
            confidence,
            behavior,
            correlations: correlation_analysis.correlations().to_vec(),
            alerts,
            legacy_alert_count,
            legacy_alerts,
            legacy_alerts_omitted,
            data_loss: DataLossIndicators {
                dropped_notifications: statuses.dropped_notifications,
                dropped_paths: statuses.dropped_paths,
                accepted_late_events,
                rejected_late_events,
                path_details_truncated,
                correlations_truncated: correlation_analysis.truncated(),
                session_incomplete: !session_complete,
            },
            limitations,
        },
    })
}

fn parse_file_event(record: &EventLogRecord) -> Result<FileIntegrityEvent, IntelligenceError> {
    let event = record
        .payload
        .get("event")
        .ok_or_else(|| IntelligenceError::InvalidInput("FIM record has no event".to_owned()))?;
    let path = event
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| IntelligenceError::InvalidInput("FIM event path is invalid".to_owned()))?;
    let event_type = match event.get("event_type").and_then(Value::as_str) {
        Some("created") => FileEventType::Created,
        Some("modified") => FileEventType::Modified,
        Some("deleted") => FileEventType::Deleted,
        _ => {
            return Err(IntelligenceError::InvalidInput(
                "FIM event type is unsupported".to_owned(),
            ))
        }
    };
    let sha256 = event
        .get("sha256")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(FileIntegrityEvent {
        timestamp_unix_ms: record.timestamp_utc_unix_ms,
        path: path.to_owned(),
        event_type,
        sha256,
    })
}

fn collect_status(
    record: &EventLogRecord,
    summary: &mut StatusSummary,
) -> Result<(), IntelligenceError> {
    let source = required_str(&record.payload, "source")?;
    let state = required_str(&record.payload, "state")?;
    let dropped_notifications = optional_u64(&record.payload, "dropped_notifications")?;
    let dropped_paths = optional_u64(&record.payload, "dropped_paths")?;
    match source {
        "fim" => {
            summary.fim_seen = true;
            summary.fim_state = Some(state.to_owned());
            summary.dropped_notifications = dropped_notifications;
            summary.dropped_paths = dropped_paths;
            summary.fim_degraded |=
                state == "degraded" || dropped_notifications > 0 || dropped_paths > 0;
        }
        "process_inventory" => {
            summary.process_seen = true;
            summary.process_state = Some(state.to_owned());
            if state == "snapshot_only" {
                summary.process_statuses.insert(
                    record.sequence,
                    RawProcessStatus {
                        sequence: record.sequence,
                        timestamp: record.timestamp_utc_unix_ms,
                        state: state.to_owned(),
                    },
                );
            }
        }
        "event_log" if state == "degraded" => summary.event_log_degraded = true,
        _ => {}
    }
    Ok(())
}

fn parse_alert(record: &EventLogRecord) -> Result<RawAlert, IntelligenceError> {
    let evidence = record.payload.get("evidence").ok_or_else(|| {
        IntelligenceError::InvalidInput("alert has no evidence object".to_owned())
    })?;
    let evidence_source = required_str(evidence, "source")?.to_owned();
    let process = if evidence_source == "process_inventory_snapshot" {
        if evidence
            .get("process_snapshot_only")
            .and_then(Value::as_bool)
            != Some(true)
        {
            return Err(IntelligenceError::InvalidInput(
                "process alert is not marked snapshot-only".to_owned(),
            ));
        }
        Some(parse_process(evidence.get("process").ok_or_else(
            || IntelligenceError::InvalidInput("process alert lacks process evidence".to_owned()),
        )?)?)
    } else {
        None
    };
    let source_sequence = record.correlation_sequence.ok_or_else(|| {
        IntelligenceError::InvalidInput("alert lacks a source-record reference".to_owned())
    })?;
    Ok(RawAlert {
        sequence: record.sequence,
        timestamp: record.timestamp_utc_unix_ms,
        source_sequence,
        rule_id: required_str(&record.payload, "rule_id")?.to_owned(),
        severity: required_str(&record.payload, "severity")?.to_owned(),
        evidence_source,
        process,
    })
}

fn parse_process(value: &Value) -> Result<ProcessInfo, IntelligenceError> {
    let pid = required_u64(value, "pid")?;
    let parent_pid = required_u64(value, "parent_pid")?;
    let pid = u32::try_from(pid).map_err(|_| {
        IntelligenceError::InvalidInput("process PID exceeds the supported range".to_owned())
    })?;
    let parent_pid = u32::try_from(parent_pid).map_err(|_| {
        IntelligenceError::InvalidInput("parent PID exceeds the supported range".to_owned())
    })?;
    Ok(ProcessInfo {
        pid,
        parent_pid,
        executable_name: required_str(value, "executable_name")?.to_owned(),
    })
}

fn build_source_coverage(
    statuses: &StatusSummary,
    session_complete: bool,
) -> Result<CoverageAssessment, IntelligenceError> {
    let event_log_state = if session_complete && !statuses.event_log_degraded {
        CoverageState::Complete
    } else {
        CoverageState::Degraded
    };
    let event_log_detail = (event_log_state != CoverageState::Complete)
        .then(|| "The log is incomplete or recorded an event-log write failure.".to_owned());

    let fim_state = if !statuses.fim_seen {
        CoverageState::Unknown
    } else if statuses.fim_degraded || !session_complete {
        CoverageState::Degraded
    } else {
        match statuses.fim_state.as_deref() {
            Some("monitoring" | "stopped") => CoverageState::Complete,
            Some("unsupported" | "unavailable") => CoverageState::Unavailable,
            _ => CoverageState::Unknown,
        }
    };
    let fim_detail = match fim_state {
        CoverageState::Complete => None,
        _ if statuses.dropped_notifications > 0 || statuses.dropped_paths > 0 => Some(format!(
            "FIM reported {} dropped notification(s) and {} dropped path(s).",
            statuses.dropped_notifications, statuses.dropped_paths
        )),
        CoverageState::Unknown if !statuses.fim_seen => {
            Some("No FIM status was recorded in the event log.".to_owned())
        }
        CoverageState::Degraded if !session_complete => {
            Some("The session ended without a successful complete marker.".to_owned())
        }
        _ => Some("FIM did not report complete monitoring coverage.".to_owned()),
    };

    let process_state = if !statuses.process_seen {
        CoverageState::Unknown
    } else {
        match statuses.process_state.as_deref() {
            Some("snapshot_only") => CoverageState::Limited,
            Some("unsupported") => CoverageState::NotCollected,
            Some("degraded") => CoverageState::Degraded,
            _ => CoverageState::Unknown,
        }
    };
    let process_detail = match process_state {
        CoverageState::Limited => Some(
            "Only a point-in-time process inventory snapshot is recorded; later process activity is not observed."
                .to_owned(),
        ),
        CoverageState::NotCollected => {
            Some("Process inventory was unsupported on the source platform.".to_owned())
        }
        CoverageState::Degraded => Some("Process inventory reported degraded coverage.".to_owned()),
        CoverageState::Unknown => Some("Process inventory coverage is unknown.".to_owned()),
        _ => None,
    };

    let sources = vec![
        SourceCoverage::new(
            CoverageSource::EventLog,
            event_log_state,
            u64::from(event_log_state != CoverageState::Complete),
            event_log_detail,
        )?,
        SourceCoverage::new(
            CoverageSource::Fim,
            fim_state,
            statuses.dropped_notifications,
            fim_detail,
        )?,
        SourceCoverage::new(
            CoverageSource::ProcessInventorySnapshot,
            process_state,
            0,
            process_detail,
        )?,
        SourceCoverage::new(
            CoverageSource::ProcessActivity,
            CoverageState::NotCollected,
            0,
            Some(
                "No continuous process-activity source exists; process-to-file attribution is unavailable."
                    .to_owned(),
            ),
        )?,
    ];
    let state = aggregate_coverage(sources.iter().map(SourceCoverage::state));
    let reasons = vec![
        if session_complete {
            "The input log passed schema, sequence, and completion validation.".to_owned()
        } else {
            "The input log is incomplete; absence of records is not treated as inactivity."
                .to_owned()
        },
        if statuses.dropped_notifications > 0 || statuses.dropped_paths > 0 {
            "FIM reported dropped notifications or paths; transient changes may be missing."
                .to_owned()
        } else {
            "Source coverage reflects only telemetry represented in this log.".to_owned()
        },
    ];
    Ok(CoverageAssessment::new(state, sources, reasons)?)
}

fn finalize_coverage(
    base: CoverageAssessment,
    late_events_rejected: usize,
    path_details_truncated: bool,
    correlations_truncated: bool,
) -> Result<CoverageAssessment, IntelligenceError> {
    let analysis_degraded =
        late_events_rejected > 0 || path_details_truncated || correlations_truncated;
    let analysis_detail = analysis_degraded.then(|| {
        format!(
            "Analysis limitations: {late_events_rejected} late event(s) excluded; path details truncated={path_details_truncated}; correlations truncated={correlations_truncated}."
        )
    });
    let analysis_source = SourceCoverage::new(
        CoverageSource::IntelligenceAnalysis,
        if analysis_degraded {
            CoverageState::Degraded
        } else {
            CoverageState::Complete
        },
        late_events_rejected as u64,
        analysis_detail,
    )?;
    let mut sources = base.sources().to_vec();
    sources.push(analysis_source);
    let state = if analysis_degraded {
        CoverageState::Degraded
    } else {
        base.state()
    };
    let mut reasons = base.reasons().to_vec();
    if late_events_rejected > 0 {
        reasons.push(format!(
            "{late_events_rejected} late event(s) exceeded the configured allowance and were excluded."
        ));
    }
    if path_details_truncated {
        reasons.push("One or more paths or path details were not retained.".to_owned());
    }
    if correlations_truncated {
        reasons.push("Correlation output reached its configured resource limit.".to_owned());
    }
    Ok(CoverageAssessment::new(state, sources, reasons)?)
}

fn overall_confidence(
    alerts: &[IntelligenceAlert],
) -> Result<ConfidenceAssessment, IntelligenceError> {
    let Some(level) = alerts
        .iter()
        .map(|alert| alert.confidence.level())
        .min_by_key(|level| match level {
            ConfidenceLevel::Unknown => 0,
            ConfidenceLevel::Low => 1,
            ConfidenceLevel::Medium => 2,
            ConfidenceLevel::High => 3,
        })
    else {
        return Ok(ConfidenceAssessment::new(
            ConfidenceLevel::Unknown,
            Vec::new(),
            vec![
                "No behavior alert was produced; confidence in system safety cannot be inferred."
                    .to_owned(),
                "Process activity is not continuously monitored by the current event sources."
                    .to_owned(),
            ],
        )?);
    };
    let mut evidence = Vec::new();
    for alert in alerts {
        for reference in alert.confidence.evidence() {
            if !evidence.contains(reference) {
                evidence.push(reference.clone());
            }
        }
    }
    if evidence.len() > 32 {
        evidence.truncate(32);
    }
    Ok(ConfidenceAssessment::new(
        level,
        evidence,
        vec![
            "Overall confidence is the lowest confidence among generated behavior alerts."
                .to_owned(),
            "This assessment describes observed evidence only; it is not a safety verdict."
                .to_owned(),
        ],
    )?)
}

fn aggregate_coverage(states: impl Iterator<Item = CoverageState>) -> CoverageState {
    let mut state = CoverageState::Complete;
    for current in states {
        match current {
            CoverageState::Degraded | CoverageState::Unavailable => return CoverageState::Degraded,
            CoverageState::Limited | CoverageState::NotCollected => state = CoverageState::Limited,
            CoverageState::Unknown if state == CoverageState::Complete => {
                state = CoverageState::Unknown
            }
            CoverageState::Complete | CoverageState::Unknown => {}
        }
    }
    state
}

fn required_str<'a>(value: &'a Value, field: &str) -> Result<&'a str, IntelligenceError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            IntelligenceError::InvalidInput(format!("field {field} is missing or empty"))
        })
}

fn required_u64(value: &Value, field: &str) -> Result<u64, IntelligenceError> {
    value.get(field).and_then(Value::as_u64).ok_or_else(|| {
        IntelligenceError::InvalidInput(format!("field {field} is not an unsigned integer"))
    })
}

fn optional_u64(value: &Value, field: &str) -> Result<u64, IntelligenceError> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(0),
        Some(value) => value.as_u64().ok_or_else(|| {
            IntelligenceError::InvalidInput(format!("field {field} is not an unsigned integer"))
        }),
    }
}

fn utc_now_unix_ms() -> Result<u128, IntelligenceError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{DetectionAlert, DetectionEvidence, DetectionStatus, Severity};
    use crate::event_log::EventLogWriter;
    use crate::fim::ScanCause;
    use crate::ProcessInfo;

    fn write_legacy_log(path: &std::path::Path, complete: bool) {
        let mut writer = EventLogWriter::create(path).unwrap();
        writer.write_session_start(1_000).unwrap();
        writer
            .write_status(&DetectionStatus::new("process_inventory", "unsupported", None).unwrap())
            .unwrap();
        writer
            .write_status(&DetectionStatus::new("fim", "monitoring", None).unwrap())
            .unwrap();
        let source_sequence = writer
            .write_file_event(
                &FileIntegrityEvent {
                    timestamp_unix_ms: 1_100,
                    path: "/watched/file.txt".to_owned(),
                    event_type: FileEventType::Modified,
                    sha256: Some("a".repeat(64)),
                },
                ScanCause::PeriodicRescan,
            )
            .unwrap();
        writer
            .write_alert(
                &DetectionAlert {
                    rule_id: "fim.file_change".to_owned(),
                    rule_version: 1,
                    severity: Severity::Info,
                    reason: "Observed file change".to_owned(),
                    timestamp_utc_unix_ms: 1_100,
                    evidence: DetectionEvidence {
                        source: "fim".to_owned(),
                        scan_cause: Some("periodic_rescan".to_owned()),
                        event_type: Some(FileEventType::Modified),
                        file_path: Some("/watched/file.txt".to_owned()),
                        sha256: Some("a".repeat(64)),
                        process: None,
                        process_snapshot_only: None,
                    },
                },
                Some(source_sequence),
            )
            .unwrap();
        if complete {
            writer.write_session_end(1_200, true).unwrap();
        }
    }

    fn write_burst_log(path: &std::path::Path) {
        let mut writer = EventLogWriter::create(path).unwrap();
        writer.write_session_start(1).unwrap();
        writer
            .write_status(&DetectionStatus::new("process_inventory", "unsupported", None).unwrap())
            .unwrap();
        writer
            .write_status(&DetectionStatus::new("fim", "monitoring", None).unwrap())
            .unwrap();

        for window in 0..8u128 {
            writer
                .write_file_event(
                    &FileIntegrityEvent {
                        timestamp_unix_ms: window * 60_000 + 1,
                        path: format!("/baseline/{window}.txt"),
                        event_type: FileEventType::Modified,
                        sha256: Some(format!("{window:064x}")),
                    },
                    ScanCause::PeriodicRescan,
                )
                .unwrap();
        }
        for window in 8..13u128 {
            for event in 0..7u128 {
                let event_id = window * 7 + event;
                writer
                    .write_file_event(
                        &FileIntegrityEvent {
                            timestamp_unix_ms: window * 60_000 + event + 1,
                            path: format!("/burst/{window}-{}.txt", event % 3),
                            event_type: FileEventType::Modified,
                            sha256: Some(format!("{event_id:064x}")),
                        },
                        ScanCause::PeriodicRescan,
                    )
                    .unwrap();
            }
        }
        writer.write_session_end(800_000, true).unwrap();
    }

    fn write_process_alert_log(path: &std::path::Path) {
        let mut writer = EventLogWriter::create(path).unwrap();
        writer.write_session_start(1).unwrap();
        let process_status = writer
            .write_status(
                &DetectionStatus::new("process_inventory", "snapshot_only", None).unwrap(),
            )
            .unwrap();
        writer
            .write_status(&DetectionStatus::new("fim", "monitoring", None).unwrap())
            .unwrap();
        writer
            .write_file_event(
                &FileIntegrityEvent {
                    timestamp_unix_ms: 1_100,
                    path: "/watched/file.txt".to_owned(),
                    event_type: FileEventType::Modified,
                    sha256: Some("c".repeat(64)),
                },
                ScanCause::PeriodicRescan,
            )
            .unwrap();
        writer
            .write_alert(
                &DetectionAlert {
                    rule_id: "process.example".to_owned(),
                    rule_version: 1,
                    severity: Severity::High,
                    reason: "Synthetic process snapshot match".to_owned(),
                    timestamp_utc_unix_ms: 1_100,
                    evidence: DetectionEvidence {
                        source: "process_inventory_snapshot".to_owned(),
                        scan_cause: None,
                        event_type: None,
                        file_path: None,
                        sha256: None,
                        process: Some(ProcessInfo {
                            pid: 42,
                            parent_pid: 1,
                            executable_name: "sample.exe".to_owned(),
                        }),
                        process_snapshot_only: Some(true),
                    },
                },
                Some(process_status),
            )
            .unwrap();
        writer.write_session_end(1_200, true).unwrap();
    }

    #[test]
    fn analyzes_phase_four_logs_and_preserves_verified_source_references() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("legacy-session.jsonl");
        write_legacy_log(&path, true);

        let report = analyze_event_logs(&[path]).unwrap();
        assert_eq!(report.schema_version, INTELLIGENCE_REPORT_SCHEMA_VERSION);
        assert_eq!(report.sessions.len(), 1);
        let session = &report.sessions[0];
        assert!(session.session_complete);
        assert_eq!(session.source_log_schema_version, EVENT_LOG_SCHEMA_VERSION);
        assert_eq!(session.legacy_alert_count, 1);
        assert_eq!(session.legacy_alerts.len(), 1);
        assert_eq!(
            session.legacy_alerts[0].source_record.event_sequence(),
            session.legacy_alerts[0]
                .alert_record
                .event_sequence()
                .saturating_sub(1)
        );
        assert!(session.correlations.iter().any(|correlation| {
            correlation.strength() == super::super::model::CorrelationStrength::Direct
        }));
        assert_eq!(session.coverage.state(), CoverageState::Limited);
        assert_eq!(session.confidence.level(), ConfidenceLevel::Unknown);
    }

    #[test]
    fn incomplete_logs_are_analyzed_with_degraded_coverage_not_safety_claims() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("incomplete-session.jsonl");
        write_legacy_log(&path, false);

        let report = analyze_event_logs(&[path]).unwrap();
        let session = &report.sessions[0];
        assert!(!session.session_complete);
        assert_eq!(session.coverage.state(), CoverageState::Degraded);
        assert!(session.data_loss.session_incomplete);
        assert!(session
            .limitations
            .iter()
            .any(|limitation| limitation.contains("incomplete")));
        assert!(report.has_incomplete_or_degraded_sessions());
    }

    #[test]
    fn corrupt_logs_fail_closed_instead_of_returning_a_clean_report() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("corrupt-session.jsonl");
        std::fs::write(&path, b"{not-json}\n").unwrap();

        assert!(matches!(
            analyze_event_logs(&[path]),
            Err(IntelligenceError::EventLog(_))
        ));
    }

    #[test]
    fn repeated_anomalous_windows_are_deduplicated_with_exact_counts_and_bounded_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("burst-session.jsonl");
        write_burst_log(&path);

        let report = analyze_event_logs(&[path]).unwrap();
        let session = &report.sessions[0];
        let alert = session
            .alerts
            .iter()
            .find(|alert| alert.rule_id == "behavior.unusual_file_change_burst")
            .unwrap();

        assert_eq!(alert.risk.score(), 80);
        assert_eq!(alert.risk.level(), super::super::risk::RiskLevel::Critical);
        assert_eq!(alert.repeat_count, 5);
        assert_eq!(alert.event_count, 35);
        assert_eq!(alert.evidence.len(), 32);
        assert_eq!(alert.omitted_evidence_references, 3);
        assert!(alert
            .evidence
            .iter()
            .all(|evidence| evidence.event().session_id() == &session.session_id));
        assert_eq!(
            session
                .alerts
                .iter()
                .filter(|candidate| candidate.rule_id == "behavior.unusual_file_change_burst")
                .count(),
            1
        );
    }

    #[test]
    fn process_snapshot_and_file_events_are_never_joined_as_direct_or_causal() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("process-session.jsonl");
        write_process_alert_log(&path);

        let report = analyze_event_logs(&[path]).unwrap();
        let session = &report.sessions[0];
        let process_alert = session
            .legacy_alerts
            .iter()
            .find(|alert| alert.evidence_source == "process_inventory_snapshot")
            .unwrap();
        let correlations = &session.correlations;
        assert!(correlations.iter().any(|correlation| {
            correlation.strength() == super::super::model::CorrelationStrength::Direct
                && correlation.left().event() == &process_alert.alert_record
                && correlation.right().event() == &process_alert.source_record
        }));
        assert!(correlations.iter().any(|correlation| {
            ((correlation.left().event().event_sequence() == 4
                && correlation.right().event() == &process_alert.alert_record)
                || (correlation.right().event().event_sequence() == 4
                    && correlation.left().event() == &process_alert.alert_record))
                && correlation.strength() == super::super::model::CorrelationStrength::Temporal
        }));
        assert!(correlations.iter().all(|correlation| {
            correlation.strength() != super::super::model::CorrelationStrength::Direct
                || (correlation.left().event() == &process_alert.alert_record
                    && correlation.right().event() == &process_alert.source_record)
        }));
    }
}
