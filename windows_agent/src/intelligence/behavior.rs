use super::coverage::{CoverageAssessment, CoverageSource, CoverageState};
use super::model::{EventReference, FileObservation, SessionId, UnifiedEvent, UnifiedEventKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

const DEFAULT_WINDOW_MS: u128 = 60_000;
const DEFAULT_ALLOWED_LATENESS_MS: u128 = 5_000;
const DEFAULT_WARMUP_WINDOWS: usize = 8;
const DEFAULT_MAX_EVENTS: usize = 10_000;
const DEFAULT_MAX_BASELINE_WINDOWS: usize = 64;
const DEFAULT_MAX_UNIQUE_PATHS_PER_WINDOW: usize = 1_024;
const DEFAULT_MAX_EVIDENCE_REFERENCES: usize = 32;
const DEFAULT_MAX_PATH_BYTES: usize = 32 * 1024;
const DEFAULT_MAX_RETAINED_PATH_BYTES: usize = 16 * 1024 * 1024;
const MAX_CONFIGURED_WINDOW_MS: u128 = 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BehaviorError {
    InvalidConfig(&'static str),
    TooManyEvents { actual: usize, maximum: usize },
    EventFromDifferentSession,
    ConflictingEventReference(u64),
}

impl fmt::Display for BehaviorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => {
                write!(
                    formatter,
                    "invalid behavior analysis configuration: {message}"
                )
            }
            Self::TooManyEvents { actual, maximum } => write!(
                formatter,
                "behavior analysis input has {actual} events; maximum is {maximum}"
            ),
            Self::EventFromDifferentSession => {
                formatter.write_str("behavior analysis input contains a different session ID")
            }
            Self::ConflictingEventReference(sequence) => write!(
                formatter,
                "session contains conflicting events for sequence {sequence}"
            ),
        }
    }
}

impl Error for BehaviorError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BehaviorConfig {
    pub window_ms: u128,
    pub allowed_lateness_ms: u128,
    pub warmup_windows: usize,
    pub minimum_burst_excess: u64,
    pub minimum_burst_distinct_paths: usize,
    pub repeated_path_threshold: u64,
    pub max_events_per_session: usize,
    pub max_unique_paths_per_window: usize,
    pub max_baseline_windows: usize,
    pub max_evidence_references: usize,
    pub max_path_bytes: usize,
    /// Budget for UTF-8 payload bytes in unique path keys retained by window maps.
    ///
    /// This does not account for allocator capacity or map nodes, counters,
    /// evidence references, input events, or result buffers.
    pub max_retained_path_bytes: usize,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            window_ms: DEFAULT_WINDOW_MS,
            allowed_lateness_ms: DEFAULT_ALLOWED_LATENESS_MS,
            warmup_windows: DEFAULT_WARMUP_WINDOWS,
            minimum_burst_excess: 5,
            minimum_burst_distinct_paths: 3,
            repeated_path_threshold: 3,
            max_events_per_session: DEFAULT_MAX_EVENTS,
            max_unique_paths_per_window: DEFAULT_MAX_UNIQUE_PATHS_PER_WINDOW,
            max_baseline_windows: DEFAULT_MAX_BASELINE_WINDOWS,
            max_evidence_references: DEFAULT_MAX_EVIDENCE_REFERENCES,
            max_path_bytes: DEFAULT_MAX_PATH_BYTES,
            max_retained_path_bytes: DEFAULT_MAX_RETAINED_PATH_BYTES,
        }
    }
}

impl BehaviorConfig {
    fn validate(&self) -> Result<(), BehaviorError> {
        if self.window_ms == 0 || self.window_ms > MAX_CONFIGURED_WINDOW_MS {
            return Err(BehaviorError::InvalidConfig(
                "window_ms must be between 1 ms and 24 hours",
            ));
        }
        if self.allowed_lateness_ms > self.window_ms {
            return Err(BehaviorError::InvalidConfig(
                "allowed_lateness_ms must not exceed window_ms",
            ));
        }
        if !(3..=128).contains(&self.warmup_windows) {
            return Err(BehaviorError::InvalidConfig(
                "warmup_windows must be between 3 and 128",
            ));
        }
        if self.minimum_burst_excess == 0 || self.minimum_burst_distinct_paths < 2 {
            return Err(BehaviorError::InvalidConfig(
                "burst thresholds must require positive excess and at least two paths",
            ));
        }
        if self.repeated_path_threshold < 2 {
            return Err(BehaviorError::InvalidConfig(
                "repeated_path_threshold must be at least 2",
            ));
        }
        if self.max_events_per_session == 0 || self.max_events_per_session > 10_000 {
            return Err(BehaviorError::InvalidConfig(
                "max_events_per_session must be between 1 and 10000",
            ));
        }
        if self.max_unique_paths_per_window == 0
            || self.max_unique_paths_per_window > self.max_events_per_session
        {
            return Err(BehaviorError::InvalidConfig(
                "max_unique_paths_per_window must fit within the event limit",
            ));
        }
        if self.max_baseline_windows < self.warmup_windows || self.max_baseline_windows > 1_024 {
            return Err(BehaviorError::InvalidConfig(
                "max_baseline_windows must cover warm-up and be at most 1024",
            ));
        }
        if self.max_evidence_references == 0 || self.max_evidence_references > 32 {
            return Err(BehaviorError::InvalidConfig(
                "max_evidence_references must be between 1 and 32",
            ));
        }
        if self.max_path_bytes == 0 || self.max_path_bytes > 64 * 1024 {
            return Err(BehaviorError::InvalidConfig(
                "max_path_bytes must be between 1 and 65536",
            ));
        }
        if self.max_retained_path_bytes == 0 || self.max_retained_path_bytes > 64 * 1024 * 1024 {
            return Err(BehaviorError::InvalidConfig(
                "max_retained_path_bytes must be between 1 byte and 64 MiB",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BehaviorEngine {
    config: BehaviorConfig,
}

impl BehaviorEngine {
    pub fn new(config: BehaviorConfig) -> Result<Self, BehaviorError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Analyzes one bounded session. The baseline exists only for this call and is never persisted.
    pub fn analyze_session(
        &self,
        session_id: &SessionId,
        events: &[UnifiedEvent],
        coverage: &CoverageAssessment,
    ) -> Result<BehaviorAnalysis, BehaviorError> {
        if events.len() > self.config.max_events_per_session {
            return Err(BehaviorError::TooManyEvents {
                actual: events.len(),
                maximum: self.config.max_events_per_session,
            });
        }

        let mut ordered = Vec::with_capacity(events.len());
        for event in events {
            if event.reference().session_id() != session_id {
                return Err(BehaviorError::EventFromDifferentSession);
            }
            ordered.push(event);
        }
        ordered.sort_by_key(|event| event.reference().event_sequence());

        let mut unique_events: Vec<&UnifiedEvent> = Vec::with_capacity(ordered.len());
        let mut duplicate_events = 0usize;
        for event in ordered {
            if let Some(previous) = unique_events.last() {
                if previous.reference().event_sequence() == event.reference().event_sequence() {
                    if *previous == event {
                        duplicate_events = duplicate_events.saturating_add(1);
                        continue;
                    }
                    return Err(BehaviorError::ConflictingEventReference(
                        event.reference().event_sequence(),
                    ));
                }
            }
            unique_events.push(event);
        }

        let fim_source = coverage
            .sources()
            .iter()
            .find(|source| source.source() == CoverageSource::Fim);
        let fim_coverage_state = fim_source.map_or(CoverageState::Unknown, |source| source.state());
        let fim_complete = fim_source.is_some_and(|source| {
            source.state() == CoverageState::Complete && source.loss_assessment().is_no_evidence()
        });

        let mut windows = BTreeMap::<u128, WindowAccumulator>::new();
        let mut max_file_timestamp = None::<u128>;
        let mut file_events_observed = 0usize;
        let mut file_events_analyzed = 0usize;
        let mut ignored_non_file_events = 0usize;
        let mut accepted_late_events = 0usize;
        let mut rejected_late_events = 0usize;
        let mut rejected_late_windows = BTreeSet::new();
        let mut retained_path_key_bytes = 0usize;

        for event in unique_events {
            let UnifiedEventKind::FileChange(file) = event.kind() else {
                ignored_non_file_events = ignored_non_file_events.saturating_add(1);
                continue;
            };
            file_events_observed = file_events_observed.saturating_add(1);
            let timestamp = event.observed_at_utc_unix_ms();

            if let Some(max_timestamp) = max_file_timestamp {
                if timestamp < max_timestamp.saturating_sub(self.config.allowed_lateness_ms) {
                    rejected_late_events = rejected_late_events.saturating_add(1);
                    rejected_late_windows.insert(timestamp / self.config.window_ms);
                    continue;
                }
                if timestamp < max_timestamp {
                    accepted_late_events = accepted_late_events.saturating_add(1);
                }
                max_file_timestamp = Some(max_timestamp.max(timestamp));
            } else {
                max_file_timestamp = Some(timestamp);
            }

            file_events_analyzed = file_events_analyzed.saturating_add(1);
            let window_start = (timestamp / self.config.window_ms) * self.config.window_ms;
            windows.entry(window_start).or_default().observe(
                file,
                event.reference(),
                &self.config,
                &mut retained_path_key_bytes,
            );
        }

        let path_details_truncated = windows.values().any(|window| window.path_details_truncated);
        let analysis_coverage_state = if rejected_late_events > 0 || path_details_truncated {
            CoverageState::Degraded
        } else if fim_source.is_none() {
            CoverageState::Unknown
        } else if !fim_complete {
            fim_coverage_state
        } else {
            coverage.state()
        };

        let mut baseline = VecDeque::<u64>::with_capacity(self.config.max_baseline_windows);
        let mut baseline_evicted_windows = 0usize;
        let mut analyses = Vec::with_capacity(windows.len());

        for (window_start, accumulator) in windows {
            let baseline_status = baseline_status(&baseline, &self.config);
            let threshold = match baseline_status {
                BaselineStatus::Ready {
                    anomaly_threshold, ..
                } => Some(anomaly_threshold),
                BaselineStatus::WarmingUp { .. } => None,
            };
            let repeated_path_finding = accumulator.repeated_path_finding(&self.config);
            let burst_is_anomalous = threshold.is_some_and(|threshold| {
                accumulator.event_count > threshold
                    && accumulator.unique_path_count() >= self.config.minimum_burst_distinct_paths
            });
            let window_is_reliable = fim_complete
                && rejected_late_events == 0
                && !accumulator.path_details_truncated
                && !rejected_late_windows.contains(&(window_start / self.config.window_ms));

            let mut findings = Vec::with_capacity(2);
            if let Some(finding) = repeated_path_finding {
                findings.push(finding);
            }
            if burst_is_anomalous {
                findings.push(BehaviorFinding {
                    pattern: BehaviorPattern::UnusualFileChangeBurst,
                    event_count: accumulator.event_count,
                    distinct_paths: accumulator.unique_path_count(),
                    evidence: accumulator.burst_evidence(self.config.max_evidence_references),
                    reliability: if window_is_reliable {
                        FindingReliability::Supported
                    } else {
                        FindingReliability::Provisional
                    },
                    reason: "file-change volume exceeded the local active-window baseline"
                        .to_owned(),
                });
            }

            let window_end = window_start.saturating_add(self.config.window_ms);
            analyses.push(WindowAnalysis {
                window_start_utc_unix_ms: window_start,
                window_end_utc_unix_ms: window_end,
                event_count: accumulator.event_count,
                unique_paths_lower_bound: accumulator.unique_path_count(),
                repeated_path_events: accumulator.repeated_path_events(),
                baseline: baseline_status,
                coverage_state: analysis_coverage_state,
                fim_coverage_state,
                path_details_truncated: accumulator.path_details_truncated,
                evidence_sample_truncated: accumulator.evidence_sample_truncated,
                findings,
            });

            if fim_complete
                && rejected_late_events == 0
                && !accumulator.path_details_truncated
                && !burst_is_anomalous
            {
                if baseline.len() == self.config.max_baseline_windows {
                    baseline.pop_front();
                    baseline_evicted_windows = baseline_evicted_windows.saturating_add(1);
                }
                baseline.push_back(accumulator.event_count);
            }
        }

        Ok(BehaviorAnalysis {
            session_id: session_id.clone(),
            input_event_count: events.len(),
            file_events_observed,
            file_events_analyzed,
            duplicate_events,
            ignored_non_file_events,
            accepted_late_events,
            rejected_late_events,
            baseline_evicted_windows,
            coverage_state: analysis_coverage_state,
            fim_coverage_state,
            windows: analyses,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BehaviorAnalysis {
    session_id: SessionId,
    input_event_count: usize,
    file_events_observed: usize,
    file_events_analyzed: usize,
    duplicate_events: usize,
    ignored_non_file_events: usize,
    accepted_late_events: usize,
    rejected_late_events: usize,
    baseline_evicted_windows: usize,
    coverage_state: CoverageState,
    fim_coverage_state: CoverageState,
    windows: Vec<WindowAnalysis>,
}

impl BehaviorAnalysis {
    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn input_event_count(&self) -> usize {
        self.input_event_count
    }

    pub fn file_events_observed(&self) -> usize {
        self.file_events_observed
    }

    pub fn file_events_analyzed(&self) -> usize {
        self.file_events_analyzed
    }

    pub fn duplicate_events(&self) -> usize {
        self.duplicate_events
    }

    pub fn ignored_non_file_events(&self) -> usize {
        self.ignored_non_file_events
    }

    pub fn accepted_late_events(&self) -> usize {
        self.accepted_late_events
    }

    pub fn rejected_late_events(&self) -> usize {
        self.rejected_late_events
    }

    pub fn baseline_evicted_windows(&self) -> usize {
        self.baseline_evicted_windows
    }

    pub fn coverage_state(&self) -> CoverageState {
        self.coverage_state
    }

    pub fn fim_coverage_state(&self) -> CoverageState {
        self.fim_coverage_state
    }

    pub fn windows(&self) -> &[WindowAnalysis] {
        &self.windows
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WindowAnalysis {
    window_start_utc_unix_ms: u128,
    window_end_utc_unix_ms: u128,
    event_count: u64,
    unique_paths_lower_bound: usize,
    repeated_path_events: u64,
    baseline: BaselineStatus,
    coverage_state: CoverageState,
    fim_coverage_state: CoverageState,
    path_details_truncated: bool,
    evidence_sample_truncated: bool,
    findings: Vec<BehaviorFinding>,
}

impl WindowAnalysis {
    pub fn window_start_utc_unix_ms(&self) -> u128 {
        self.window_start_utc_unix_ms
    }

    pub fn window_end_utc_unix_ms(&self) -> u128 {
        self.window_end_utc_unix_ms
    }

    pub fn event_count(&self) -> u64 {
        self.event_count
    }

    pub fn unique_paths_lower_bound(&self) -> usize {
        self.unique_paths_lower_bound
    }

    pub fn repeated_path_events(&self) -> u64 {
        self.repeated_path_events
    }

    pub fn baseline(&self) -> &BaselineStatus {
        &self.baseline
    }

    pub fn coverage_state(&self) -> CoverageState {
        self.coverage_state
    }

    pub fn fim_coverage_state(&self) -> CoverageState {
        self.fim_coverage_state
    }

    pub fn path_details_truncated(&self) -> bool {
        self.path_details_truncated
    }

    pub fn evidence_sample_truncated(&self) -> bool {
        self.evidence_sample_truncated
    }

    pub fn findings(&self) -> &[BehaviorFinding] {
        &self.findings
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum BaselineStatus {
    WarmingUp {
        samples_seen: usize,
        samples_required: usize,
    },
    Ready {
        samples_seen: usize,
        median_events: u64,
        median_absolute_deviation: u64,
        anomaly_threshold: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorPattern {
    RepeatedPathActivity,
    UnusualFileChangeBurst,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingReliability {
    Observed,
    Provisional,
    Supported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BehaviorFinding {
    pattern: BehaviorPattern,
    event_count: u64,
    distinct_paths: usize,
    evidence: Vec<EventReference>,
    reliability: FindingReliability,
    reason: String,
}

impl BehaviorFinding {
    pub fn pattern(&self) -> BehaviorPattern {
        self.pattern
    }

    pub fn event_count(&self) -> u64 {
        self.event_count
    }

    pub fn distinct_paths(&self) -> usize {
        self.distinct_paths
    }

    pub fn evidence(&self) -> &[EventReference] {
        &self.evidence
    }

    pub fn reliability(&self) -> FindingReliability {
        self.reliability
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

#[derive(Debug, Default)]
struct WindowAccumulator {
    event_count: u64,
    paths: BTreeMap<String, PathCounter>,
    evidence_sample: Vec<EventReference>,
    unique_path_evidence: Vec<EventReference>,
    path_details_truncated: bool,
    evidence_sample_truncated: bool,
}

impl WindowAccumulator {
    fn observe(
        &mut self,
        file: &FileObservation,
        reference: &EventReference,
        config: &BehaviorConfig,
        retained_path_key_bytes: &mut usize,
    ) {
        self.event_count = self.event_count.saturating_add(1);
        if self.evidence_sample.len() < config.max_evidence_references {
            self.evidence_sample.push(reference.clone());
        } else {
            self.evidence_sample_truncated = true;
        }

        let path = file.path();
        if path.len() > config.max_path_bytes {
            self.path_details_truncated = true;
            return;
        }

        if let Some(counter) = self.paths.get_mut(path) {
            counter.event_count = counter.event_count.saturating_add(1);
            if counter.second_reference.is_none() {
                counter.second_reference = Some(reference.clone());
            }
        } else if self.paths.len() < config.max_unique_paths_per_window
            && path.len()
                <= config
                    .max_retained_path_bytes
                    .saturating_sub(*retained_path_key_bytes)
        {
            self.paths.insert(
                path.to_owned(),
                PathCounter {
                    event_count: 1,
                    first_reference: reference.clone(),
                    second_reference: None,
                },
            );
            *retained_path_key_bytes = (*retained_path_key_bytes).saturating_add(path.len());
            if self.unique_path_evidence.len() < config.max_evidence_references {
                self.unique_path_evidence.push(reference.clone());
            } else {
                self.evidence_sample_truncated = true;
            }
        } else {
            self.path_details_truncated = true;
        }
    }

    fn unique_path_count(&self) -> usize {
        self.paths.len()
    }

    fn repeated_path_events(&self) -> u64 {
        self.paths
            .values()
            .map(|path| path.event_count.saturating_sub(1))
            .fold(0, u64::saturating_add)
    }

    fn repeated_path_finding(&self, config: &BehaviorConfig) -> Option<BehaviorFinding> {
        let matching_paths: Vec<_> = self
            .paths
            .values()
            .filter(|path| path.event_count >= config.repeated_path_threshold)
            .collect();
        if matching_paths.is_empty() {
            return None;
        }

        let event_count = matching_paths
            .iter()
            .map(|path| path.event_count)
            .fold(0, u64::saturating_add);
        let mut evidence = Vec::with_capacity(config.max_evidence_references);
        for path in &matching_paths {
            for reference in [&path.first_reference, path.second_reference.as_ref()?] {
                if evidence.len() == config.max_evidence_references {
                    break;
                }
                evidence.push(reference.clone());
            }
            if evidence.len() == config.max_evidence_references {
                break;
            }
        }
        Some(BehaviorFinding {
            pattern: BehaviorPattern::RepeatedPathActivity,
            event_count,
            distinct_paths: matching_paths.len(),
            evidence,
            reliability: FindingReliability::Observed,
            reason: "the same path was observed repeatedly within one time window".to_owned(),
        })
    }

    fn burst_evidence(&self, maximum: usize) -> Vec<EventReference> {
        let mut evidence = Vec::with_capacity(maximum);
        for reference in self
            .unique_path_evidence
            .iter()
            .chain(self.evidence_sample.iter())
        {
            if evidence.len() == maximum {
                break;
            }
            if !evidence.contains(reference) {
                evidence.push(reference.clone());
            }
        }
        evidence
    }
}

#[derive(Debug)]
struct PathCounter {
    event_count: u64,
    first_reference: EventReference,
    second_reference: Option<EventReference>,
}

fn baseline_status(baseline: &VecDeque<u64>, config: &BehaviorConfig) -> BaselineStatus {
    if baseline.len() < config.warmup_windows {
        return BaselineStatus::WarmingUp {
            samples_seen: baseline.len(),
            samples_required: config.warmup_windows,
        };
    }

    let median_events = median(baseline.iter().copied());
    let median_absolute_deviation =
        median(baseline.iter().map(|sample| sample.abs_diff(median_events)));
    let anomaly_threshold = median_events.saturating_add(
        median_absolute_deviation
            .saturating_mul(3)
            .max(config.minimum_burst_excess),
    );
    BaselineStatus::Ready {
        samples_seen: baseline.len(),
        median_events,
        median_absolute_deviation,
        anomaly_threshold,
    }
}

fn median(values: impl Iterator<Item = u64>) -> u64 {
    let mut values: Vec<_> = values.collect();
    values.sort_unstable();
    let middle = values.len() / 2;
    if values.len() % 2 == 0 {
        let lower = values[middle - 1];
        let upper = values[middle];
        lower + (upper - lower) / 2
    } else {
        values[middle]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::{FileEventType, FileIntegrityEvent};
    use crate::intelligence::coverage::{LossAssessment, LossIndicator, SourceCoverage};
    use crate::intelligence::model::{EventReference, SessionId};
    use crate::ProcessInfo;

    fn session() -> SessionId {
        SessionId::new("behavior-test-session").unwrap()
    }

    fn file_event(sequence: u64, timestamp: u128, path: &str) -> UnifiedEvent {
        UnifiedEvent::from_file_event(
            EventReference::new(session(), sequence).unwrap(),
            &FileIntegrityEvent {
                timestamp_unix_ms: timestamp,
                path: path.to_owned(),
                event_type: FileEventType::Modified,
                sha256: Some("a".repeat(64)),
            },
        )
        .unwrap()
    }

    fn process_event(sequence: u64, timestamp: u128) -> UnifiedEvent {
        UnifiedEvent::from_process_snapshot(
            EventReference::new(session(), sequence).unwrap(),
            timestamp,
            &ProcessInfo {
                pid: 7,
                parent_pid: 1,
                executable_name: "sample.exe".to_owned(),
            },
        )
        .unwrap()
    }

    fn full_coverage() -> CoverageAssessment {
        CoverageAssessment::new(
            CoverageState::Complete,
            vec![SourceCoverage::new(
                CoverageSource::Fim,
                CoverageState::Complete,
                LossAssessment::no_evidence(),
                None,
            )
            .unwrap()],
            vec!["all configured FIM observations are available".to_owned()],
        )
        .unwrap()
    }

    fn config() -> BehaviorConfig {
        BehaviorConfig {
            window_ms: 1_000,
            allowed_lateness_ms: 100,
            warmup_windows: 3,
            minimum_burst_excess: 2,
            minimum_burst_distinct_paths: 3,
            repeated_path_threshold: 3,
            max_events_per_session: 100,
            max_unique_paths_per_window: 100,
            max_baseline_windows: 8,
            max_evidence_references: 8,
            max_path_bytes: 128,
            max_retained_path_bytes: 8 * 1024,
        }
    }

    fn analyze(events: &[UnifiedEvent]) -> BehaviorAnalysis {
        BehaviorEngine::new(config())
            .unwrap()
            .analyze_session(&session(), events, &full_coverage())
            .unwrap()
    }

    fn add_events(
        events: &mut Vec<UnifiedEvent>,
        first_sequence: &mut u64,
        timestamp: u128,
        count: usize,
        path_prefix: &str,
    ) {
        for index in 0..count {
            events.push(file_event(
                *first_sequence,
                timestamp,
                &format!("{path_prefix}{index}.txt"),
            ));
            *first_sequence += 1;
        }
    }

    #[test]
    fn ordinary_activity_stays_in_baseline_without_a_burst_finding() {
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..4 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                1,
                &format!("/root/normal-{window}-"),
            );
        }

        let result = analyze(&events);
        assert_eq!(result.windows().len(), 4);
        assert!(matches!(
            result.windows()[0].baseline(),
            BaselineStatus::WarmingUp {
                samples_seen: 0,
                ..
            }
        ));
        assert!(matches!(
            result.windows()[3].baseline(),
            BaselineStatus::Ready {
                samples_seen: 3,
                ..
            }
        ));
        assert!(result
            .windows()
            .iter()
            .all(|window| window.findings().is_empty()));
    }

    #[test]
    fn burst_is_not_reported_as_an_anomaly_before_warmup_finishes() {
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..2 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                1,
                &format!("/root/base-{window}-"),
            );
        }
        add_events(&mut events, &mut sequence, 2_000, 6, "/root/burst-");

        let result = analyze(&events);
        assert!(matches!(
            result.windows()[2].baseline(),
            BaselineStatus::WarmingUp {
                samples_seen: 2,
                samples_required: 3
            }
        ));
        assert!(result.windows()[2]
            .findings()
            .iter()
            .all(|finding| finding.pattern() != BehaviorPattern::UnusualFileChangeBurst));
    }

    #[test]
    fn idle_time_does_not_add_unobserved_zero_baseline_windows() {
        let events = vec![
            file_event(1, 10, "/root/first.txt"),
            file_event(2, 10_000, "/root/second.txt"),
            file_event(3, 1_000_000, "/root/third.txt"),
        ];

        let result = analyze(&events);
        assert_eq!(result.windows().len(), 3);
        assert!(matches!(
            result.windows()[0].baseline(),
            BaselineStatus::WarmingUp {
                samples_seen: 0,
                ..
            }
        ));
        assert!(matches!(
            result.windows()[1].baseline(),
            BaselineStatus::WarmingUp {
                samples_seen: 1,
                ..
            }
        ));
        assert!(matches!(
            result.windows()[2].baseline(),
            BaselineStatus::WarmingUp {
                samples_seen: 2,
                samples_required: 3
            }
        ));
    }

    #[test]
    fn burst_after_warmup_is_explained_and_references_source_events() {
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..3 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                1,
                &format!("/root/base-{window}-"),
            );
        }
        add_events(&mut events, &mut sequence, 3_000, 6, "/root/burst-");

        let result = analyze(&events);
        let burst = result.windows()[3]
            .findings()
            .iter()
            .find(|finding| finding.pattern() == BehaviorPattern::UnusualFileChangeBurst)
            .unwrap();
        assert_eq!(burst.reliability(), FindingReliability::Supported);
        assert_eq!(burst.distinct_paths(), 6);
        assert!(!burst.evidence().is_empty());
        assert!(burst.reason().contains("baseline"));
    }

    #[test]
    fn repeated_path_activity_is_reported_without_claiming_anomaly_or_process_causation() {
        let events = vec![
            file_event(1, 10, "/root/repeated.txt"),
            file_event(2, 20, "/root/repeated.txt"),
            file_event(3, 30, "/root/repeated.txt"),
        ];
        let result = analyze(&events);
        let finding = &result.windows()[0].findings()[0];
        assert_eq!(finding.pattern(), BehaviorPattern::RepeatedPathActivity);
        assert_eq!(finding.reliability(), FindingReliability::Observed);
        assert_eq!(finding.event_count(), 3);
        assert!(finding
            .evidence()
            .iter()
            .all(|reference| reference.session_id() == &session()));
    }

    #[test]
    fn repeated_path_event_count_is_independent_of_the_evidence_limit() {
        let mut bounded_config = config();
        bounded_config.max_evidence_references = 2;
        let events = vec![
            file_event(1, 10, "/root/a.txt"),
            file_event(2, 20, "/root/a.txt"),
            file_event(3, 30, "/root/a.txt"),
            file_event(4, 40, "/root/b.txt"),
            file_event(5, 50, "/root/b.txt"),
            file_event(6, 60, "/root/b.txt"),
        ];

        let result = BehaviorEngine::new(bounded_config)
            .unwrap()
            .analyze_session(&session(), &events, &full_coverage())
            .unwrap();
        let finding = result.windows()[0]
            .findings()
            .iter()
            .find(|finding| finding.pattern() == BehaviorPattern::RepeatedPathActivity)
            .unwrap();
        assert_eq!(finding.event_count(), 6);
        assert_eq!(finding.distinct_paths(), 2);
        assert_eq!(finding.evidence().len(), 2);
    }

    #[test]
    fn events_inside_the_lateness_bound_are_reordered_and_included() {
        let events = vec![
            file_event(1, 1_000, "/root/later.txt"),
            file_event(2, 950, "/root/earlier.txt"),
        ];
        let result = analyze(&events);
        assert_eq!(result.accepted_late_events(), 1);
        assert_eq!(result.rejected_late_events(), 0);
        assert_eq!(result.file_events_analyzed(), 2);
        assert_eq!(result.windows()[0].window_start_utc_unix_ms(), 0);
        assert_eq!(result.windows()[1].window_start_utc_unix_ms(), 1_000);
    }

    #[test]
    fn excessively_late_events_are_excluded_and_degrade_analysis_coverage() {
        let events = vec![
            file_event(1, 1_000, "/root/current.txt"),
            file_event(2, 800, "/root/too-late.txt"),
        ];
        let result = analyze(&events);
        assert_eq!(result.rejected_late_events(), 1);
        assert_eq!(result.file_events_analyzed(), 1);
        assert_eq!(result.coverage_state(), CoverageState::Degraded);
    }

    #[test]
    fn duplicate_records_are_counted_once_and_conflicting_references_fail() {
        let event = file_event(1, 10, "/root/file.txt");
        let result = analyze(&[event.clone(), event.clone()]);
        assert_eq!(result.duplicate_events(), 1);
        assert_eq!(result.file_events_analyzed(), 1);

        let conflicting = file_event(1, 10, "/root/other.txt");
        assert!(matches!(
            BehaviorEngine::new(config()).unwrap().analyze_session(
                &session(),
                &[event, conflicting],
                &full_coverage()
            ),
            Err(BehaviorError::ConflictingEventReference(1))
        ));
    }

    #[test]
    fn absent_fim_coverage_and_process_snapshots_do_not_create_trusted_file_findings() {
        let limited_coverage = CoverageAssessment::new(
            CoverageState::Limited,
            vec![SourceCoverage::new(
                CoverageSource::ProcessActivity,
                CoverageState::NotCollected,
                LossAssessment::no_evidence(),
                Some("not collected in this phase".to_owned()),
            )
            .unwrap()],
            vec!["FIM coverage was not supplied".to_owned()],
        )
        .unwrap();
        let events = vec![process_event(1, 100)];
        let result = BehaviorEngine::new(config())
            .unwrap()
            .analyze_session(&session(), &events, &limited_coverage)
            .unwrap();
        assert_eq!(result.ignored_non_file_events(), 1);
        assert_eq!(result.fim_coverage_state(), CoverageState::Unknown);
        assert_eq!(result.coverage_state(), CoverageState::Unknown);
        assert!(result.windows().is_empty());
    }

    #[test]
    fn incomplete_fim_coverage_is_not_promoted_to_supported_findings() {
        let degraded_coverage = CoverageAssessment::new(
            CoverageState::Degraded,
            vec![SourceCoverage::new(
                CoverageSource::Fim,
                CoverageState::Degraded,
                LossAssessment::Known {
                    indicators: vec![LossIndicator::DroppedNotifications { count: 3 }],
                },
                Some("notification loss reported".to_owned()),
            )
            .unwrap()],
            vec!["some file events may be missing".to_owned()],
        )
        .unwrap();
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..4 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                if window == 3 { 6 } else { 1 },
                &format!("/root/w{window}-"),
            );
        }
        let result = BehaviorEngine::new(config())
            .unwrap()
            .analyze_session(&session(), &events, &degraded_coverage)
            .unwrap();
        assert!(result.windows()[3]
            .findings()
            .iter()
            .all(|finding| finding.reliability() != FindingReliability::Supported));
    }

    #[test]
    fn file_only_burst_can_be_supported_while_process_activity_coverage_is_limited() {
        let limited_coverage = CoverageAssessment::new(
            CoverageState::Limited,
            vec![
                SourceCoverage::new(
                    CoverageSource::Fim,
                    CoverageState::Complete,
                    LossAssessment::no_evidence(),
                    None,
                )
                .unwrap(),
                SourceCoverage::new(
                    CoverageSource::ProcessActivity,
                    CoverageState::NotCollected,
                    LossAssessment::no_evidence(),
                    Some("process activity telemetry is not available in this phase".to_owned()),
                )
                .unwrap(),
            ],
            vec!["file monitoring is complete but actor attribution is not collected".to_owned()],
        )
        .unwrap();
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..3 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                1,
                &format!("/root/base-{window}-"),
            );
        }
        add_events(&mut events, &mut sequence, 3_000, 6, "/root/burst-");

        let result = BehaviorEngine::new(config())
            .unwrap()
            .analyze_session(&session(), &events, &limited_coverage)
            .unwrap();
        let burst = result.windows()[3]
            .findings()
            .iter()
            .find(|finding| finding.pattern() == BehaviorPattern::UnusualFileChangeBurst)
            .unwrap();
        assert_eq!(result.coverage_state(), CoverageState::Limited);
        assert_eq!(burst.reliability(), FindingReliability::Supported);
    }

    #[test]
    fn path_and_input_caps_are_explicit_and_bounded() {
        let mut bounded_config = config();
        bounded_config.max_unique_paths_per_window = 1;
        let events = vec![
            file_event(1, 10, "/root/one.txt"),
            file_event(2, 20, "/root/two.txt"),
        ];
        let result = BehaviorEngine::new(bounded_config.clone())
            .unwrap()
            .analyze_session(&session(), &events, &full_coverage())
            .unwrap();
        assert!(result.windows()[0].path_details_truncated());
        assert_eq!(result.coverage_state(), CoverageState::Degraded);

        let mut byte_bounded_config = config();
        byte_bounded_config.max_retained_path_bytes = "/root/one.txt".len();
        let byte_bounded_result = BehaviorEngine::new(byte_bounded_config)
            .unwrap()
            .analyze_session(&session(), &events, &full_coverage())
            .unwrap();
        assert!(byte_bounded_result.windows()[0].path_details_truncated());
        assert_eq!(
            byte_bounded_result.windows()[0].unique_paths_lower_bound(),
            1
        );

        let exact_path = "/root/é.txt";
        let exact_budget_event = file_event(1, 10, exact_path);
        let mut exact_budget_config = config();
        exact_budget_config.max_retained_path_bytes = exact_path.len();
        let exact_budget_result = BehaviorEngine::new(exact_budget_config)
            .unwrap()
            .analyze_session(
                &session(),
                std::slice::from_ref(&exact_budget_event),
                &full_coverage(),
            )
            .unwrap();
        assert_eq!(
            exact_budget_result.windows()[0].unique_paths_lower_bound(),
            1
        );
        assert!(!exact_budget_result.windows()[0].path_details_truncated());

        let mut insufficient_budget_config = config();
        insufficient_budget_config.max_retained_path_bytes = exact_path.len() - 1;
        let insufficient_budget_result = BehaviorEngine::new(insufficient_budget_config)
            .unwrap()
            .analyze_session(&session(), &[exact_budget_event], &full_coverage())
            .unwrap();
        assert_eq!(
            insufficient_budget_result.windows()[0].unique_paths_lower_bound(),
            0
        );
        assert!(insufficient_budget_result.windows()[0].path_details_truncated());

        bounded_config.max_events_per_session = 1;
        assert!(matches!(
            BehaviorEngine::new(bounded_config)
                .unwrap()
                .analyze_session(&session(), &events, &full_coverage()),
            Err(BehaviorError::TooManyEvents {
                actual: 2,
                maximum: 1
            })
        ));
    }

    #[test]
    fn invalid_memory_and_timing_limits_are_rejected() {
        let mut invalid_config = config();
        invalid_config.allowed_lateness_ms = invalid_config.window_ms + 1;
        assert!(matches!(
            BehaviorEngine::new(invalid_config),
            Err(BehaviorError::InvalidConfig(_))
        ));

        let mut invalid_config = config();
        invalid_config.max_retained_path_bytes = 64 * 1024 * 1024 + 1;
        assert!(matches!(
            BehaviorEngine::new(invalid_config),
            Err(BehaviorError::InvalidConfig(_))
        ));
    }

    #[test]
    fn baseline_history_stays_at_its_configured_capacity() {
        let mut bounded_config = config();
        bounded_config.max_baseline_windows = bounded_config.warmup_windows;
        let mut events = Vec::new();
        let mut sequence = 1;
        for window in 0..7 {
            add_events(
                &mut events,
                &mut sequence,
                window * 1_000,
                1,
                &format!("/root/steady-{window}-"),
            );
        }

        let result = BehaviorEngine::new(bounded_config)
            .unwrap()
            .analyze_session(&session(), &events, &full_coverage())
            .unwrap();
        assert_eq!(result.baseline_evicted_windows(), 4);
        assert!(matches!(
            result.windows()[6].baseline(),
            BaselineStatus::Ready {
                samples_seen: 3,
                ..
            }
        ));
    }

    #[test]
    fn results_are_deterministic_for_different_input_orderings() {
        let events = vec![
            file_event(1, 10, "/root/a.txt"),
            file_event(2, 20, "/root/a.txt"),
            file_event(3, 30, "/root/b.txt"),
        ];
        let forward = analyze(&events);
        let mut reversed = events.clone();
        reversed.reverse();
        let reverse = analyze(&reversed);
        assert_eq!(forward, reverse);
    }
}
