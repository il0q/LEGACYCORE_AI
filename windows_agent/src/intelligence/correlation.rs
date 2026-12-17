use super::model::{
    CorrelationBasis, CorrelationStrength, EventCorrelation, EvidenceKind, EvidenceReference,
    SharedAttribute, UnifiedEvent, UnifiedEventKind,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fmt;

pub const MAX_CORRELATIONS_PER_SESSION: usize = 10_000;
const MAX_RETAINED_CONTEXT_KEY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationAnalysis {
    correlations: Vec<EventCorrelation>,
    truncated: bool,
}

impl CorrelationAnalysis {
    pub fn correlations(&self) -> &[EventCorrelation] {
        &self.correlations
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Debug)]
pub enum CorrelationError {
    InvalidLimit,
    InvalidEvidence(super::model::ModelError),
    EventsFromDifferentSessions,
    DuplicateEventReference,
    MissingLinkedEvent,
}

impl fmt::Display for CorrelationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimit => formatter.write_str("correlation limit must be positive"),
            Self::InvalidEvidence(error) => {
                write!(formatter, "invalid correlation evidence: {error}")
            }
            Self::EventsFromDifferentSessions => {
                formatter.write_str("correlation input contains multiple sessions")
            }
            Self::DuplicateEventReference => {
                formatter.write_str("correlation input contains duplicate event references")
            }
            Self::MissingLinkedEvent => {
                formatter.write_str("explicit link target is not present in the input session")
            }
        }
    }
}

impl Error for CorrelationError {}

impl From<super::model::ModelError> for CorrelationError {
    fn from(error: super::model::ModelError) -> Self {
        Self::InvalidEvidence(error)
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ContextKey {
    FilePath(String),
    FileHash(String),
    ProcessId(u32, u128),
    ProcessName(String),
    ParentProcessId(u32),
}

pub fn correlate_events(
    events: &[UnifiedEvent],
    maximum_time_delta_ms: u128,
    maximum_path_bytes: usize,
    maximum_correlations: usize,
) -> Result<CorrelationAnalysis, CorrelationError> {
    if maximum_correlations == 0 {
        return Err(CorrelationError::InvalidLimit);
    }
    if let Some(first) = events.first() {
        if events
            .iter()
            .any(|event| event.reference().session_id() != first.reference().session_id())
        {
            return Err(CorrelationError::EventsFromDifferentSessions);
        }
    }

    let mut result = CorrelationAnalysis {
        correlations: Vec::new(),
        truncated: false,
    };
    let mut event_indices = (0..events.len()).collect::<Vec<_>>();
    event_indices.sort_by_key(|index| {
        (
            events[*index].reference().session_id().as_str(),
            events[*index].reference().event_sequence(),
        )
    });
    let mut event_lookup = HashMap::with_capacity(events.len());
    for (index, event) in events.iter().enumerate() {
        if event_lookup.insert(event.reference(), index).is_some() {
            return Err(CorrelationError::DuplicateEventReference);
        }
    }
    let mut correlated_pairs = HashSet::new();

    for &source_index in &event_indices {
        for target in events[source_index].explicit_links() {
            let Some(&target_index) = event_lookup.get(target) else {
                return Err(CorrelationError::MissingLinkedEvent);
            };
            if source_index == target_index {
                continue;
            }
            let source = &events[source_index];
            let target_event = &events[target_index];
            let left = EvidenceReference::new(source, primary_evidence(source.kind()))?;
            let right =
                EvidenceReference::new(target_event, primary_evidence(target_event.kind()))?;
            let correlation = EventCorrelation::new(
                left,
                right,
                CorrelationStrength::Direct,
                CorrelationBasis::ExplicitEventLink {
                    source: source.reference().clone(),
                    target: target.clone(),
                },
                source,
                target_event,
            )?;
            if !push_correlation(
                &mut result,
                &mut correlated_pairs,
                source_index,
                target_index,
                correlation,
                maximum_correlations,
            ) {
                return Ok(result);
            }
        }
    }

    let mut contexts = BTreeMap::<ContextKey, Vec<usize>>::new();
    let mut retained_key_bytes = 0usize;
    for &index in &event_indices {
        for (key, key_bytes) in context_keys(&events[index], maximum_path_bytes) {
            if retained_key_bytes.saturating_add(key_bytes) > MAX_RETAINED_CONTEXT_KEY_BYTES {
                result.truncated = true;
                continue;
            }
            retained_key_bytes += key_bytes;
            contexts.entry(key).or_default().push(index);
        }
    }

    for (key, indices) in contexts {
        let (attribute, evidence_kind) = key_evidence(&key);
        for left_position in 0..indices.len() {
            for right_position in left_position + 1..indices.len() {
                let left_index = indices[left_position];
                let right_index = indices[right_position];
                if same_pair(left_index, right_index, &correlated_pairs) {
                    continue;
                }
                let left_event = &events[left_index];
                let right_event = &events[right_index];
                let correlation = EventCorrelation::new(
                    EvidenceReference::new(left_event, evidence_kind)?,
                    EvidenceReference::new(right_event, evidence_kind)?,
                    CorrelationStrength::Contextual,
                    CorrelationBasis::SharedAttribute { attribute },
                    left_event,
                    right_event,
                )?;
                if !push_correlation(
                    &mut result,
                    &mut correlated_pairs,
                    left_index,
                    right_index,
                    correlation,
                    maximum_correlations,
                ) {
                    return Ok(result);
                }
            }
        }
    }

    let mut temporal_indices = event_indices;
    temporal_indices.sort_by_key(|index| {
        (
            events[*index].observed_at_utc_unix_ms(),
            events[*index].reference().event_sequence(),
        )
    });
    for left_position in 0..temporal_indices.len() {
        let left_index = temporal_indices[left_position];
        for &right_index in temporal_indices.iter().skip(left_position + 1) {
            let left_event = &events[left_index];
            let right_event = &events[right_index];
            if right_event
                .observed_at_utc_unix_ms()
                .saturating_sub(left_event.observed_at_utc_unix_ms())
                > maximum_time_delta_ms
            {
                break;
            }
            if same_pair(left_index, right_index, &correlated_pairs) {
                continue;
            }
            let correlation = EventCorrelation::new(
                EvidenceReference::new(left_event, EvidenceKind::ObservationTime)?,
                EvidenceReference::new(right_event, EvidenceKind::ObservationTime)?,
                CorrelationStrength::Temporal,
                CorrelationBasis::TimeWindow {
                    maximum_delta_ms: maximum_time_delta_ms,
                },
                left_event,
                right_event,
            )?;
            if !push_correlation(
                &mut result,
                &mut correlated_pairs,
                left_index,
                right_index,
                correlation,
                maximum_correlations,
            ) {
                return Ok(result);
            }
        }
    }

    Ok(result)
}

fn primary_evidence(kind: &UnifiedEventKind) -> EvidenceKind {
    match kind {
        UnifiedEventKind::FileChange(_) => EvidenceKind::FilePath,
        UnifiedEventKind::ProcessSnapshot(process) => {
            if process.process_start_time_utc_unix_ms().is_some() {
                EvidenceKind::ProcessIdentity
            } else {
                EvidenceKind::ProcessId
            }
        }
        UnifiedEventKind::DetectionAlert(_) => EvidenceKind::DetectionAlert,
        UnifiedEventKind::SourceStatus(_) => EvidenceKind::SourceStatus,
    }
}

fn context_keys(event: &UnifiedEvent, maximum_path_bytes: usize) -> Vec<(ContextKey, usize)> {
    let mut keys = Vec::new();
    match event.kind() {
        UnifiedEventKind::FileChange(file) => {
            if file.path().len() <= maximum_path_bytes {
                keys.push((
                    ContextKey::FilePath(file.path().to_owned()),
                    file.path().len(),
                ));
            }
            if let Some(hash) = file.sha256() {
                keys.push((ContextKey::FileHash(hash.to_ascii_lowercase()), hash.len()));
            }
        }
        UnifiedEventKind::ProcessSnapshot(process) => {
            add_process_context_keys(&mut keys, process);
        }
        UnifiedEventKind::DetectionAlert(alert) => {
            if let Some(process) = alert.process() {
                add_process_context_keys(&mut keys, process);
            }
        }
        UnifiedEventKind::SourceStatus(_) => {}
    }
    keys
}

fn add_process_context_keys(
    keys: &mut Vec<(ContextKey, usize)>,
    process: &super::model::ProcessSnapshot,
) {
    if let Some(start_time) = process.process_start_time_utc_unix_ms() {
        keys.push((
            ContextKey::ProcessId(process.pid(), start_time),
            std::mem::size_of::<u32>() + std::mem::size_of::<u128>(),
        ));
    }
    let name = process.executable_name().to_ascii_lowercase();
    keys.push((ContextKey::ProcessName(name.clone()), name.len()));
    keys.push((
        ContextKey::ParentProcessId(process.parent_pid()),
        std::mem::size_of::<u32>(),
    ));
}

fn key_evidence(key: &ContextKey) -> (SharedAttribute, EvidenceKind) {
    match key {
        ContextKey::FilePath(_) => (SharedAttribute::FilePath, EvidenceKind::FilePath),
        ContextKey::FileHash(_) => (SharedAttribute::FileHash, EvidenceKind::FileHash),
        ContextKey::ProcessId(_, _) => (SharedAttribute::ProcessId, EvidenceKind::ProcessIdentity),
        ContextKey::ProcessName(_) => (SharedAttribute::ProcessName, EvidenceKind::ProcessName),
        ContextKey::ParentProcessId(_) => (
            SharedAttribute::ParentProcessId,
            EvidenceKind::ParentProcessId,
        ),
    }
}

fn same_pair(left: usize, right: usize, pairs: &HashSet<(usize, usize)>) -> bool {
    pairs.contains(&(left.min(right), left.max(right)))
}

fn push_correlation(
    analysis: &mut CorrelationAnalysis,
    pairs: &mut HashSet<(usize, usize)>,
    left: usize,
    right: usize,
    correlation: EventCorrelation,
    maximum: usize,
) -> bool {
    if analysis.correlations.len() == maximum {
        analysis.truncated = true;
        return false;
    }
    pairs.insert((left.min(right), left.max(right)));
    analysis.correlations.push(correlation);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::{FileEventType, FileIntegrityEvent};
    use crate::intelligence::model::{EventReference, SessionId};

    fn file_event(sequence: u64, timestamp: u128, path: &str) -> UnifiedEvent {
        UnifiedEvent::from_file_event(
            EventReference::new(SessionId::new("correlation-test").unwrap(), sequence).unwrap(),
            &FileIntegrityEvent {
                timestamp_unix_ms: timestamp,
                path: path.to_owned(),
                event_type: FileEventType::Modified,
                sha256: Some(format!("{sequence:064x}")),
            },
        )
        .unwrap()
    }

    #[test]
    fn correlation_engine_prefers_shared_context_and_keeps_temporal_links_non_causal() {
        let first = file_event(1, 100, "/root/shared.txt");
        let second = file_event(2, 10_000, "/root/shared.txt");
        let third = file_event(3, 150, "/root/other.txt");
        let result = correlate_events(&[first, second, third], 100, 32 * 1024, 20).unwrap();
        assert!(result.correlations().iter().any(|correlation| {
            correlation.strength() == CorrelationStrength::Contextual
                && matches!(
                    correlation.basis(),
                    CorrelationBasis::SharedAttribute {
                        attribute: SharedAttribute::FilePath
                    }
                )
        }));
        assert!(result.correlations().iter().any(|correlation| {
            correlation.strength() == CorrelationStrength::Temporal
                && matches!(
                    correlation.basis(),
                    CorrelationBasis::TimeWindow {
                        maximum_delta_ms: 100
                    }
                )
        }));
    }

    #[test]
    fn explicit_record_link_is_emitted_as_direct_without_claiming_causation() {
        let source = file_event(2, 200, "/root/source.txt")
            .with_verified_explicit_link(
                EventReference::new(SessionId::new("correlation-test").unwrap(), 1).unwrap(),
            )
            .unwrap();
        let target = file_event(1, 100, "/root/target.txt");
        let result = correlate_events(&[target, source], 0, 32 * 1024, 10).unwrap();
        assert_eq!(
            result.correlations()[0].strength(),
            CorrelationStrength::Direct
        );
        assert!(matches!(
            result.correlations()[0].basis(),
            CorrelationBasis::ExplicitEventLink { source, target }
                if source.event_sequence() == 2 && target.event_sequence() == 1
        ));
    }

    #[test]
    fn correlation_count_is_bounded_and_reports_truncation() {
        let events = vec![
            file_event(1, 1, "/root/repeated"),
            file_event(2, 2, "/root/repeated"),
            file_event(3, 3, "/root/repeated"),
        ];
        let result = correlate_events(&events, 10, 32 * 1024, 1).unwrap();
        assert_eq!(result.correlations().len(), 1);
        assert!(result.truncated());
    }

    #[test]
    fn correlation_engine_rejects_cross_session_and_dangling_links() {
        let first = file_event(1, 100, "/root/file.txt");
        let other_session = UnifiedEvent::from_file_event(
            EventReference::new(SessionId::new("other-session").unwrap(), 2).unwrap(),
            &FileIntegrityEvent {
                timestamp_unix_ms: 100,
                path: "/root/file.txt".to_owned(),
                event_type: FileEventType::Modified,
                sha256: Some("b".repeat(64)),
            },
        )
        .unwrap();
        assert!(matches!(
            correlate_events(&[first.clone(), other_session], 100, 32 * 1024, 10),
            Err(CorrelationError::EventsFromDifferentSessions)
        ));

        let dangling_link = first
            .with_verified_explicit_link(
                EventReference::new(SessionId::new("correlation-test").unwrap(), 2).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            correlate_events(&[dangling_link], 100, 32 * 1024, 10),
            Err(CorrelationError::MissingLinkedEvent)
        ));
    }
}
