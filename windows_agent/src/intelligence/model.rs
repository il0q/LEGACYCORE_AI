use crate::fim::{FileEventType, FileIntegrityEvent};
use crate::ProcessInfo;
use serde::Serialize;
use std::error::Error;
use std::fmt;

const MAX_SESSION_ID_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    InvalidSessionId,
    InvalidEventSequence,
    InvalidEvent(String),
    InvalidAssessment(String),
    EvidenceDoesNotMatchEvent,
    InvalidCorrelation,
    TemporalWindowExceeded,
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSessionId => formatter.write_str("invalid intelligence session ID"),
            Self::InvalidEventSequence => {
                formatter.write_str("event sequence must be greater than zero")
            }
            Self::InvalidEvent(message) => {
                write!(formatter, "invalid intelligence event: {message}")
            }
            Self::InvalidAssessment(message) => {
                write!(formatter, "invalid intelligence assessment: {message}")
            }
            Self::EvidenceDoesNotMatchEvent => {
                formatter.write_str("evidence reference does not match the supplied event")
            }
            Self::InvalidCorrelation => {
                formatter.write_str("correlation strength and evidence are inconsistent")
            }
            Self::TemporalWindowExceeded => {
                formatter.write_str("events fall outside the declared temporal window")
            }
        }
    }
}

impl Error for ModelError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    pub fn new(value: impl Into<String>) -> Result<Self, ModelError> {
        let value = value.into();
        if value.trim().is_empty()
            || value.len() > MAX_SESSION_ID_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(ModelError::InvalidSessionId);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct EventReference {
    session_id: SessionId,
    event_sequence: u64,
}

impl EventReference {
    pub fn new(session_id: SessionId, event_sequence: u64) -> Result<Self, ModelError> {
        if event_sequence == 0 {
            return Err(ModelError::InvalidEventSequence);
        }
        Ok(Self {
            session_id,
            event_sequence,
        })
    }

    pub fn session_id(&self) -> &SessionId {
        &self.session_id
    }

    pub fn event_sequence(&self) -> u64 {
        self.event_sequence
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnifiedEvent {
    reference: EventReference,
    observed_at_utc_unix_ms: u128,
    kind: UnifiedEventKind,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    explicit_links: Vec<EventReference>,
}

impl UnifiedEvent {
    pub fn from_file_event(
        reference: EventReference,
        event: &FileIntegrityEvent,
    ) -> Result<Self, ModelError> {
        let file =
            FileObservation::new(event.path.clone(), event.event_type, event.sha256.clone())?;
        Ok(Self {
            reference,
            observed_at_utc_unix_ms: event.timestamp_unix_ms,
            kind: UnifiedEventKind::FileChange(file),
            explicit_links: Vec::new(),
        })
    }

    pub fn from_process_snapshot(
        reference: EventReference,
        observed_at_utc_unix_ms: u128,
        process: &ProcessInfo,
    ) -> Result<Self, ModelError> {
        Self::from_process_snapshot_with_start_time(
            reference,
            observed_at_utc_unix_ms,
            process,
            None,
        )
    }

    pub fn from_process_snapshot_with_start_time(
        reference: EventReference,
        observed_at_utc_unix_ms: u128,
        process: &ProcessInfo,
        process_start_time_utc_unix_ms: Option<u128>,
    ) -> Result<Self, ModelError> {
        let process = ProcessSnapshot::new(
            process,
            process_start_time_utc_unix_ms,
            observed_at_utc_unix_ms,
        )?;
        Ok(Self {
            reference,
            observed_at_utc_unix_ms,
            kind: UnifiedEventKind::ProcessSnapshot(process),
            explicit_links: Vec::new(),
        })
    }

    pub fn from_detection_alert(
        reference: EventReference,
        observed_at_utc_unix_ms: u128,
        rule_id: String,
        severity: String,
        evidence_source: String,
        process: Option<&ProcessInfo>,
        process_start_time_utc_unix_ms: Option<u128>,
    ) -> Result<Self, ModelError> {
        if rule_id.trim().is_empty()
            || !matches!(severity.as_str(), "info" | "low" | "medium" | "high")
            || evidence_source.trim().is_empty()
            || (evidence_source == "process_inventory_snapshot" && process.is_none())
            || (process.is_none() && process_start_time_utc_unix_ms.is_some())
        {
            return Err(ModelError::InvalidEvent(
                "detection alert fields are invalid".to_owned(),
            ));
        }
        let process = process
            .map(|process| {
                ProcessSnapshot::new(
                    process,
                    process_start_time_utc_unix_ms,
                    observed_at_utc_unix_ms,
                )
            })
            .transpose()?;
        Ok(Self {
            reference,
            observed_at_utc_unix_ms,
            kind: UnifiedEventKind::DetectionAlert(DetectionAlertObservation {
                rule_id,
                severity,
                evidence_source,
                process,
            }),
            explicit_links: Vec::new(),
        })
    }

    pub fn from_source_status(
        reference: EventReference,
        observed_at_utc_unix_ms: u128,
        source: String,
        state: String,
    ) -> Result<Self, ModelError> {
        if source.trim().is_empty() || state.trim().is_empty() {
            return Err(ModelError::InvalidEvent(
                "source status fields must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            reference,
            observed_at_utc_unix_ms,
            kind: UnifiedEventKind::SourceStatus(SourceStatusObservation { source, state }),
            explicit_links: Vec::new(),
        })
    }

    pub fn reference(&self) -> &EventReference {
        &self.reference
    }

    pub fn observed_at_utc_unix_ms(&self) -> u128 {
        self.observed_at_utc_unix_ms
    }

    pub fn kind(&self) -> &UnifiedEventKind {
        &self.kind
    }

    pub fn explicit_links(&self) -> &[EventReference] {
        &self.explicit_links
    }

    /// Adds a target reference verified in the source event record.
    ///
    /// Call this only when the source record explicitly contains this target.
    /// An explicit link does not, by itself, establish causation.
    pub fn with_verified_explicit_link(
        mut self,
        target: EventReference,
    ) -> Result<Self, ModelError> {
        if target.session_id != self.reference.session_id || target == self.reference {
            return Err(ModelError::InvalidCorrelation);
        }
        if !self.explicit_links.contains(&target) {
            self.explicit_links.push(target);
        }
        Ok(self)
    }

    fn explicitly_links_to(&self, target: &EventReference) -> bool {
        self.explicit_links.contains(target)
    }

    fn has_evidence(&self, kind: EvidenceKind) -> bool {
        match (&self.kind, kind) {
            (_, EvidenceKind::ObservationTime) => true,
            (UnifiedEventKind::FileChange(_), EvidenceKind::FilePath)
            | (UnifiedEventKind::FileChange(_), EvidenceKind::FileEventType) => true,
            (UnifiedEventKind::FileChange(file), EvidenceKind::FileHash) => file.sha256.is_some(),
            (UnifiedEventKind::ProcessSnapshot(_), EvidenceKind::ProcessId)
            | (UnifiedEventKind::ProcessSnapshot(_), EvidenceKind::ProcessName)
            | (UnifiedEventKind::ProcessSnapshot(_), EvidenceKind::ParentProcessId) => true,
            (UnifiedEventKind::ProcessSnapshot(process), EvidenceKind::ProcessIdentity) => {
                process.process_start_time_utc_unix_ms.is_some()
            }
            (UnifiedEventKind::DetectionAlert(_), EvidenceKind::DetectionAlert)
            | (UnifiedEventKind::SourceStatus(_), EvidenceKind::SourceStatus) => true,
            (UnifiedEventKind::DetectionAlert(alert), EvidenceKind::ProcessId)
            | (UnifiedEventKind::DetectionAlert(alert), EvidenceKind::ProcessName)
            | (UnifiedEventKind::DetectionAlert(alert), EvidenceKind::ParentProcessId) => {
                alert.process.is_some()
            }
            (UnifiedEventKind::DetectionAlert(alert), EvidenceKind::ProcessIdentity) => alert
                .process
                .as_ref()
                .is_some_and(|process| process.process_start_time_utc_unix_ms.is_some()),
            _ => false,
        }
    }

    fn process_snapshot(&self) -> Option<&ProcessSnapshot> {
        match &self.kind {
            UnifiedEventKind::ProcessSnapshot(process) => Some(process),
            UnifiedEventKind::DetectionAlert(alert) => alert.process.as_ref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event_type", content = "evidence", rename_all = "snake_case")]
pub enum UnifiedEventKind {
    FileChange(FileObservation),
    ProcessSnapshot(ProcessSnapshot),
    DetectionAlert(DetectionAlertObservation),
    SourceStatus(SourceStatusObservation),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectionAlertObservation {
    rule_id: String,
    severity: String,
    evidence_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<ProcessSnapshot>,
}

impl DetectionAlertObservation {
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub fn severity(&self) -> &str {
        &self.severity
    }

    pub fn evidence_source(&self) -> &str {
        &self.evidence_source
    }

    pub fn process(&self) -> Option<&ProcessSnapshot> {
        self.process.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceStatusObservation {
    source: String,
    state: String,
}

impl SourceStatusObservation {
    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn state(&self) -> &str {
        &self.state
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileObservation {
    path: String,
    event_type: FileEventType,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

impl FileObservation {
    fn new(
        path: String,
        event_type: FileEventType,
        sha256: Option<String>,
    ) -> Result<Self, ModelError> {
        if path.trim().is_empty() {
            return Err(ModelError::InvalidEvent(
                "file path must not be empty".to_owned(),
            ));
        }
        let hash_is_valid = sha256.as_ref().is_some_and(|hash| {
            hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        });
        if (event_type == FileEventType::Deleted && sha256.is_some())
            || (event_type != FileEventType::Deleted && !hash_is_valid)
        {
            return Err(ModelError::InvalidEvent(
                "file event hash does not match its event type".to_owned(),
            ));
        }
        Ok(Self {
            path,
            event_type,
            sha256,
        })
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn event_type(&self) -> FileEventType {
        self.event_type
    }

    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessSnapshot {
    pid: u32,
    parent_pid: u32,
    executable_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_start_time_utc_unix_ms: Option<u128>,
    snapshot_only: bool,
}

impl ProcessSnapshot {
    fn new(
        process: &ProcessInfo,
        process_start_time_utc_unix_ms: Option<u128>,
        observed_at_utc_unix_ms: u128,
    ) -> Result<Self, ModelError> {
        if process.executable_name.trim().is_empty() {
            return Err(ModelError::InvalidEvent(
                "process name must not be empty".to_owned(),
            ));
        }
        if process_start_time_utc_unix_ms
            .is_some_and(|start_time| start_time > observed_at_utc_unix_ms)
        {
            return Err(ModelError::InvalidEvent(
                "process start time cannot be later than its observation".to_owned(),
            ));
        }
        Ok(Self {
            pid: process.pid,
            parent_pid: process.parent_pid,
            executable_name: process.executable_name.clone(),
            process_start_time_utc_unix_ms,
            snapshot_only: true,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn parent_pid(&self) -> u32 {
        self.parent_pid
    }

    pub fn executable_name(&self) -> &str {
        &self.executable_name
    }

    pub fn process_start_time_utc_unix_ms(&self) -> Option<u128> {
        self.process_start_time_utc_unix_ms
    }

    pub fn is_snapshot_only(&self) -> bool {
        self.snapshot_only
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    FilePath,
    FileEventType,
    FileHash,
    ProcessId,
    ProcessIdentity,
    ProcessName,
    ParentProcessId,
    DetectionAlert,
    SourceStatus,
    ObservationTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct EvidenceReference {
    event: EventReference,
    kind: EvidenceKind,
}

impl EvidenceReference {
    pub fn new(event: &UnifiedEvent, kind: EvidenceKind) -> Result<Self, ModelError> {
        if !event.has_evidence(kind) {
            return Err(ModelError::EvidenceDoesNotMatchEvent);
        }
        Ok(Self {
            event: event.reference.clone(),
            kind,
        })
    }

    pub fn event(&self) -> &EventReference {
        &self.event
    }

    pub fn kind(&self) -> EvidenceKind {
        self.kind
    }

    fn matches_event(&self, event: &UnifiedEvent) -> bool {
        self.event == event.reference && event.has_evidence(self.kind)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationStrength {
    /// An explicit source-record link; this is not, by itself, a causal claim.
    Direct,
    /// Events are near each other in time; proximity does not establish causation.
    Temporal,
    /// Events share a contextual attribute; this does not establish a common actor.
    Contextual,
    /// The available evidence is insufficient to support a stronger relationship.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SharedAttribute {
    FilePath,
    FileHash,
    ProcessId,
    ProcessName,
    ParentProcessId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum CorrelationBasis {
    /// The source event record explicitly references the target event.
    ExplicitEventLink {
        source: EventReference,
        target: EventReference,
    },
    TimeWindow {
        maximum_delta_ms: u128,
    },
    SharedAttribute {
        attribute: SharedAttribute,
    },
    InsufficientEvidence,
}

/// A relationship between two distinct events in the same session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventCorrelation {
    left: EvidenceReference,
    right: EvidenceReference,
    strength: CorrelationStrength,
    basis: CorrelationBasis,
}

impl EventCorrelation {
    pub fn new(
        left: EvidenceReference,
        right: EvidenceReference,
        strength: CorrelationStrength,
        basis: CorrelationBasis,
        left_event: &UnifiedEvent,
        right_event: &UnifiedEvent,
    ) -> Result<Self, ModelError> {
        if !left.matches_event(left_event)
            || !right.matches_event(right_event)
            || left.event == right.event
        {
            return Err(ModelError::EvidenceDoesNotMatchEvent);
        }
        if left.event.session_id != right.event.session_id {
            return Err(ModelError::InvalidCorrelation);
        }

        let validation = match (&strength, &basis) {
            (
                CorrelationStrength::Direct,
                CorrelationBasis::ExplicitEventLink { source, target },
            ) => {
                if source == &left.event
                    && target == &right.event
                    && left_event.explicitly_links_to(target)
                    && !is_file_to_process_snapshot(left_event, right_event)
                {
                    Ok(())
                } else {
                    Err(ModelError::InvalidCorrelation)
                }
            }
            (CorrelationStrength::Temporal, CorrelationBasis::TimeWindow { maximum_delta_ms }) => {
                if left.event.session_id != right.event.session_id
                    || left.kind != EvidenceKind::ObservationTime
                    || right.kind != EvidenceKind::ObservationTime
                {
                    Err(ModelError::InvalidCorrelation)
                } else if left_event
                    .observed_at_utc_unix_ms
                    .abs_diff(right_event.observed_at_utc_unix_ms)
                    > *maximum_delta_ms
                {
                    Err(ModelError::TemporalWindowExceeded)
                } else {
                    Ok(())
                }
            }
            (CorrelationStrength::Contextual, CorrelationBasis::SharedAttribute { attribute })
                if shared_attribute_matches(*attribute, left_event, right_event) =>
            {
                if shared_attribute_uses_evidence(*attribute, left.kind, right.kind) {
                    Ok(())
                } else {
                    Err(ModelError::InvalidCorrelation)
                }
            }
            (CorrelationStrength::Unknown, CorrelationBasis::InsufficientEvidence) => Ok(()),
            _ => Err(ModelError::InvalidCorrelation),
        };
        validation?;

        Ok(Self {
            left,
            right,
            strength,
            basis,
        })
    }

    pub fn left(&self) -> &EvidenceReference {
        &self.left
    }

    pub fn right(&self) -> &EvidenceReference {
        &self.right
    }

    pub fn strength(&self) -> CorrelationStrength {
        self.strength
    }

    pub fn basis(&self) -> &CorrelationBasis {
        &self.basis
    }
}

fn shared_attribute_matches(
    attribute: SharedAttribute,
    left: &UnifiedEvent,
    right: &UnifiedEvent,
) -> bool {
    match (attribute, &left.kind, &right.kind) {
        (
            SharedAttribute::FilePath,
            UnifiedEventKind::FileChange(left),
            UnifiedEventKind::FileChange(right),
        ) => left.path == right.path,
        (
            SharedAttribute::FileHash,
            UnifiedEventKind::FileChange(left),
            UnifiedEventKind::FileChange(right),
        ) => left.sha256.is_some() && left.sha256 == right.sha256,
        (SharedAttribute::ProcessId, _, _) => {
            let (Some(left), Some(right)) = (left.process_snapshot(), right.process_snapshot())
            else {
                return false;
            };
            left.pid == right.pid
                && left.process_start_time_utc_unix_ms.is_some()
                && left.process_start_time_utc_unix_ms == right.process_start_time_utc_unix_ms
        }
        (SharedAttribute::ProcessName, _, _) => {
            let (Some(left), Some(right)) = (left.process_snapshot(), right.process_snapshot())
            else {
                return false;
            };
            left.executable_name
                .eq_ignore_ascii_case(&right.executable_name)
        }
        (SharedAttribute::ParentProcessId, _, _) => {
            let (Some(left), Some(right)) = (left.process_snapshot(), right.process_snapshot())
            else {
                return false;
            };
            left.parent_pid == right.parent_pid
        }
        _ => false,
    }
}

fn shared_attribute_uses_evidence(
    attribute: SharedAttribute,
    left: EvidenceKind,
    right: EvidenceKind,
) -> bool {
    let expected = match attribute {
        SharedAttribute::FilePath => EvidenceKind::FilePath,
        SharedAttribute::FileHash => EvidenceKind::FileHash,
        SharedAttribute::ProcessId => EvidenceKind::ProcessIdentity,
        SharedAttribute::ProcessName => EvidenceKind::ProcessName,
        SharedAttribute::ParentProcessId => EvidenceKind::ParentProcessId,
    };
    left == expected && right == expected
}

fn is_file_to_process_snapshot(left: &UnifiedEvent, right: &UnifiedEvent) -> bool {
    matches!(
        (&left.kind, &right.kind),
        (
            UnifiedEventKind::FileChange(_),
            UnifiedEventKind::ProcessSnapshot(_)
        ) | (
            UnifiedEventKind::ProcessSnapshot(_),
            UnifiedEventKind::FileChange(_)
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(sequence: u64) -> EventReference {
        EventReference::new(SessionId::new("session-a").unwrap(), sequence).unwrap()
    }

    fn file_event(sequence: u64, timestamp: u128, path: &str) -> UnifiedEvent {
        UnifiedEvent::from_file_event(
            reference(sequence),
            &FileIntegrityEvent {
                timestamp_unix_ms: timestamp,
                path: path.to_owned(),
                event_type: FileEventType::Modified,
                sha256: Some("a".repeat(64)),
            },
        )
        .unwrap()
    }

    #[test]
    fn references_require_a_valid_session_and_nonzero_sequence() {
        assert!(SessionId::new("").is_err());
        assert!(SessionId::new("bad\nsession").is_err());
        assert!(SessionId::new("x".repeat(MAX_SESSION_ID_BYTES + 1)).is_err());
        assert!(EventReference::new(SessionId::new("session-a").unwrap(), 0).is_err());
        assert_eq!(reference(3).event_sequence(), 3);
        assert_eq!(reference(3).session_id().as_str(), "session-a");
    }

    #[test]
    fn evidence_references_must_exist_on_the_referenced_event() {
        let file = file_event(1, 100, "/root/file.txt");
        assert!(EvidenceReference::new(&file, EvidenceKind::FilePath).is_ok());
        assert!(EvidenceReference::new(&file, EvidenceKind::ProcessId).is_err());
        let deleted = UnifiedEvent::from_file_event(
            reference(3),
            &FileIntegrityEvent {
                timestamp_unix_ms: 102,
                path: "/root/deleted.txt".to_owned(),
                event_type: FileEventType::Deleted,
                sha256: None,
            },
        )
        .unwrap();
        assert!(EvidenceReference::new(&deleted, EvidenceKind::FileHash).is_err());

        let process = UnifiedEvent::from_process_snapshot(
            reference(2),
            101,
            &ProcessInfo {
                pid: 42,
                parent_pid: 1,
                executable_name: "sample.exe".to_owned(),
            },
        )
        .unwrap();
        let snapshot = match process.kind() {
            UnifiedEventKind::ProcessSnapshot(snapshot) => snapshot,
            _ => unreachable!(),
        };
        assert!(snapshot.is_snapshot_only());
        assert_eq!(snapshot.pid(), 42);
        assert!(EvidenceReference::new(&process, EvidenceKind::ProcessId).is_ok());
        assert!(EvidenceReference::new(&process, EvidenceKind::FileHash).is_err());
    }

    #[test]
    fn direct_correlation_requires_an_explicit_source_record_link() {
        let unlinked_source = file_event(2, 101, "/root/a.txt");
        let target = file_event(1, 100, "/root/b.txt");
        let left = EvidenceReference::new(&unlinked_source, EvidenceKind::FilePath).unwrap();
        let right = EvidenceReference::new(&target, EvidenceKind::FilePath).unwrap();
        let basis = CorrelationBasis::ExplicitEventLink {
            source: reference(2),
            target: reference(1),
        };
        assert!(unlinked_source
            .clone()
            .with_verified_explicit_link(
                EventReference::new(SessionId::new("session-b").unwrap(), 2).unwrap()
            )
            .is_err());
        assert!(EventCorrelation::new(
            left.clone(),
            right.clone(),
            CorrelationStrength::Direct,
            basis.clone(),
            &unlinked_source,
            &target,
        )
        .is_err());

        let source = unlinked_source
            .with_verified_explicit_link(reference(1))
            .unwrap();
        let correlation = EventCorrelation::new(
            left.clone(),
            right.clone(),
            CorrelationStrength::Direct,
            basis,
            &source,
            &target,
        )
        .unwrap();
        assert_eq!(correlation.strength(), CorrelationStrength::Direct);

        assert!(EventCorrelation::new(
            left,
            right,
            CorrelationStrength::Direct,
            CorrelationBasis::ExplicitEventLink {
                source: reference(1),
                target: reference(2),
            },
            &source,
            &target,
        )
        .is_err());
    }

    #[test]
    fn process_snapshot_cannot_be_directly_attributed_to_a_file_change() {
        let file = file_event(1, 100, "/root/changed.txt")
            .with_verified_explicit_link(reference(2))
            .unwrap();
        let process = UnifiedEvent::from_process_snapshot(
            reference(2),
            101,
            &ProcessInfo {
                pid: 7,
                parent_pid: 1,
                executable_name: "sample.exe".to_owned(),
            },
        )
        .unwrap();
        let file_evidence = EvidenceReference::new(&file, EvidenceKind::FilePath).unwrap();
        let process_evidence = EvidenceReference::new(&process, EvidenceKind::ProcessId).unwrap();

        assert!(EventCorrelation::new(
            file_evidence,
            process_evidence,
            CorrelationStrength::Direct,
            CorrelationBasis::ExplicitEventLink {
                source: reference(1),
                target: reference(2),
            },
            &file,
            &process,
        )
        .is_err());
    }

    #[test]
    fn process_id_correlation_requires_matching_start_time_identity() {
        let process = |sequence, observed_at, started_at| {
            UnifiedEvent::from_process_snapshot_with_start_time(
                reference(sequence),
                observed_at,
                &ProcessInfo {
                    pid: 7,
                    parent_pid: 1,
                    executable_name: "sample.exe".to_owned(),
                },
                started_at,
            )
            .unwrap()
        };
        let first = process(1, 200, Some(100));
        let reused_pid = process(2, 300, Some(250));
        let same_identity = process(3, 400, Some(100));
        let identity_evidence = |event: &UnifiedEvent| {
            EvidenceReference::new(event, EvidenceKind::ProcessIdentity).unwrap()
        };

        assert!(EventCorrelation::new(
            identity_evidence(&first),
            identity_evidence(&reused_pid),
            CorrelationStrength::Contextual,
            CorrelationBasis::SharedAttribute {
                attribute: SharedAttribute::ProcessId,
            },
            &first,
            &reused_pid,
        )
        .is_err());
        assert!(EventCorrelation::new(
            identity_evidence(&first),
            identity_evidence(&same_identity),
            CorrelationStrength::Contextual,
            CorrelationBasis::SharedAttribute {
                attribute: SharedAttribute::ProcessId,
            },
            &first,
            &same_identity,
        )
        .is_ok());

        let unknown_start = process(4, 500, None);
        assert!(EvidenceReference::new(&unknown_start, EvidenceKind::ProcessIdentity).is_err());
    }

    #[test]
    fn temporal_and_contextual_links_validate_their_declared_evidence() {
        let first = file_event(1, 100, "/root/same.txt");
        let second = file_event(2, 120, "/root/same.txt");
        let left = EvidenceReference::new(&first, EvidenceKind::FilePath).unwrap();
        let right = EvidenceReference::new(&second, EvidenceKind::FilePath).unwrap();
        let left_time = EvidenceReference::new(&first, EvidenceKind::ObservationTime).unwrap();
        let right_time = EvidenceReference::new(&second, EvidenceKind::ObservationTime).unwrap();

        assert!(EventCorrelation::new(
            left_time.clone(),
            right_time.clone(),
            CorrelationStrength::Temporal,
            CorrelationBasis::TimeWindow {
                maximum_delta_ms: 20,
            },
            &first,
            &second,
        )
        .is_ok());

        let other_session = UnifiedEvent::from_file_event(
            EventReference::new(SessionId::new("session-b").unwrap(), 3).unwrap(),
            &FileIntegrityEvent {
                timestamp_unix_ms: 120,
                path: "/root/same.txt".to_owned(),
                event_type: FileEventType::Modified,
                sha256: Some("a".repeat(64)),
            },
        )
        .unwrap();
        let other_session_evidence =
            EvidenceReference::new(&other_session, EvidenceKind::FilePath).unwrap();
        assert!(EventCorrelation::new(
            left.clone(),
            other_session_evidence,
            CorrelationStrength::Contextual,
            CorrelationBasis::SharedAttribute {
                attribute: SharedAttribute::FilePath,
            },
            &first,
            &other_session,
        )
        .is_err());

        assert!(EventCorrelation::new(
            left_time,
            right_time,
            CorrelationStrength::Temporal,
            CorrelationBasis::TimeWindow {
                maximum_delta_ms: 19,
            },
            &first,
            &second,
        )
        .is_err());
        assert!(EventCorrelation::new(
            left.clone(),
            right.clone(),
            CorrelationStrength::Contextual,
            CorrelationBasis::SharedAttribute {
                attribute: SharedAttribute::FilePath,
            },
            &first,
            &second,
        )
        .is_ok());
        assert!(EventCorrelation::new(
            left,
            right,
            CorrelationStrength::Contextual,
            CorrelationBasis::SharedAttribute {
                attribute: SharedAttribute::ProcessId,
            },
            &first,
            &second,
        )
        .is_err());
    }

    #[test]
    fn a_mismatched_event_reference_cannot_be_used_as_evidence() {
        let first = file_event(1, 100, "/root/one.txt");
        let second = file_event(2, 101, "/root/two.txt");
        let left = EvidenceReference::new(&first, EvidenceKind::FilePath).unwrap();
        let right = EvidenceReference::new(&first, EvidenceKind::FileHash).unwrap();
        assert!(EventCorrelation::new(
            left,
            right,
            CorrelationStrength::Unknown,
            CorrelationBasis::InsufficientEvidence,
            &first,
            &second,
        )
        .is_err());
    }
}
