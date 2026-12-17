use super::model::ModelError;
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Complete,
    Limited,
    Degraded,
    Unavailable,
    NotCollected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageSource {
    EventLog,
    Fim,
    IntelligenceAnalysis,
    ProcessInventorySnapshot,
    ProcessActivity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CounterObservation {
    Exact { value: u64 },
    Saturated { lower_bound: u64 },
}

impl CounterObservation {
    pub fn from_recorded_value(value: u64, saturated: Option<bool>) -> Self {
        match saturated {
            Some(false) => Self::Exact { value },
            Some(true) => Self::Saturated { lower_bound: value },
            None if value == u64::MAX => Self::Saturated { lower_bound: value },
            None => Self::Exact { value },
        }
    }

    pub fn merge_cumulative(self, other: Self) -> Self {
        match (self, other) {
            (Self::Saturated { lower_bound: left }, Self::Saturated { lower_bound: right }) => {
                Self::Saturated {
                    lower_bound: left.max(right),
                }
            }
            (Self::Saturated { lower_bound }, Self::Exact { value })
            | (Self::Exact { value }, Self::Saturated { lower_bound }) => Self::Saturated {
                lower_bound: lower_bound.max(value),
            },
            (Self::Exact { value: left }, Self::Exact { value: right }) => Self::Exact {
                value: left.max(right),
            },
        }
    }

    pub fn is_saturated(self) -> bool {
        matches!(self, Self::Saturated { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LossAssessment {
    NoEvidence,
    Known {
        indicators: Vec<LossIndicator>,
    },
    Unknown {
        reason: String,
        indicators: Vec<LossIndicator>,
    },
}

impl LossAssessment {
    pub fn no_evidence() -> Self {
        Self::NoEvidence
    }

    pub fn is_no_evidence(&self) -> bool {
        matches!(self, Self::NoEvidence)
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::NoEvidence => true,
            Self::Known { indicators } => {
                !indicators.is_empty() && indicators.iter().all(LossIndicator::has_positive_count)
            }
            Self::Unknown { reason, indicators } => {
                !reason.trim().is_empty()
                    && indicators
                        .iter()
                        .all(LossIndicator::has_valid_count_or_qualifier)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LossIndicator {
    DroppedNotifications { count: u64 },
    DroppedPaths { count: u64 },
    DroppedNotificationsSaturated { lower_bound: u64 },
    DroppedPathsSaturated { lower_bound: u64 },
    LateEventsRejected { count: u64 },
    PathDetailsTruncated,
    CorrelationsTruncated,
    IncompleteSession,
    SourceDegraded,
    SourceUnavailable,
}

impl LossIndicator {
    fn has_valid_count_or_qualifier(&self) -> bool {
        match self {
            Self::DroppedNotifications { count }
            | Self::DroppedPaths { count }
            | Self::LateEventsRejected { count } => *count > 0,
            Self::DroppedNotificationsSaturated { lower_bound }
            | Self::DroppedPathsSaturated { lower_bound } => *lower_bound > 0,
            Self::PathDetailsTruncated
            | Self::CorrelationsTruncated
            | Self::IncompleteSession
            | Self::SourceDegraded
            | Self::SourceUnavailable => true,
        }
    }

    fn has_positive_count(&self) -> bool {
        match self {
            Self::DroppedNotifications { count }
            | Self::DroppedPaths { count }
            | Self::LateEventsRejected { count } => *count > 0,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceCoverage {
    source: CoverageSource,
    state: CoverageState,
    loss_assessment: LossAssessment,
    detail: Option<String>,
}

impl SourceCoverage {
    pub fn new(
        source: CoverageSource,
        state: CoverageState,
        loss_assessment: LossAssessment,
        detail: Option<String>,
    ) -> Result<Self, ModelError> {
        if !loss_assessment.is_valid() {
            return Err(ModelError::InvalidAssessment(
                "loss assessment has invalid indicators or reason".to_owned(),
            ));
        }
        if (state != CoverageState::Complete || !loss_assessment.is_no_evidence())
            && detail.as_deref().is_none_or(str::is_empty)
        {
            return Err(ModelError::InvalidAssessment(
                "non-complete or loss-assessed source coverage requires a detail".to_owned(),
            ));
        }
        if state == CoverageState::Complete && !loss_assessment.is_no_evidence() {
            return Err(ModelError::InvalidAssessment(
                "complete source coverage cannot include a loss assessment".to_owned(),
            ));
        }
        Ok(Self {
            source,
            state,
            loss_assessment,
            detail,
        })
    }

    pub fn source(&self) -> CoverageSource {
        self.source
    }

    pub fn state(&self) -> CoverageState {
        self.state
    }

    pub fn loss_assessment(&self) -> &LossAssessment {
        &self.loss_assessment
    }

    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageAssessment {
    state: CoverageState,
    sources: Vec<SourceCoverage>,
    reasons: Vec<String>,
}

impl CoverageAssessment {
    pub fn new(
        state: CoverageState,
        sources: Vec<SourceCoverage>,
        reasons: Vec<String>,
    ) -> Result<Self, ModelError> {
        if sources.is_empty() {
            return Err(ModelError::InvalidAssessment(
                "coverage assessment requires source statuses".to_owned(),
            ));
        }
        let unique_sources: HashSet<_> = sources.iter().map(SourceCoverage::source).collect();
        if unique_sources.len() != sources.len() {
            return Err(ModelError::InvalidAssessment(
                "coverage assessment must contain each source only once".to_owned(),
            ));
        }
        if state == CoverageState::Complete
            && sources.iter().any(|source| {
                source.state != CoverageState::Complete || !source.loss_assessment.is_no_evidence()
            })
        {
            return Err(ModelError::InvalidAssessment(
                "complete coverage cannot include incomplete or loss-assessed sources".to_owned(),
            ));
        }
        if reasons.is_empty() || reasons.iter().any(|reason| reason.trim().is_empty()) {
            return Err(ModelError::InvalidAssessment(
                "coverage assessment requires non-empty reasons".to_owned(),
            ));
        }
        Ok(Self {
            state,
            sources,
            reasons,
        })
    }

    pub fn state(&self) -> CoverageState {
        self.state
    }

    pub fn sources(&self) -> &[SourceCoverage] {
        &self.sources
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_coverage_must_be_explained_and_is_not_reported_as_complete() {
        assert!(SourceCoverage::new(
            CoverageSource::ProcessActivity,
            CoverageState::NotCollected,
            LossAssessment::no_evidence(),
            None
        )
        .is_err());

        let source = SourceCoverage::new(
            CoverageSource::ProcessActivity,
            CoverageState::NotCollected,
            LossAssessment::no_evidence(),
            Some("no process activity source is configured".to_owned()),
        )
        .unwrap();
        let assessment = CoverageAssessment::new(
            CoverageState::Limited,
            vec![source],
            vec!["process-to-file attribution is unavailable".to_owned()],
        )
        .unwrap();
        assert_eq!(assessment.state(), CoverageState::Limited);
        assert_eq!(assessment.sources()[0].state(), CoverageState::NotCollected);
        assert!(CoverageAssessment::new(
            CoverageState::Complete,
            assessment.sources.clone(),
            vec!["synthetic complete claim".to_owned()],
        )
        .is_err());
    }

    #[test]
    fn loss_assessments_require_evidence_and_explanation() {
        assert!(SourceCoverage::new(
            CoverageSource::Fim,
            CoverageState::Degraded,
            LossAssessment::Known {
                indicators: vec![LossIndicator::DroppedNotifications { count: 2 }],
            },
            None,
        )
        .is_err());
        assert!(SourceCoverage::new(
            CoverageSource::Fim,
            CoverageState::Complete,
            LossAssessment::Unknown {
                reason: "session incomplete".to_owned(),
                indicators: vec![LossIndicator::IncompleteSession],
            },
            Some("session incomplete".to_owned()),
        )
        .is_err());
        assert!(SourceCoverage::new(
            CoverageSource::Fim,
            CoverageState::Degraded,
            LossAssessment::Known {
                indicators: vec![LossIndicator::DroppedNotifications { count: 0 }],
            },
            Some("zero is not evidence of loss".to_owned()),
        )
        .is_err());

        let fim = SourceCoverage::new(
            CoverageSource::Fim,
            CoverageState::Complete,
            LossAssessment::no_evidence(),
            None,
        )
        .unwrap();
        assert!(CoverageAssessment::new(
            CoverageState::Complete,
            vec![fim.clone(), fim],
            vec!["duplicate source".to_owned()],
        )
        .is_err());
    }

    #[test]
    fn no_evidence_is_distinct_from_known_and_unknown_loss() {
        let no_evidence = serde_json::to_value(LossAssessment::no_evidence()).unwrap();
        let known = serde_json::to_value(LossAssessment::Known {
            indicators: vec![LossIndicator::DroppedPaths { count: 3 }],
        })
        .unwrap();
        let unknown = serde_json::to_value(LossAssessment::Unknown {
            reason: "the session ended before source status was recorded".to_owned(),
            indicators: vec![LossIndicator::IncompleteSession],
        })
        .unwrap();

        assert_eq!(no_evidence["status"], "no_evidence");
        assert_eq!(known["status"], "known");
        assert_eq!(known["indicators"][0]["count"], 3);
        assert_eq!(unknown["status"], "unknown");
        assert_eq!(unknown["indicators"][0]["kind"], "incomplete_session");
    }
}
