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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceCoverage {
    source: CoverageSource,
    state: CoverageState,
    events_lost: u64,
    detail: Option<String>,
}

impl SourceCoverage {
    pub fn new(
        source: CoverageSource,
        state: CoverageState,
        events_lost: u64,
        detail: Option<String>,
    ) -> Result<Self, ModelError> {
        if (state != CoverageState::Complete || events_lost > 0)
            && detail.as_deref().is_none_or(str::is_empty)
        {
            return Err(ModelError::InvalidAssessment(
                "non-complete or lossy source coverage requires a detail".to_owned(),
            ));
        }
        Ok(Self {
            source,
            state,
            events_lost,
            detail,
        })
    }

    pub fn source(&self) -> CoverageSource {
        self.source
    }

    pub fn state(&self) -> CoverageState {
        self.state
    }

    pub fn events_lost(&self) -> u64 {
        self.events_lost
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
            && sources
                .iter()
                .any(|source| source.state != CoverageState::Complete || source.events_lost > 0)
        {
            return Err(ModelError::InvalidAssessment(
                "complete coverage cannot include incomplete or lossy sources".to_owned(),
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
            0,
            None
        )
        .is_err());

        let source = SourceCoverage::new(
            CoverageSource::ProcessActivity,
            CoverageState::NotCollected,
            0,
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
    fn lossy_sources_and_duplicate_source_statuses_are_rejected() {
        assert!(
            SourceCoverage::new(CoverageSource::Fim, CoverageState::Degraded, 1, None).is_err()
        );
        let fim =
            SourceCoverage::new(CoverageSource::Fim, CoverageState::Complete, 0, None).unwrap();
        assert!(CoverageAssessment::new(
            CoverageState::Complete,
            vec![fim.clone(), fim],
            vec!["duplicate source".to_owned()],
        )
        .is_err());
    }
}
