use super::model::{EvidenceReference, ModelError};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Unknown,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfidenceAssessment {
    level: ConfidenceLevel,
    evidence: Vec<EvidenceReference>,
    reasons: Vec<String>,
}

impl ConfidenceAssessment {
    pub fn new(
        level: ConfidenceLevel,
        evidence: Vec<EvidenceReference>,
        reasons: Vec<String>,
    ) -> Result<Self, ModelError> {
        if reasons.is_empty() || reasons.iter().any(|reason| reason.trim().is_empty()) {
            return Err(ModelError::InvalidAssessment(
                "confidence assessment requires non-empty reasons".to_owned(),
            ));
        }
        if level != ConfidenceLevel::Unknown && evidence.is_empty() {
            return Err(ModelError::InvalidAssessment(
                "known confidence levels require evidence references".to_owned(),
            ));
        }
        Ok(Self {
            level,
            evidence,
            reasons,
        })
    }

    pub fn level(&self) -> ConfidenceLevel {
        self.level
    }

    pub fn evidence(&self) -> &[EvidenceReference] {
        &self.evidence
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_confidence_requires_an_explanation_but_not_fake_evidence() {
        let assessment = ConfidenceAssessment::new(
            ConfidenceLevel::Unknown,
            vec![],
            vec!["not observed".into()],
        )
        .unwrap();
        assert_eq!(assessment.level(), ConfidenceLevel::Unknown);
        assert!(assessment.evidence().is_empty());
        assert!(ConfidenceAssessment::new(ConfidenceLevel::Unknown, vec![], vec![]).is_err());
        assert!(
            ConfidenceAssessment::new(ConfidenceLevel::High, vec![], vec!["reason".into()])
                .is_err()
        );
    }
}
