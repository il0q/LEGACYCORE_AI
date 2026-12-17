use super::model::{EvidenceReference, ModelError};
use serde::Serialize;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: u8) -> Option<Self> {
        match score {
            0..=9 => Some(Self::Info),
            10..=29 => Some(Self::Low),
            30..=54 => Some(Self::Medium),
            55..=79 => Some(Self::High),
            80..=100 => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RiskAssessment {
    score: u8,
    level: RiskLevel,
    evidence: Vec<EvidenceReference>,
    reasons: Vec<String>,
    rule_ids: Vec<String>,
}

impl RiskAssessment {
    pub fn new(
        score: u8,
        evidence: Vec<EvidenceReference>,
        reasons: Vec<String>,
        rule_ids: Vec<String>,
    ) -> Result<Self, ModelError> {
        let level = RiskLevel::from_score(score).ok_or_else(|| {
            ModelError::InvalidAssessment("risk score must be from 0 to 100".into())
        })?;
        if evidence.is_empty() || has_duplicates(&evidence) {
            return Err(ModelError::InvalidAssessment(
                "risk assessment requires unique evidence references".to_owned(),
            ));
        }
        if reasons.is_empty() || reasons.iter().any(|reason| reason.trim().is_empty()) {
            return Err(ModelError::InvalidAssessment(
                "risk assessment requires non-empty reasons".to_owned(),
            ));
        }
        if rule_ids.is_empty()
            || rule_ids.iter().any(|rule_id| rule_id.trim().is_empty())
            || has_duplicates(&rule_ids)
        {
            return Err(ModelError::InvalidAssessment(
                "risk assessment requires unique, non-empty rule IDs".to_owned(),
            ));
        }
        Ok(Self {
            score,
            level,
            evidence,
            reasons,
            rule_ids,
        })
    }

    pub fn score(&self) -> u8 {
        self.score
    }

    pub fn level(&self) -> RiskLevel {
        self.level
    }

    pub fn evidence(&self) -> &[EvidenceReference] {
        &self.evidence
    }

    pub fn reasons(&self) -> &[String] {
        &self.reasons
    }

    pub fn rule_ids(&self) -> &[String] {
        &self.rule_ids
    }
}

fn has_duplicates<T: Eq + std::hash::Hash>(values: &[T]) -> bool {
    let unique: HashSet<_> = values.iter().collect();
    unique.len() != values.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fim::{FileEventType, FileIntegrityEvent};
    use crate::intelligence::model::{EventReference, EvidenceKind, SessionId, UnifiedEvent};

    fn evidence() -> EvidenceReference {
        let event = UnifiedEvent::from_file_event(
            EventReference::new(SessionId::new("session-a").unwrap(), 1).unwrap(),
            &FileIntegrityEvent {
                timestamp_unix_ms: 100,
                path: "/root/file.txt".to_owned(),
                event_type: FileEventType::Created,
                sha256: Some("a".repeat(64)),
            },
        )
        .unwrap();
        EvidenceReference::new(&event, EvidenceKind::FilePath).unwrap()
    }

    #[test]
    fn risk_levels_follow_their_documented_score_ranges() {
        for (score, expected) in [
            (9, RiskLevel::Info),
            (10, RiskLevel::Low),
            (29, RiskLevel::Low),
            (30, RiskLevel::Medium),
            (54, RiskLevel::Medium),
            (55, RiskLevel::High),
            (79, RiskLevel::High),
            (80, RiskLevel::Critical),
            (100, RiskLevel::Critical),
        ] {
            let assessment = RiskAssessment::new(
                score,
                vec![evidence()],
                vec!["synthetic reason".to_owned()],
                vec!["test.rule".to_owned()],
            )
            .unwrap();
            assert_eq!(assessment.level(), expected);
        }
        assert!(RiskLevel::from_score(101).is_none());
    }

    #[test]
    fn risk_assessments_require_evidence_reasons_and_rule_ids() {
        assert!(
            RiskAssessment::new(0, vec![], vec!["reason".into()], vec!["rule".into()]).is_err()
        );
        assert!(RiskAssessment::new(10, vec![evidence()], vec![], vec!["rule".into()]).is_err());
        assert!(RiskAssessment::new(10, vec![evidence()], vec!["reason".into()], vec![]).is_err());
    }
}
