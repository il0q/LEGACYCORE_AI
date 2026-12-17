use super::behavior::{BehaviorAnalysis, BehaviorFinding, BehaviorPattern, FindingReliability};
use super::confidence::{ConfidenceAssessment, ConfidenceLevel};
use super::coverage::CoverageAssessment;
use super::model::{
    CorrelationStrength, EventReference, EvidenceKind, EvidenceReference, ModelError, SessionId,
    UnifiedEvent,
};
use super::risk::RiskAssessment;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;

pub const INTELLIGENCE_ALERT_SCHEMA_VERSION: u32 = 3;
const MAX_ALERT_EVIDENCE_REFERENCES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntelligenceAlert {
    pub alert_id: String,
    pub schema_version: u32,
    pub rule_id: String,
    pub risk: RiskAssessment,
    pub confidence: ConfidenceAssessment,
    pub coverage: CoverageAssessment,
    pub reasons: Vec<String>,
    pub evidence: Vec<EvidenceReference>,
    pub omitted_evidence_references: usize,
    pub correlation_strengths: Vec<CorrelationStrength>,
    pub event_count: u64,
    pub repeat_count: u64,
    pub data_limitations: Vec<String>,
}

#[derive(Debug)]
pub enum AlertBuildError {
    MissingEvidence(EventReference),
    InvalidModel(ModelError),
}

impl fmt::Display for AlertBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEvidence(reference) => write!(
                formatter,
                "behavior finding references missing source event {}:{}",
                reference.session_id().as_str(),
                reference.event_sequence()
            ),
            Self::InvalidModel(error) => write!(formatter, "invalid intelligence alert: {error}"),
        }
    }
}

impl Error for AlertBuildError {}

impl From<ModelError> for AlertBuildError {
    fn from(error: ModelError) -> Self {
        Self::InvalidModel(error)
    }
}

pub fn build_intelligence_alerts(
    session_id: &SessionId,
    behavior: &BehaviorAnalysis,
    coverage: &CoverageAssessment,
    correlations: &[super::model::EventCorrelation],
    events: &[UnifiedEvent],
) -> Result<Vec<IntelligenceAlert>, AlertBuildError> {
    let event_lookup = events
        .iter()
        .map(|event| (event.reference(), event))
        .collect::<HashMap<_, _>>();
    let mut alerts = Vec::new();

    for (pattern, rule_id) in [
        (
            BehaviorPattern::RepeatedPathActivity,
            "behavior.repeated_path_activity",
        ),
        (
            BehaviorPattern::UnusualFileChangeBurst,
            "behavior.unusual_file_change_burst",
        ),
    ] {
        let findings = behavior
            .windows()
            .iter()
            .flat_map(|window| window.findings())
            .filter(|finding| finding.pattern() == pattern)
            .collect::<Vec<_>>();
        if findings.is_empty() {
            continue;
        }

        let mut event_count = 0u64;
        let mut evidence = Vec::new();
        let mut evidence_references = HashSet::new();
        let mut omitted_evidence_references = 0usize;
        for finding in &findings {
            event_count = event_count.saturating_add(finding.event_count());
            for reference in finding.evidence() {
                if !evidence_references.insert(reference.clone()) {
                    continue;
                }
                let event = event_lookup
                    .get(reference)
                    .ok_or_else(|| AlertBuildError::MissingEvidence(reference.clone()))?;
                let evidence_reference = EvidenceReference::new(event, EvidenceKind::FilePath)?;
                if evidence.len() < MAX_ALERT_EVIDENCE_REFERENCES {
                    evidence.push(evidence_reference);
                } else {
                    omitted_evidence_references = omitted_evidence_references.saturating_add(1);
                }
            }
        }

        let repeat_count = findings.len() as u64;
        let score = risk_score(pattern, repeat_count);
        let reasons = risk_reasons(pattern, repeat_count);
        let risk = RiskAssessment::new(
            score,
            evidence.clone(),
            reasons.clone(),
            vec![rule_id.to_owned()],
        )?;
        let confidence_level = confidence_level(pattern, &findings, behavior);
        let confidence = ConfidenceAssessment::new(
            confidence_level,
            evidence.clone(),
            vec![confidence_reason(confidence_level, pattern).to_owned()],
        )?;
        let correlation_strengths = finding_correlations(&evidence_references, correlations);
        let alert_id = alert_id(session_id, rule_id);
        let data_limitations = coverage.reasons().to_vec();

        alerts.push(IntelligenceAlert {
            alert_id,
            schema_version: INTELLIGENCE_ALERT_SCHEMA_VERSION,
            rule_id: rule_id.to_owned(),
            risk,
            confidence,
            coverage: coverage.clone(),
            reasons,
            evidence,
            omitted_evidence_references,
            correlation_strengths,
            event_count,
            repeat_count,
            data_limitations,
        });
    }

    Ok(alerts)
}

fn risk_score(pattern: BehaviorPattern, repeat_count: u64) -> u8 {
    match pattern {
        BehaviorPattern::RepeatedPathActivity => 5,
        BehaviorPattern::UnusualFileChangeBurst => match repeat_count {
            0 => 0,
            1 => 35,
            2 => 45,
            3..=4 => 55,
            _ => 80,
        },
    }
}

fn risk_reasons(pattern: BehaviorPattern, repeat_count: u64) -> Vec<String> {
    match pattern {
        BehaviorPattern::RepeatedPathActivity => vec![
            "The same path was observed repeatedly within a time window.".to_owned(),
            "Path repetition alone is weak evidence and does not imply malicious intent.".to_owned(),
        ],
        BehaviorPattern::UnusualFileChangeBurst => vec![
            format!(
                "File-change volume exceeded the warmed-up active-window baseline in {repeat_count} separate window(s)."
            ),
            match repeat_count {
                1 => "One anomalous window is scored medium; it does not qualify for high or critical severity.".to_owned(),
                2 => "Two anomalous windows remain below the high-risk threshold.".to_owned(),
                3..=4 => "Three or four separate anomalous windows with multiple paths qualify for high risk.".to_owned(),
                _ => "Five or more separate anomalous windows with multiple paths qualify for critical risk.".to_owned(),
            },
        ],
    }
}

fn confidence_level(
    pattern: BehaviorPattern,
    findings: &[&BehaviorFinding],
    behavior: &BehaviorAnalysis,
) -> ConfidenceLevel {
    if behavior.fim_coverage_state() != super::coverage::CoverageState::Complete
        || findings
            .iter()
            .any(|finding| finding.reliability() == FindingReliability::Provisional)
    {
        return ConfidenceLevel::Low;
    }
    match pattern {
        BehaviorPattern::RepeatedPathActivity => ConfidenceLevel::Medium,
        BehaviorPattern::UnusualFileChangeBurst
            if findings
                .iter()
                .all(|finding| finding.reliability() == FindingReliability::Supported) =>
        {
            ConfidenceLevel::High
        }
        BehaviorPattern::UnusualFileChangeBurst => ConfidenceLevel::Low,
    }
}

fn confidence_reason(level: ConfidenceLevel, pattern: BehaviorPattern) -> &'static str {
    match (level, pattern) {
        (ConfidenceLevel::High, _) => {
            "All contributing burst findings are supported by complete FIM coverage."
        }
        (ConfidenceLevel::Medium, BehaviorPattern::RepeatedPathActivity) => {
            "Repeated-path evidence is directly observed but is not, by itself, anomalous."
        }
        _ => "Coverage or supporting evidence is limited; this does not reduce the reported risk score.",
    }
}

fn finding_correlations(
    evidence: &HashSet<EventReference>,
    correlations: &[super::model::EventCorrelation],
) -> Vec<CorrelationStrength> {
    let mut strengths = Vec::new();
    for correlation in correlations {
        if evidence.contains(correlation.left().event())
            && evidence.contains(correlation.right().event())
            && !strengths.contains(&correlation.strength())
        {
            strengths.push(correlation.strength());
        }
    }
    if strengths.is_empty() {
        strengths.push(CorrelationStrength::Unknown);
    }
    strengths
}

fn alert_id(session_id: &SessionId, rule_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(session_id.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(rule_id.as_bytes());
    let digest = hasher.finalize();
    format!("intel-{}", &hex_digest(&digest)[..32])
}

fn hex_digest(digest: &[u8]) -> String {
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}
