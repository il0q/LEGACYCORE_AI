use crate::fim::{FileEventType, FileIntegrityEvent, QueueOverflow, ScanCause};
use crate::ProcessInfo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEDUP_CAPACITY: usize = 4096;
const DEDUP_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_REASON_LENGTH: usize = 512;

#[derive(Debug)]
pub enum DetectionError {
    ReadConfig(std::io::Error),
    ParseConfig(toml::de::Error),
    InvalidConfig(String),
    Clock(std::time::SystemTimeError),
}

impl fmt::Display for DetectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReadConfig(error) => write!(formatter, "could not read rules file: {error}"),
            Self::ParseConfig(error) => write!(formatter, "invalid TOML rules file: {error}"),
            Self::InvalidConfig(message) => write!(formatter, "invalid detection rules: {message}"),
            Self::Clock(error) => write!(formatter, "system clock error: {error}"),
        }
    }
}

impl Error for DetectionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ReadConfig(error) => Some(error),
            Self::ParseConfig(error) => Some(error),
            Self::Clock(error) => Some(error),
            Self::InvalidConfig(_) => None,
        }
    }
}

impl From<std::time::SystemTimeError> for DetectionError {
    fn from(error: std::time::SystemTimeError) -> Self {
        Self::Clock(error)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RuleKind {
    FileEvent,
    FileSha256Match,
    FileExtension,
    ProcessNameMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AllowlistKind {
    Sha256,
    PathPrefix,
    ProcessName,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    schema_version: u32,
    rules: Vec<RuleConfig>,
    #[serde(default)]
    allowlists: Vec<AllowlistConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    id: String,
    version: u32,
    kind: RuleKind,
    severity: Severity,
    reason: String,
    #[serde(default)]
    event_types: Vec<FileEventType>,
    #[serde(default)]
    sha256: Vec<String>,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    process_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowlistConfig {
    rule_id: String,
    kind: AllowlistKind,
    value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectionAlert {
    pub rule_id: String,
    pub rule_version: u32,
    pub severity: Severity,
    pub reason: String,
    pub timestamp_utc_unix_ms: u128,
    pub evidence: DetectionEvidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct DetectionEvidence {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_cause: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<FileEventType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_snapshot_only: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "record_type", rename_all = "snake_case")]
pub enum DetectionRecord {
    Alert(DetectionAlert),
    Status(DetectionStatus),
}

#[derive(Debug, Serialize)]
pub struct DetectionStatus {
    pub source: String,
    pub state: String,
    pub timestamp_utc_unix_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_notifications: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_paths: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_notifications_saturated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_paths_saturated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppressed_repeats: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dedup_cache_evictions: Option<u64>,
}

impl DetectionStatus {
    pub fn new(source: &str, state: &str, detail: Option<String>) -> Result<Self, DetectionError> {
        Ok(Self {
            source: source.to_owned(),
            state: state.to_owned(),
            timestamp_utc_unix_ms: utc_now_unix_ms()?,
            detail,
            dropped_notifications: None,
            dropped_paths: None,
            dropped_notifications_saturated: None,
            dropped_paths_saturated: None,
            suppressed_repeats: None,
            dedup_cache_evictions: None,
        })
    }

    pub fn with_queue_counts(mut self, dropped_notifications: u64, dropped_paths: u64) -> Self {
        self.dropped_notifications = Some(dropped_notifications);
        self.dropped_paths = Some(dropped_paths);
        self.dropped_notifications_saturated = Some(false);
        self.dropped_paths_saturated = Some(false);
        self
    }

    pub fn with_queue_overflow(mut self, counts: QueueOverflow) -> Self {
        self.dropped_notifications = Some(counts.dropped_notifications);
        self.dropped_paths = Some(counts.dropped_paths);
        self.dropped_notifications_saturated = Some(counts.dropped_notifications_saturated);
        self.dropped_paths_saturated = Some(counts.dropped_paths_saturated);
        self
    }

    pub fn with_dedup_counts(mut self, suppressed_repeats: u64, cache_evictions: u64) -> Self {
        self.suppressed_repeats = Some(suppressed_repeats);
        self.dedup_cache_evictions = Some(cache_evictions);
        self
    }
}

#[derive(Debug)]
pub struct DetectionEngine {
    rules: Vec<RuleConfig>,
    allowlists: Vec<AllowlistConfig>,
    deduplicator: AlertDeduplicator,
}

impl DetectionEngine {
    /// Loads and validates every configured rule before any monitoring begins.
    pub fn load(rules_path: Option<&Path>, watch_dirs: &[PathBuf]) -> Result<Self, DetectionError> {
        let Some(path) = rules_path else {
            return Ok(Self {
                rules: vec![default_file_event_rule()],
                allowlists: Vec::new(),
                deduplicator: AlertDeduplicator::default(),
            });
        };

        let contents = fs::read_to_string(path).map_err(DetectionError::ReadConfig)?;
        let mut file: RulesFile = toml::from_str(&contents).map_err(DetectionError::ParseConfig)?;
        validate_rules_file(&mut file, watch_dirs)?;
        Ok(Self {
            rules: file.rules,
            allowlists: file.allowlists,
            deduplicator: AlertDeduplicator::default(),
        })
    }

    pub fn match_file_event(
        &mut self,
        event: &FileIntegrityEvent,
        cause: ScanCause,
    ) -> Result<Vec<DetectionAlert>, DetectionError> {
        let mut alerts = Vec::new();
        for rule in &self.rules {
            if !matches_file_rule(rule, event) {
                continue;
            }
            let alert = DetectionAlert {
                rule_id: rule.id.clone(),
                rule_version: rule.version,
                severity: rule.severity,
                reason: rule.reason.clone(),
                timestamp_utc_unix_ms: event.timestamp_unix_ms,
                evidence: DetectionEvidence {
                    source: "fim".to_owned(),
                    scan_cause: Some(cause.as_str().to_owned()),
                    event_type: Some(event.event_type),
                    file_path: Some(event.path.clone()),
                    sha256: event.sha256.clone(),
                    process: None,
                    process_snapshot_only: None,
                },
            };
            if !self.is_allowlisted(rule, &alert.evidence) {
                alerts.push(alert);
            }
        }
        Ok(alerts)
    }

    pub fn match_process_snapshot(
        &mut self,
        processes: &[ProcessInfo],
        snapshot_timestamp_utc_unix_ms: u128,
    ) -> Vec<DetectionAlert> {
        let mut alerts = Vec::new();
        for process in processes {
            for rule in &self.rules {
                if rule.kind != RuleKind::ProcessNameMatch
                    || !rule
                        .process_names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(&process.executable_name))
                {
                    continue;
                }

                let evidence = DetectionEvidence {
                    source: "process_inventory_snapshot".to_owned(),
                    scan_cause: None,
                    event_type: None,
                    file_path: None,
                    sha256: None,
                    process: Some(process.clone()),
                    process_snapshot_only: Some(true),
                };
                if self.is_allowlisted(rule, &evidence) {
                    continue;
                }

                alerts.push(DetectionAlert {
                    rule_id: rule.id.clone(),
                    rule_version: rule.version,
                    severity: rule.severity,
                    reason: rule.reason.clone(),
                    timestamp_utc_unix_ms: snapshot_timestamp_utc_unix_ms,
                    evidence,
                });
            }
        }
        alerts
    }

    pub fn should_emit(&mut self, alert: &DetectionAlert, now: Instant) -> bool {
        self.deduplicator.should_emit(alert, now)
    }

    pub fn suppressed_repeats(&self) -> u64 {
        self.deduplicator.suppressed_repeats
    }

    pub fn dedup_cache_evictions(&self) -> u64 {
        self.deduplicator.cache_evictions
    }

    fn is_allowlisted(&self, rule: &RuleConfig, evidence: &DetectionEvidence) -> bool {
        self.allowlists.iter().any(|allowlist| {
            if allowlist.rule_id != rule.id {
                return false;
            }
            match allowlist.kind {
                AllowlistKind::Sha256 => evidence
                    .sha256
                    .as_ref()
                    .is_some_and(|hash| hash.eq_ignore_ascii_case(&allowlist.value)),
                AllowlistKind::PathPrefix => evidence.file_path.as_ref().is_some_and(|path| {
                    path_matches_prefix(Path::new(path), Path::new(&allowlist.value))
                }),
                AllowlistKind::ProcessName => evidence.process.as_ref().is_some_and(|process| {
                    process
                        .executable_name
                        .eq_ignore_ascii_case(&allowlist.value)
                }),
            }
        })
    }
}

fn path_matches_prefix(path: &Path, prefix: &Path) -> bool {
    #[cfg(windows)]
    {
        let Some(path) = canonicalize_path_for_comparison(path) else {
            return false;
        };
        let Some(prefix) = canonicalize_path_for_comparison(prefix) else {
            return false;
        };
        windows_canonical_path_matches_prefix(&path, &prefix)
    }
    #[cfg(not(windows))]
    {
        path.starts_with(prefix)
    }
}

#[cfg(windows)]
fn canonicalize_path_for_comparison(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || has_symlink_component(path) {
        return None;
    }

    let path = normalize_windows_path_for_canonicalization(path)?;
    match fs::canonicalize(&path) {
        Ok(canonical) => Some(canonical),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent()?;
            let file_name = path.file_name()?;
            Some(canonicalize_path_for_comparison(parent)?.join(file_name))
        }
        Err(_) => None,
    }
}

#[cfg(windows)]
fn normalize_windows_path_for_canonicalization(path: &Path) -> Option<PathBuf> {
    use std::path::{Component, Prefix};

    let value = path.to_str()?.replace('/', "\\");
    let lowercase = value.to_ascii_lowercase();
    let ordinary = if lowercase.starts_with(r"\\?\unc\") {
        format!(r"\\{}", &value[8..])
    } else if lowercase.starts_with(r"\\?\") {
        let path = &value[4..];
        if path.as_bytes().get(1) != Some(&b':') || path.as_bytes().get(2) != Some(&b'\\') {
            return None;
        }
        path.to_owned()
    } else {
        value
    };

    let path = Path::new(&ordinary);
    if !path.is_absolute() {
        return None;
    }

    let mut components = path.components();
    match components.next() {
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::UNC(..)) => {}
        _ => return None,
    }

    let mut normalized = PathBuf::new();
    let mut depth = 0;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => {
                normalized.pop();
                depth -= 1;
            }
            Component::ParentDir => {}
            Component::Normal(_) => {
                normalized.push(component.as_os_str());
                depth += 1;
            }
            Component::Prefix(_) | Component::RootDir => {
                normalized.push(component.as_os_str());
            }
        }
    }
    Some(normalized)
}

#[cfg(windows)]
fn windows_canonical_path_matches_prefix(path: &Path, prefix: &Path) -> bool {
    let normalize = |value: &Path| {
        let path = value.to_string_lossy().replace('\\', "/").to_lowercase();
        if let Some(unc_path) = path.strip_prefix("//?/unc/") {
            format!("//{unc_path}")
        } else if let Some(path) = path.strip_prefix("//?/") {
            path.to_owned()
        } else {
            path
        }
    };
    let path = normalize(path);
    let prefix = normalize(prefix).trim_end_matches('/').to_owned();
    path == prefix
        || path
            .strip_prefix(&prefix)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(windows)]
fn has_symlink_component(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    let mut current = Some(path);
    while let Some(path) = current {
        match fs::symlink_metadata(path) {
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 =>
            {
                return true;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
        current = path.parent();
    }
    false
}

#[derive(Debug, Default)]
struct AlertDeduplicator {
    entries: HashMap<String, DedupEntry>,
    suppressed_repeats: u64,
    cache_evictions: u64,
}

#[derive(Debug)]
struct DedupEntry {
    last_seen: Instant,
}

impl AlertDeduplicator {
    fn should_emit(&mut self, alert: &DetectionAlert, now: Instant) -> bool {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) < DEDUP_TTL);

        let key = alert_fingerprint(alert);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.last_seen = now;
            self.suppressed_repeats = self.suppressed_repeats.saturating_add(1);
            return false;
        }

        if self.entries.len() >= DEDUP_CAPACITY {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest_key);
                self.cache_evictions = self.cache_evictions.saturating_add(1);
            }
        }
        self.entries.insert(key, DedupEntry { last_seen: now });
        true
    }
}

fn alert_fingerprint(alert: &DetectionAlert) -> String {
    format!(
        "{}:{}:{:?}:{}:{}:{}",
        alert.rule_id,
        alert.rule_version,
        alert.evidence.event_type,
        alert.evidence.file_path.as_deref().unwrap_or_default(),
        alert.evidence.sha256.as_deref().unwrap_or_default(),
        alert
            .evidence
            .process
            .as_ref()
            .map(|process| process.pid.to_string())
            .unwrap_or_default()
    )
}

fn default_file_event_rule() -> RuleConfig {
    RuleConfig {
        id: "fim.file_change".to_owned(),
        version: 1,
        kind: RuleKind::FileEvent,
        severity: Severity::Info,
        reason: "A file change was observed in an explicitly configured directory".to_owned(),
        event_types: vec![
            FileEventType::Created,
            FileEventType::Modified,
            FileEventType::Deleted,
        ],
        sha256: Vec::new(),
        extensions: Vec::new(),
        process_names: Vec::new(),
    }
}

fn matches_file_rule(rule: &RuleConfig, event: &FileIntegrityEvent) -> bool {
    if !rule.event_types.contains(&event.event_type) {
        return false;
    }
    match rule.kind {
        RuleKind::FileEvent => true,
        RuleKind::FileSha256Match => event.sha256.as_ref().is_some_and(|hash| {
            rule.sha256
                .iter()
                .any(|indicator| indicator.eq_ignore_ascii_case(hash))
        }),
        RuleKind::FileExtension => Path::new(&event.path)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| {
                let extension = format!(".{extension}");
                rule.extensions
                    .iter()
                    .any(|configured| configured.eq_ignore_ascii_case(&extension))
            }),
        RuleKind::ProcessNameMatch => false,
    }
}

fn validate_rules_file(file: &mut RulesFile, watch_dirs: &[PathBuf]) -> Result<(), DetectionError> {
    if file.schema_version != 1 {
        return Err(DetectionError::InvalidConfig(format!(
            "schema_version {} is unsupported; expected 1",
            file.schema_version
        )));
    }
    if file.rules.is_empty() {
        return Err(DetectionError::InvalidConfig(
            "at least one rule is required".to_owned(),
        ));
    }

    let mut ids = std::collections::HashSet::new();
    for rule in &mut file.rules {
        if !valid_rule_id(&rule.id) || !ids.insert(rule.id.clone()) {
            return Err(DetectionError::InvalidConfig(format!(
                "rule id {:?} is invalid or duplicated",
                rule.id
            )));
        }
        if rule.version == 0 {
            return Err(DetectionError::InvalidConfig(format!(
                "rule {} version must be greater than zero",
                rule.id
            )));
        }
        if rule.reason.trim().is_empty() || rule.reason.chars().count() > MAX_REASON_LENGTH {
            return Err(DetectionError::InvalidConfig(format!(
                "rule {} reason must contain 1 to {MAX_REASON_LENGTH} characters",
                rule.id
            )));
        }

        match rule.kind {
            RuleKind::FileEvent => {
                if rule.event_types.is_empty()
                    || !rule.sha256.is_empty()
                    || !rule.extensions.is_empty()
                    || !rule.process_names.is_empty()
                    || rule.severity != Severity::Info
                {
                    return Err(invalid_rule_fields(&rule.id, "file_event"));
                }
            }
            RuleKind::FileSha256Match => {
                if rule.event_types.is_empty()
                    || rule.sha256.is_empty()
                    || !rule.extensions.is_empty()
                    || !rule.process_names.is_empty()
                    || rule.event_types.contains(&FileEventType::Deleted)
                    || !matches!(rule.severity, Severity::Medium | Severity::High)
                {
                    return Err(invalid_rule_fields(&rule.id, "file_sha256_match"));
                }
                for hash in &mut rule.sha256 {
                    *hash = hash.to_ascii_lowercase();
                    if !valid_sha256(hash) {
                        return Err(DetectionError::InvalidConfig(format!(
                            "rule {} contains an invalid SHA-256 value",
                            rule.id
                        )));
                    }
                }
                reject_duplicates(&rule.id, &rule.sha256, "sha256")?;
            }
            RuleKind::FileExtension => {
                if rule.event_types.is_empty()
                    || rule.extensions.is_empty()
                    || !rule.sha256.is_empty()
                    || !rule.process_names.is_empty()
                    || !matches!(rule.severity, Severity::Info | Severity::Low)
                {
                    return Err(invalid_rule_fields(&rule.id, "file_extension"));
                }
                for extension in &mut rule.extensions {
                    *extension = extension.to_ascii_lowercase();
                    if extension.len() < 2
                        || !extension.starts_with('.')
                        || extension.contains(['/', '\\'])
                        || extension.chars().any(char::is_whitespace)
                    {
                        return Err(DetectionError::InvalidConfig(format!(
                            "rule {} has an invalid extension",
                            rule.id
                        )));
                    }
                }
                reject_duplicates(&rule.id, &rule.extensions, "extensions")?;
            }
            RuleKind::ProcessNameMatch => {
                if !rule.event_types.is_empty()
                    || rule.process_names.is_empty()
                    || !rule.sha256.is_empty()
                    || !rule.extensions.is_empty()
                    || !matches!(rule.severity, Severity::Info | Severity::Low)
                {
                    return Err(invalid_rule_fields(&rule.id, "process_name_match"));
                }
                for name in &mut rule.process_names {
                    *name = name.to_ascii_lowercase();
                    if name.is_empty()
                        || name.contains(['/', '\\'])
                        || name.chars().any(char::is_whitespace)
                    {
                        return Err(DetectionError::InvalidConfig(format!(
                            "rule {} has an invalid process name",
                            rule.id
                        )));
                    }
                }
                reject_duplicates(&rule.id, &rule.process_names, "process_names")?;
            }
        }
        if rule
            .event_types
            .iter()
            .enumerate()
            .any(|(index, event)| rule.event_types[..index].contains(event))
        {
            return Err(DetectionError::InvalidConfig(format!(
                "rule {} has duplicate event_types",
                rule.id
            )));
        }
    }

    let mut seen_allowlists = std::collections::HashSet::new();
    for allowlist in &mut file.allowlists {
        let Some(rule) = file.rules.iter().find(|rule| rule.id == allowlist.rule_id) else {
            return Err(DetectionError::InvalidConfig(format!(
                "allowlist references unknown rule {:?}",
                allowlist.rule_id
            )));
        };
        allowlist.value = allowlist.value.trim().to_owned();
        if allowlist.value.is_empty() {
            return Err(DetectionError::InvalidConfig(
                "allowlist value must not be empty".to_owned(),
            ));
        }
        match allowlist.kind {
            AllowlistKind::Sha256 => {
                if !matches!(rule.kind, RuleKind::FileSha256Match | RuleKind::FileEvent)
                    || !valid_sha256(&allowlist.value)
                {
                    return Err(DetectionError::InvalidConfig(format!(
                        "SHA-256 allowlist is invalid for rule {}",
                        rule.id
                    )));
                }
                allowlist.value.make_ascii_lowercase();
            }
            AllowlistKind::PathPrefix => {
                if matches!(rule.kind, RuleKind::ProcessNameMatch) {
                    return Err(DetectionError::InvalidConfig(format!(
                        "path allowlist is invalid for rule {}",
                        rule.id
                    )));
                }
                let configured_path = Path::new(&allowlist.value);
                if !configured_path.is_absolute() {
                    return Err(DetectionError::InvalidConfig(
                        "path_prefix allowlists must be absolute existing paths".to_owned(),
                    ));
                }
                let canonical = fs::canonicalize(configured_path).map_err(|error| {
                    DetectionError::InvalidConfig(format!(
                        "could not resolve allowlist path {}: {error}",
                        configured_path.display()
                    ))
                })?;
                let roots = canonical_watch_roots(watch_dirs)?;
                if !roots.iter().any(|root| canonical.starts_with(root)) {
                    return Err(DetectionError::InvalidConfig(format!(
                        "allowlist path {} is outside configured watch directories",
                        canonical.display()
                    )));
                }
                allowlist.value = canonical.to_string_lossy().into_owned();
            }
            AllowlistKind::ProcessName => {
                if rule.kind != RuleKind::ProcessNameMatch
                    || allowlist.value.contains(['/', '\\'])
                    || allowlist.value.chars().any(char::is_whitespace)
                {
                    return Err(DetectionError::InvalidConfig(format!(
                        "process-name allowlist is invalid for rule {}",
                        rule.id
                    )));
                }
                allowlist.value.make_ascii_lowercase();
            }
        }
        let unique_key = format!(
            "{}:{:?}:{}",
            allowlist.rule_id, allowlist.kind, allowlist.value
        );
        if !seen_allowlists.insert(unique_key) {
            return Err(DetectionError::InvalidConfig(
                "duplicate allowlist entry".to_owned(),
            ));
        }
    }
    Ok(())
}

fn canonical_watch_roots(watch_dirs: &[PathBuf]) -> Result<Vec<PathBuf>, DetectionError> {
    if watch_dirs.is_empty() {
        return Err(DetectionError::InvalidConfig(
            "at least one explicit --watch-dir is required".to_owned(),
        ));
    }
    watch_dirs
        .iter()
        .map(|path| {
            fs::canonicalize(path).map_err(|error| {
                DetectionError::InvalidConfig(format!(
                    "invalid watch directory {}: {error}",
                    path.display()
                ))
            })
        })
        .collect()
}

fn invalid_rule_fields(rule_id: &str, kind: &str) -> DetectionError {
    DetectionError::InvalidConfig(format!(
        "rule {rule_id} has missing or incompatible fields for kind {kind}"
    ))
}

fn valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        })
        && id
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn reject_duplicates<T: Eq + std::hash::Hash>(
    rule_id: &str,
    values: &[T],
    field: &str,
) -> Result<(), DetectionError> {
    let unique: std::collections::HashSet<_> = values.iter().collect();
    if unique.len() != values.len() {
        return Err(DetectionError::InvalidConfig(format!(
            "rule {rule_id} has duplicate {field}"
        )));
    }
    Ok(())
}

fn utc_now_unix_ms() -> Result<u128, DetectionError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn valid_rules() -> String {
        r#"
schema_version = 1

[[rules]]
id = "file.hash"
version = 1
kind = "file_sha256_match"
severity = "high"
reason = "Synthetic hash indicator"
event_types = ["created", "modified"]
sha256 = ["2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"]
"#
        .to_owned()
    }

    #[cfg(windows)]
    #[test]
    fn path_prefix_allowlist_matches_canonical_and_short_paths_without_matching_siblings() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        let approved = root.join("approved");
        let sibling = root.join("approved-sibling");
        let outside_root = temp.path().join("outside-root");
        fs::create_dir_all(&approved).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::create_dir_all(&outside_root).unwrap();

        let canonical_approved = fs::canonicalize(&approved).unwrap();
        assert!(path_matches_prefix(
            &approved.join("missing.ps1"),
            &canonical_approved
        ));
        assert!(path_matches_prefix(
            &canonical_approved.join("missing.ps1"),
            &canonical_approved
        ));
        let extended_missing = extended_windows_path(&approved.join("missing.ps1"));
        assert!(path_matches_prefix(&extended_missing, &canonical_approved));
        assert!(path_matches_prefix(
            &approved.join("missing").join("deeper").join("file.ps1"),
            &canonical_approved
        ));
        assert!(!path_matches_prefix(
            &sibling.join("missing.ps1"),
            &canonical_approved
        ));
        assert!(!path_matches_prefix(
            &extended_windows_path(
                &approved
                    .join("..")
                    .join("..")
                    .join("outside-root")
                    .join("file.ps1")
            ),
            &canonical_approved
        ));
    }

    #[cfg(windows)]
    fn extended_windows_path(path: &Path) -> PathBuf {
        let path = path.to_string_lossy();
        let lowercase = path.to_ascii_lowercase();
        if lowercase.starts_with(r"\\?\") {
            PathBuf::from(path.as_ref())
        } else if let Some(path) = path.strip_prefix(r"\\") {
            PathBuf::from(format!(r"\\?\UNC\{path}"))
        } else {
            PathBuf::from(format!(r"\\?\{path}"))
        }
    }

    #[cfg(windows)]
    #[test]
    fn normalizes_extended_drive_and_unc_paths_without_widening_prefixes() {
        let extended_drive = Path::new(r"\\?\C:\watch\approved\..\outside\file.ps1");
        assert_eq!(
            normalize_windows_path_for_canonicalization(extended_drive).unwrap(),
            PathBuf::from(r"C:\watch\outside\file.ps1")
        );

        let extended_unc = Path::new(r"\\?\UNC\server\share\watch\approved\..\outside\file.ps1");
        assert_eq!(
            normalize_windows_path_for_canonicalization(extended_unc).unwrap(),
            PathBuf::from(r"\\server\share\watch\outside\file.ps1")
        );
        assert!(windows_canonical_path_matches_prefix(
            Path::new(r"\\?\UNC\server\share\watch\approved\file.ps1"),
            Path::new(r"\\server\share\watch\approved")
        ));
        assert!(!windows_canonical_path_matches_prefix(
            Path::new(r"\\?\UNC\server\share\watch\approved-sibling\file.ps1"),
            Path::new(r"\\server\share\watch\approved")
        ));
    }

    #[test]
    fn loads_valid_rules_and_matches_exact_hash() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let config = temp.path().join("rules.toml");
        fs::write(&config, valid_rules()).unwrap();

        let mut engine = DetectionEngine::load(Some(&config), std::slice::from_ref(&root)).unwrap();
        let event = FileIntegrityEvent {
            timestamp_unix_ms: 123,
            path: root.join("note.txt").to_string_lossy().into_owned(),
            event_type: FileEventType::Created,
            sha256: Some(
                "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824".to_owned(),
            ),
        };
        let alerts = engine
            .match_file_event(&event, ScanCause::PeriodicRescan)
            .unwrap();

        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, "file.hash");
        assert_eq!(alerts[0].rule_version, 1);
        assert_eq!(alerts[0].timestamp_utc_unix_ms, 123);
        assert_eq!(
            alerts[0].evidence.scan_cause.as_deref(),
            Some("periodic_rescan")
        );
    }

    #[test]
    fn rejects_invalid_hash_and_duplicate_rule_ids_before_start() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let config = temp.path().join("rules.toml");
        let invalid = valid_rules().replace(
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "not-a-hash",
        );
        fs::write(&config, invalid).unwrap();
        assert!(DetectionEngine::load(Some(&config), std::slice::from_ref(&root)).is_err());

        let duplicate = format!(
            "{}\n[[rules]]\nid = \"file.hash\"\nversion = 1\nkind = \"file_event\"\nseverity = \"info\"\nreason = \"duplicate\"\nevent_types = [\"created\"]\n",
            valid_rules()
        );
        fs::write(&config, duplicate).unwrap();
        assert!(DetectionEngine::load(Some(&config), &[root]).is_err());
    }

    #[test]
    fn default_rule_is_informational_and_deduplicates_repeats() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let mut engine = DetectionEngine::load(None, &[root]).unwrap();
        let event = FileIntegrityEvent {
            timestamp_unix_ms: 100,
            path: "/watched/new.txt".to_owned(),
            event_type: FileEventType::Created,
            sha256: Some("a".repeat(64)),
        };
        let alert = engine
            .match_file_event(&event, ScanCause::Notification)
            .unwrap()
            .remove(0);
        assert_eq!(alert.severity, Severity::Info);
        let now = Instant::now();
        assert!(engine.should_emit(&alert, now));
        assert!(!engine.should_emit(&alert, now + Duration::from_secs(1)));
        assert_eq!(engine.suppressed_repeats(), 1);
    }

    #[test]
    fn process_alert_identifies_snapshot_only_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let config = temp.path().join("rules.toml");
        fs::write(
            &config,
            r#"
schema_version = 1
[[rules]]
id = "process.review"
version = 2
kind = "process_name_match"
severity = "low"
reason = "Synthetic process name"
process_names = ["sample.exe"]
"#,
        )
        .unwrap();
        let mut engine = DetectionEngine::load(Some(&config), std::slice::from_ref(&root)).unwrap();
        let alerts = engine.match_process_snapshot(
            &[ProcessInfo {
                pid: 7,
                parent_pid: 1,
                executable_name: "SAMPLE.EXE".to_owned(),
            }],
            456,
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].timestamp_utc_unix_ms, 456);
        assert_eq!(alerts[0].evidence.process_snapshot_only, Some(true));
        assert_eq!(alerts[0].evidence.source, "process_inventory_snapshot");
    }
}
