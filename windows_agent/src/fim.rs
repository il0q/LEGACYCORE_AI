use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};
use walkdir::WalkDir;

const EVENT_QUEUE_CAPACITY: usize = 1024;
const MAX_PATHS_PER_NOTIFICATION: usize = 256;
const NOTIFICATION_DEBOUNCE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileEventType {
    Created,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileIntegrityEvent {
    pub timestamp_unix_ms: u128,
    pub path: String,
    pub event_type: FileEventType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanCause {
    Notification,
    PeriodicRescan,
    OverflowReconciliation,
}

impl ScanCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Notification => "notification_triggered_rescan",
            Self::PeriodicRescan => "periodic_rescan",
            Self::OverflowReconciliation => "overflow_reconciliation",
        }
    }
}

#[derive(Debug)]
pub struct FimBatch {
    pub cause: ScanCause,
    pub events: Vec<FileIntegrityEvent>,
    pub overflow: Option<QueueOverflow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueOverflow {
    pub dropped_notifications: u64,
    pub dropped_paths: u64,
    pub dropped_notifications_saturated: bool,
    pub dropped_paths_saturated: bool,
}

#[derive(Debug)]
pub enum FimError {
    NoWatchDirectories,
    InvalidWatchDirectory {
        path: PathBuf,
        source: io::Error,
    },
    NonUnicodePath(PathBuf),
    Io(io::Error),
    Walk(String),
    Watcher(String),
    QueueOverflow(QueueOverflow),
    OverflowReconciliation {
        counts: QueueOverflow,
        source: String,
    },
    Serialization(serde_json::Error),
    Clock(SystemTimeError),
}

impl fmt::Display for FimError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoWatchDirectories => formatter.write_str("at least one --watch-dir is required"),
            Self::InvalidWatchDirectory { path, source } => {
                write!(
                    formatter,
                    "invalid watch directory {}: {source}",
                    path.display()
                )
            }
            Self::NonUnicodePath(path) => write!(
                formatter,
                "cannot serialize non-Unicode file path: {}",
                path.display()
            ),
            Self::Io(error) => write!(formatter, "file integrity monitoring I/O error: {error}"),
            Self::Walk(error) => write!(formatter, "file integrity scan failed: {error}"),
            Self::Watcher(error) => write!(formatter, "file watcher failed: {error}"),
            Self::QueueOverflow(counts) => write!(
                formatter,
                "file watcher queue overflowed ({} notifications, {} paths dropped)",
                counts.notification_count_label(),
                counts.path_count_label()
            ),
            Self::OverflowReconciliation { counts, source } => write!(
                formatter,
                "file watcher queue overflowed ({} notifications, {} paths dropped) and reconciliation failed: {source}",
                counts.notification_count_label(),
                counts.path_count_label()
            ),
            Self::Serialization(error) => {
                write!(
                    formatter,
                    "file integrity event serialization failed: {error}"
                )
            }
            Self::Clock(error) => write!(formatter, "system clock error: {error}"),
        }
    }
}

impl QueueOverflow {
    fn notification_count_label(&self) -> String {
        count_label(
            self.dropped_notifications,
            self.dropped_notifications_saturated,
        )
    }

    fn path_count_label(&self) -> String {
        count_label(self.dropped_paths, self.dropped_paths_saturated)
    }
}

fn count_label(count: u64, saturated: bool) -> String {
    if saturated {
        format!("at least {count}")
    } else {
        count.to_string()
    }
}

impl Error for FimError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidWatchDirectory { source, .. } | Self::Io(source) => Some(source),
            Self::Serialization(source) => Some(source),
            Self::Clock(source) => Some(source),
            Self::NoWatchDirectories
            | Self::NonUnicodePath(_)
            | Self::Walk(_)
            | Self::Watcher(_)
            | Self::QueueOverflow(_)
            | Self::OverflowReconciliation { .. } => None,
        }
    }
}

impl From<io::Error> for FimError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug)]
pub struct FileIntegrityMonitor {
    roots: Vec<PathBuf>,
    known_files: BTreeMap<PathBuf, String>,
}

impl FileIntegrityMonitor {
    /// Validates configured roots and records a silent initial baseline.
    pub fn new(watch_dirs: &[PathBuf]) -> Result<Self, FimError> {
        if watch_dirs.is_empty() {
            return Err(FimError::NoWatchDirectories);
        }

        let roots = canonicalize_roots(watch_dirs)?;
        Self::from_roots(roots)
    }

    fn from_roots(roots: Vec<PathBuf>) -> Result<Self, FimError> {
        let known_files = scan_roots(&roots)?;
        Ok(Self { roots, known_files })
    }

    /// Hashes the configured roots and returns only changes since the prior scan.
    pub fn scan_for_changes(&mut self) -> Result<Vec<FileIntegrityEvent>, FimError> {
        let current_files = scan_roots(&self.roots)?;
        let mut changes = Vec::new();

        for (path, hash) in &current_files {
            match self.known_files.get(path) {
                None => changes.push(new_event(path, FileEventType::Created, Some(hash.clone()))?),
                Some(previous_hash) if previous_hash != hash => changes.push(new_event(
                    path,
                    FileEventType::Modified,
                    Some(hash.clone()),
                )?),
                Some(_) => {}
            }
        }

        for path in self.known_files.keys() {
            if !current_files.contains_key(path) {
                changes.push(new_event(path, FileEventType::Deleted, None)?);
            }
        }

        self.known_files = current_files;
        changes.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(changes)
    }
}

#[derive(Debug, Default)]
struct SaturatingCounter {
    value: u64,
    saturated: bool,
}

impl SaturatingCounter {
    fn increment(&mut self, amount: u64) {
        match self.value.checked_add(amount) {
            Some(value) => self.value = value,
            None => {
                self.value = u64::MAX;
                self.saturated = true;
            }
        }
    }

    fn snapshot(&self) -> (u64, bool) {
        (self.value, self.saturated)
    }
}

#[derive(Debug, Default)]
struct QueueHealth {
    counters: Mutex<QueueCounters>,
}

#[derive(Debug, Default)]
struct QueueCounters {
    dropped_notifications: SaturatingCounter,
    dropped_paths: SaturatingCounter,
}

impl QueueHealth {
    fn record_drop(&self, path_count: usize) {
        let mut counters = self
            .counters
            .lock()
            .expect("FIM queue counters mutex poisoned");
        counters.dropped_notifications.increment(1);
        counters.dropped_paths.increment(path_count as u64);
    }

    fn counts(&self) -> QueueOverflow {
        let counters = self
            .counters
            .lock()
            .expect("FIM queue counters mutex poisoned");
        let (dropped_notifications, dropped_notifications_saturated) =
            counters.dropped_notifications.snapshot();
        let (dropped_paths, dropped_paths_saturated) = counters.dropped_paths.snapshot();
        QueueOverflow {
            dropped_notifications,
            dropped_paths,
            dropped_notifications_saturated,
            dropped_paths_saturated,
        }
    }
}

/// Owns the native watcher and a bounded stream of its notifications.
pub struct FimWatcher {
    _watcher: RecommendedWatcher,
    receiver: Receiver<notify::Result<Event>>,
    monitor: FileIntegrityMonitor,
    queue_health: Arc<QueueHealth>,
    next_rescan: Option<Instant>,
    rescan_interval: Option<Duration>,
    overflow_reported: bool,
}

impl FimWatcher {
    /// Starts monitoring explicit roots and records a silent initial baseline.
    pub fn new(
        watch_dirs: &[PathBuf],
        periodic_rescan: Option<Duration>,
    ) -> Result<Self, FimError> {
        let roots = canonicalize_roots(watch_dirs)?;
        let (sender, receiver) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
        let queue_health = Arc::new(QueueHealth::default());
        let callback_health = Arc::clone(&queue_health);
        let mut watcher = notify::recommended_watcher(move |result| {
            send_notification(&sender, &callback_health, result);
        })
        .map_err(|error| FimError::Watcher(error.to_string()))?;

        for root in &roots {
            watcher
                .watch(root, RecursiveMode::Recursive)
                .map_err(|error| FimError::Watcher(error.to_string()))?;
        }
        let monitor = FileIntegrityMonitor::from_roots(roots)?;

        Ok(Self {
            _watcher: watcher,
            receiver,
            monitor,
            queue_health,
            next_rescan: periodic_rescan.map(|interval| Instant::now() + interval),
            rescan_interval: periodic_rescan,
            overflow_reported: false,
        })
    }

    /// Waits briefly for notifications, an optional periodic reconciliation, or caller polling.
    pub fn next_batch(&mut self, max_wait: Duration) -> Result<Option<FimBatch>, FimError> {
        let overflow = self.queue_health.counts();
        if !self.overflow_reported && overflow.dropped_notifications > 0 {
            self.overflow_reported = true;
            return self
                .scan_batch(ScanCause::OverflowReconciliation, Some(overflow))
                .map(Some);
        }

        let wait_started = Instant::now();
        loop {
            let now = Instant::now();
            if self.next_rescan.is_some_and(|deadline| now >= deadline) {
                let batch = self.scan_batch(ScanCause::PeriodicRescan, None)?;
                self.schedule_next_rescan();
                return Ok(Some(batch));
            }

            let mut wait = max_wait.saturating_sub(now.saturating_duration_since(wait_started));
            if let Some(deadline) = self.next_rescan {
                wait = wait.min(deadline.saturating_duration_since(now));
            }
            if wait.is_zero() {
                return Ok(None);
            }

            match self.receiver.recv_timeout(wait) {
                Ok(Ok(event)) => {
                    let mut relevant = is_relevant_event(&event);
                    let debounce_deadline = Instant::now() + NOTIFICATION_DEBOUNCE;
                    while relevant && Instant::now() < debounce_deadline {
                        let debounce_wait =
                            debounce_deadline.saturating_duration_since(Instant::now());
                        match self.receiver.recv_timeout(debounce_wait) {
                            Ok(Ok(next)) => relevant |= is_relevant_event(&next),
                            Ok(Err(error)) => {
                                return Err(FimError::Watcher(error.to_string()));
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => break,
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                return Err(FimError::Watcher(
                                    "watch event channel closed".to_owned(),
                                ));
                            }
                        }
                        let counts = self.queue_health.counts();
                        if counts.dropped_notifications > 0 {
                            self.overflow_reported = true;
                            return self
                                .scan_batch(ScanCause::OverflowReconciliation, Some(counts))
                                .map(Some);
                        }
                    }

                    let counts = self.queue_health.counts();
                    if counts.dropped_notifications > 0 && !self.overflow_reported {
                        self.overflow_reported = true;
                        return self
                            .scan_batch(ScanCause::OverflowReconciliation, Some(counts))
                            .map(Some);
                    }
                    if relevant {
                        return self.scan_batch(ScanCause::Notification, None).map(Some);
                    }
                }
                Ok(Err(error)) => return Err(FimError::Watcher(error.to_string())),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if Instant::now().saturating_duration_since(wait_started) >= max_wait {
                        return Ok(None);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(FimError::Watcher("watch event channel closed".to_owned()));
                }
            }
        }
    }

    fn scan_batch(
        &mut self,
        cause: ScanCause,
        overflow: Option<QueueOverflow>,
    ) -> Result<FimBatch, FimError> {
        let events = self.monitor.scan_for_changes().map_err(|error| {
            if let Some(counts) = overflow {
                FimError::OverflowReconciliation {
                    counts,
                    source: error.to_string(),
                }
            } else {
                error
            }
        })?;
        Ok(FimBatch {
            cause,
            events,
            overflow,
        })
    }

    fn schedule_next_rescan(&mut self) {
        self.next_rescan = self
            .rescan_interval
            .map(|interval| Instant::now() + interval);
    }
}

fn send_notification(
    sender: &SyncSender<notify::Result<Event>>,
    health: &QueueHealth,
    result: notify::Result<Event>,
) {
    let path_count = result.as_ref().map_or(0, |event| event.paths.len());
    if path_count > MAX_PATHS_PER_NOTIFICATION {
        health.record_drop(path_count);
        return;
    }
    match sender.try_send(result) {
        Ok(()) => {}
        Err(TrySendError::Full(event)) | Err(TrySendError::Disconnected(event)) => {
            let paths = event.as_ref().map_or(0, |event| event.paths.len());
            health.record_drop(paths);
        }
    }
}

/// Watches only the configured roots recursively and writes JSON-lines events.
///
/// Existing files form the initial baseline and are not reported as creations.
pub fn watch_directories<W: Write>(watch_dirs: &[PathBuf], output: &mut W) -> Result<(), FimError> {
    let mut watcher = FimWatcher::new(watch_dirs, None)?;

    loop {
        if let Some(batch) = watcher.next_batch(Duration::from_secs(86_400))? {
            for change in batch.events {
                serde_json::to_writer(&mut *output, &change).map_err(FimError::Serialization)?;
                writeln!(output)?;
                output.flush()?;
            }
            if let Some(counts) = batch.overflow {
                return Err(FimError::QueueOverflow(counts));
            }
        }
    }
}

fn canonicalize_roots(watch_dirs: &[PathBuf]) -> Result<Vec<PathBuf>, FimError> {
    if watch_dirs.is_empty() {
        return Err(FimError::NoWatchDirectories);
    }

    let mut roots = BTreeSet::new();
    for path in watch_dirs {
        let canonical =
            fs::canonicalize(path).map_err(|source| FimError::InvalidWatchDirectory {
                path: path.clone(),
                source,
            })?;
        if !canonical.is_dir() {
            return Err(FimError::InvalidWatchDirectory {
                path: path.clone(),
                source: io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "watch path is not a directory",
                ),
            });
        }
        roots.insert(canonical);
    }
    Ok(roots.into_iter().collect())
}

fn is_relevant_event(event: &Event) -> bool {
    !matches!(event.kind, EventKind::Access(_))
}

#[cfg(windows)]
fn is_reparse_point(path: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

    Ok(fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

fn scan_roots(roots: &[PathBuf]) -> Result<BTreeMap<PathBuf, String>, FimError> {
    let mut files = BTreeMap::new();

    for root in roots {
        #[cfg(windows)]
        let mut reparse_error = None;
        #[cfg(windows)]
        let entries = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                match is_reparse_point(entry.path()) {
                    Ok(is_reparse_point) => !is_reparse_point,
                    Err(error) => {
                        if reparse_error.is_none() {
                            reparse_error = Some(error);
                        }
                        false
                    }
                }
            });
        #[cfg(not(windows))]
        let entries = WalkDir::new(root).follow_links(false);

        for entry in entries {
            let entry = entry.map_err(|error| FimError::Walk(error.to_string()))?;
            if !entry.file_type().is_file() {
                continue;
            }

            let path = entry.path();
            let canonical = match fs::canonicalize(path) {
                Ok(path) => path,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if !roots
                .iter()
                .any(|configured| canonical.starts_with(configured))
            {
                continue;
            }

            match sha256_file(&canonical) {
                Ok(hash) => {
                    files.insert(canonical, hash);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            }
        }

        #[cfg(windows)]
        if let Some(error) = reparse_error {
            return Err(error.into());
        }
    }

    Ok(files)
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];

    loop {
        let bytes_read = file.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

fn new_event(
    path: &Path,
    event_type: FileEventType,
    sha256: Option<String>,
) -> Result<FileIntegrityEvent, FimError> {
    let timestamp_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(FimError::Clock)?
        .as_millis();

    Ok(FileIntegrityEvent {
        timestamp_unix_ms,
        path: path
            .to_str()
            .ok_or_else(|| FimError::NonUnicodePath(path.to_path_buf()))?
            .to_owned(),
        event_type,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("known.txt");
        fs::write(&path, b"hello").unwrap();

        assert_eq!(
            sha256_file(&path).unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn reports_create_modify_and_delete_with_expected_hashes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let existing = root.join("existing.txt");
        fs::write(&existing, b"baseline").unwrap();

        let mut monitor = FileIntegrityMonitor::new(std::slice::from_ref(&root)).unwrap();
        assert!(monitor.scan_for_changes().unwrap().is_empty());

        let created = root.join("created.txt");
        fs::write(&created, b"hello").unwrap();
        let events = monitor.scan_for_changes().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, FileEventType::Created);
        assert_eq!(
            events[0].sha256.as_deref(),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        );
        assert!(events[0].timestamp_unix_ms > 0);
        let canonical_created = fs::canonicalize(&created).unwrap();
        assert_eq!(events[0].path, canonical_created.to_str().unwrap());
        let json = serde_json::to_value(&events[0]).unwrap();
        assert_eq!(json["event_type"], "created");
        assert_eq!(json["sha256"], events[0].sha256.as_deref().unwrap());
        assert!(json["timestamp_unix_ms"].as_u64().unwrap() > 0);

        fs::write(&created, b"world").unwrap();
        let events = monitor.scan_for_changes().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, FileEventType::Modified);
        assert_eq!(
            events[0].sha256.as_deref(),
            Some("486ea46224d1bb4fb680f34f7c9ad96a8f24ec88be73ea8e5a6c65260e9cb8a7")
        );

        fs::remove_file(&created).unwrap();
        let events = monitor.scan_for_changes().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, FileEventType::Deleted);
        assert_eq!(events[0].sha256, None);
    }

    #[test]
    fn recursively_scans_only_configured_roots() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let nested = root.join("nested");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(nested.join("inside.txt"), b"inside").unwrap();
        fs::write(outside.join("outside.txt"), b"outside").unwrap();

        let mut monitor = FileIntegrityMonitor::new(std::slice::from_ref(&root)).unwrap();
        assert_eq!(monitor.known_files.len(), 1);
        let canonical_root = fs::canonicalize(&root).unwrap();
        assert!(monitor
            .known_files
            .keys()
            .all(|path| path.starts_with(&canonical_root)));
        fs::write(outside.join("outside.txt"), b"changed").unwrap();
        assert!(monitor.scan_for_changes().unwrap().is_empty());
    }

    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) {
        let output = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "could not create test junction: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(windows)]
    #[test]
    fn does_not_scan_files_through_windows_junctions() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(root.join("inside.txt"), b"inside").unwrap();
        fs::write(outside.join("outside.txt"), b"outside").unwrap();
        let junction = root.join("linked");
        create_junction(&junction, &outside);

        assert!(is_reparse_point(&junction).unwrap());
        let monitor = FileIntegrityMonitor::new(std::slice::from_ref(&root)).unwrap();
        assert_eq!(monitor.known_files.len(), 1);
        assert!(monitor
            .known_files
            .keys()
            .all(|path| path.ends_with("inside.txt")));
    }

    #[cfg(windows)]
    #[test]
    fn canonicalizes_regular_and_extended_windows_root_paths_consistently() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        let sibling = temp.path().join("watched-outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&sibling).unwrap();
        fs::write(root.join("inside.txt"), b"inside").unwrap();
        fs::write(sibling.join("outside.txt"), b"outside").unwrap();

        let extended_root = fs::canonicalize(&root).unwrap();
        let roots = canonicalize_roots(&[root, extended_root.clone()]).unwrap();
        assert_eq!(roots, vec![extended_root.clone()]);

        let files = scan_roots(&roots).unwrap();
        assert_eq!(files.len(), 1);
        assert!(files.keys().all(|path| path.starts_with(&extended_root)));
    }

    #[test]
    fn rejects_empty_or_invalid_watch_roots() {
        let temp = tempfile::tempdir().unwrap();
        let file = temp.path().join("not-a-directory");
        fs::write(&file, b"x").unwrap();

        assert!(matches!(
            FileIntegrityMonitor::new(&[]),
            Err(FimError::NoWatchDirectories)
        ));
        assert!(matches!(
            FileIntegrityMonitor::new(std::slice::from_ref(&file)),
            Err(FimError::InvalidWatchDirectory { .. })
        ));
    }

    #[test]
    fn deletion_event_omits_hash_in_json() {
        let event = FileIntegrityEvent {
            timestamp_unix_ms: 1,
            path: "/watched/file.txt".to_owned(),
            event_type: FileEventType::Deleted,
            sha256: None,
        };

        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["event_type"], "deleted");
        assert!(json.get("sha256").is_none());
    }

    #[test]
    fn bounded_notification_queue_counts_overflow_without_blocking() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let health = QueueHealth::default();
        let event = || Ok(Event::new(EventKind::Any));

        send_notification(&sender, &health, event());
        send_notification(&sender, &health, event());

        assert!(receiver.try_recv().is_ok());
        assert_eq!(
            health.counts(),
            QueueOverflow {
                dropped_notifications: 1,
                dropped_paths: 0,
                dropped_notifications_saturated: false,
                dropped_paths_saturated: false,
            }
        );
    }

    #[test]
    fn rejects_notifications_with_excessive_path_lists_and_counts_them() {
        let (sender, _receiver) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
        let health = QueueHealth::default();
        let mut event = Event::new(EventKind::Any);
        event.paths = (0..=MAX_PATHS_PER_NOTIFICATION)
            .map(|index| PathBuf::from(format!("file-{index}")))
            .collect();

        send_notification(&sender, &health, Ok(event));

        assert_eq!(
            health.counts(),
            QueueOverflow {
                dropped_notifications: 1,
                dropped_paths: (MAX_PATHS_PER_NOTIFICATION + 1) as u64,
                dropped_notifications_saturated: false,
                dropped_paths_saturated: false,
            }
        );
    }

    #[test]
    fn overflow_reconciliation_failure_preserves_loss_counts() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("watched");
        fs::create_dir(&root).unwrap();
        let mut watcher = FimWatcher::new(std::slice::from_ref(&root), None).unwrap();
        watcher.monitor.roots = vec![temp.path().join("unavailable")];
        watcher.queue_health.record_drop(3);

        assert!(matches!(
            watcher.next_batch(Duration::from_millis(1)),
            Err(FimError::OverflowReconciliation {
                counts: QueueOverflow {
                    dropped_notifications: 1,
                    dropped_paths: 3,
                    dropped_notifications_saturated: false,
                    dropped_paths_saturated: false,
                },
                ..
            })
        ));
    }

    #[test]
    fn saturating_counter_tracks_exact_values_and_marks_overflow() {
        let mut ordinary = SaturatingCounter::default();
        ordinary.increment(7);
        assert_eq!(ordinary.snapshot(), (7, false));

        let mut at_max = SaturatingCounter {
            value: u64::MAX - 1,
            saturated: false,
        };
        at_max.increment(1);
        assert_eq!(at_max.snapshot(), (u64::MAX, false));
        at_max.increment(1);
        assert_eq!(at_max.snapshot(), (u64::MAX, true));
        at_max.increment(10);
        assert_eq!(at_max.snapshot(), (u64::MAX, true));

        let mut over_max = SaturatingCounter {
            value: u64::MAX - 1,
            saturated: false,
        };
        over_max.increment(2);
        assert_eq!(over_max.snapshot(), (u64::MAX, true));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_unicode_event_paths_instead_of_lossy_serialization() {
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![b'f', 0xff]));
        assert!(matches!(
            new_event(&path, FileEventType::Deleted, None),
            Err(FimError::NonUnicodePath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlinks_outside_configured_root() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();

        let monitor = FileIntegrityMonitor::new(std::slice::from_ref(&root)).unwrap();
        assert!(monitor.known_files.is_empty());
    }
}
