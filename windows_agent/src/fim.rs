use notify::{Event, EventKind, RecursiveMode, Watcher};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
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

#[derive(Debug)]
pub enum FimError {
    NoWatchDirectories,
    InvalidWatchDirectory { path: PathBuf, source: io::Error },
    NonUnicodePath(PathBuf),
    Io(io::Error),
    Walk(String),
    Watcher(String),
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

impl Error for FimError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidWatchDirectory { source, .. } | Self::Io(source) => Some(source),
            Self::Serialization(source) => Some(source),
            Self::Clock(source) => Some(source),
            Self::NoWatchDirectories
            | Self::NonUnicodePath(_)
            | Self::Walk(_)
            | Self::Watcher(_) => None,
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

/// Watches only the configured roots recursively and writes JSON-lines events.
///
/// Existing files form the initial baseline and are not reported as creations.
pub fn watch_directories<W: Write>(watch_dirs: &[PathBuf], output: &mut W) -> Result<(), FimError> {
    let (sender, receiver) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |result| {
        let _ = sender.send(result);
    })
    .map_err(|error| FimError::Watcher(error.to_string()))?;

    let roots = canonicalize_roots(watch_dirs)?;
    for root in &roots {
        watcher
            .watch(root, RecursiveMode::Recursive)
            .map_err(|error| FimError::Watcher(error.to_string()))?;
    }
    let mut monitor = FileIntegrityMonitor::from_roots(roots)?;

    loop {
        let event = receiver
            .recv()
            .map_err(|error| FimError::Watcher(format!("watch event channel closed: {error}")))?;
        let mut should_scan =
            is_relevant_event(&event.map_err(|error| FimError::Watcher(error.to_string()))?);

        while let Ok(next) = receiver.recv_timeout(Duration::from_millis(100)) {
            should_scan |=
                is_relevant_event(&next.map_err(|error| FimError::Watcher(error.to_string()))?);
        }

        if should_scan {
            for change in monitor.scan_for_changes()? {
                serde_json::to_writer(&mut *output, &change).map_err(FimError::Serialization)?;
                writeln!(output)?;
                output.flush()?;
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

fn scan_roots(roots: &[PathBuf]) -> Result<BTreeMap<PathBuf, String>, FimError> {
    let mut files = BTreeMap::new();

    for root in roots {
        for entry in WalkDir::new(root).follow_links(false) {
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
        assert_eq!(events[0].path, created.to_str().unwrap());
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
        assert!(monitor
            .known_files
            .keys()
            .all(|path| path.starts_with(&root)));
        fs::write(outside.join("outside.txt"), b"changed").unwrap();
        assert!(monitor.scan_for_changes().unwrap().is_empty());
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
