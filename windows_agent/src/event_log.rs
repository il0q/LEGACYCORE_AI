use crate::detection::{DetectionAlert, DetectionStatus};
use crate::fim::{FileIntegrityEvent, ScanCause};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

pub const EVENT_LOG_SCHEMA_VERSION: u32 = 2;
const LEGACY_EVENT_LOG_SCHEMA_VERSION: u32 = 1;
pub const MAX_EVENT_LOG_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_EVENT_RECORD_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub enum EventLogError {
    Io(io::Error),
    InvalidPath(String),
    InvalidRecord(String),
    UnsupportedSchema(u32),
    SizeLimit,
    SequenceOverflow,
    PreviousWriteFailed,
}

impl fmt::Display for EventLogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "security event log I/O error: {error}"),
            Self::InvalidPath(message) => {
                write!(formatter, "invalid security event log path: {message}")
            }
            Self::InvalidRecord(message) => {
                write!(formatter, "invalid security event log: {message}")
            }
            Self::UnsupportedSchema(version) => {
                write!(formatter, "unsupported event log schema version {version}")
            }
            Self::SizeLimit => write!(
                formatter,
                "security event log reached its 256 MiB or 1 MiB record limit"
            ),
            Self::SequenceOverflow => formatter.write_str("security event log sequence overflow"),
            Self::PreviousWriteFailed => {
                formatter.write_str("security event log is unavailable after a prior write failure")
            }
        }
    }
}

impl Error for EventLogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidPath(_)
            | Self::InvalidRecord(_)
            | Self::UnsupportedSchema(_)
            | Self::SizeLimit
            | Self::SequenceOverflow
            | Self::PreviousWriteFailed => None,
        }
    }
}

impl From<io::Error> for EventLogError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventLogRecord {
    pub schema_version: u32,
    pub sequence: u64,
    pub timestamp_utc_unix_ms: u128,
    pub record_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_sequence: Option<u64>,
    pub payload: Value,
}

pub struct EventLogWriter {
    file: File,
    path: PathBuf,
    sequence: u64,
    bytes_written: u64,
    failed: bool,
}

impl EventLogWriter {
    /// Creates a new per-run log without overwriting or appending to an existing file.
    pub fn create(path: &Path) -> Result<Self, EventLogError> {
        let file_name = path
            .file_name()
            .ok_or_else(|| EventLogError::InvalidPath("a file name is required".to_owned()))?;
        if file_name == "." || file_name == ".." {
            return Err(EventLogError::InvalidPath(
                "the file name must not be a path traversal component".to_owned(),
            ));
        }

        let requested_parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        let parent = fs::canonicalize(requested_parent.unwrap_or_else(|| Path::new(".")))
            .map_err(EventLogError::Io)?;
        if !parent.is_dir() {
            return Err(EventLogError::InvalidPath(
                "the parent path must be an existing directory".to_owned(),
            ));
        }
        let canonical_path = parent.join(file_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&canonical_path).map_err(EventLogError::Io)?;

        Ok(Self {
            file,
            path: canonical_path,
            sequence: 0,
            bytes_written: 0,
            failed: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_session_start(
        &mut self,
        timestamp_utc_unix_ms: u128,
    ) -> Result<u64, EventLogError> {
        self.write_record(
            "session_start",
            timestamp_utc_unix_ms,
            None,
            serde_json::json!({"state": "started"}),
        )
    }

    pub fn write_file_event(
        &mut self,
        event: &FileIntegrityEvent,
        cause: ScanCause,
    ) -> Result<u64, EventLogError> {
        self.write_record(
            "fim_event",
            event.timestamp_unix_ms,
            None,
            serde_json::json!({
                "event": event,
                "scan_cause": cause.as_str()
            }),
        )
    }

    pub fn write_alert(
        &mut self,
        alert: &DetectionAlert,
        correlation_sequence: Option<u64>,
    ) -> Result<u64, EventLogError> {
        self.write_record(
            "alert",
            alert.timestamp_utc_unix_ms,
            correlation_sequence,
            serde_json::to_value(alert).map_err(|error| {
                EventLogError::InvalidRecord(format!("could not serialize alert: {error}"))
            })?,
        )
    }

    pub fn write_status(&mut self, status: &DetectionStatus) -> Result<u64, EventLogError> {
        self.write_record(
            "source_status",
            status.timestamp_utc_unix_ms,
            None,
            serde_json::to_value(status).map_err(|error| {
                EventLogError::InvalidRecord(format!("could not serialize source status: {error}"))
            })?,
        )
    }

    pub fn write_session_end(
        &mut self,
        timestamp_utc_unix_ms: u128,
        complete: bool,
    ) -> Result<u64, EventLogError> {
        self.write_record(
            "session_end",
            timestamp_utc_unix_ms,
            None,
            serde_json::json!({"complete": complete}),
        )
    }

    fn write_record(
        &mut self,
        record_type: &str,
        timestamp_utc_unix_ms: u128,
        correlation_sequence: Option<u64>,
        payload: Value,
    ) -> Result<u64, EventLogError> {
        if self.failed {
            return Err(EventLogError::PreviousWriteFailed);
        }

        let sequence = self
            .sequence
            .checked_add(1)
            .ok_or(EventLogError::SequenceOverflow)?;
        if correlation_sequence.is_some_and(|related| related == 0 || related >= sequence) {
            return Err(EventLogError::InvalidRecord(
                "correlation sequence must refer to an earlier record".to_owned(),
            ));
        }
        let record = EventLogRecord {
            schema_version: EVENT_LOG_SCHEMA_VERSION,
            sequence,
            timestamp_utc_unix_ms,
            record_type: record_type.to_owned(),
            correlation_sequence,
            payload,
        };
        let mut encoded = serde_json::to_vec(&record).map_err(|error| {
            EventLogError::InvalidRecord(format!("could not serialize record: {error}"))
        })?;
        if encoded.len() > MAX_EVENT_RECORD_BYTES {
            return Err(EventLogError::SizeLimit);
        }
        encoded.push(b'\n');
        let next_size = self
            .bytes_written
            .checked_add(encoded.len() as u64)
            .ok_or(EventLogError::SizeLimit)?;
        if next_size > MAX_EVENT_LOG_BYTES {
            return Err(EventLogError::SizeLimit);
        }

        if let Err(error) = self
            .file
            .write_all(&encoded)
            .and_then(|()| self.file.flush())
        {
            self.failed = true;
            return Err(EventLogError::Io(error));
        }
        self.sequence = sequence;
        self.bytes_written = next_size;
        Ok(sequence)
    }
}

pub struct EventLogReader {
    reader: BufReader<File>,
    expected_sequence: u64,
    bytes_read: u64,
    saw_start: bool,
    saw_end: bool,
    session_complete: bool,
    schema_version: Option<u32>,
    last_fim_event_sequence: Option<u64>,
    process_snapshot_sequence: Option<u64>,
}

impl EventLogReader {
    pub fn open(path: &Path) -> Result<Self, EventLogError> {
        let metadata = fs::symlink_metadata(path).map_err(EventLogError::Io)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(EventLogError::InvalidPath(
                "event log input must be a regular, non-symlink file".to_owned(),
            ));
        }
        if metadata.len() > MAX_EVENT_LOG_BYTES {
            return Err(EventLogError::SizeLimit);
        }
        let file = File::open(path).map_err(EventLogError::Io)?;
        Ok(Self {
            reader: BufReader::new(file),
            expected_sequence: 1,
            bytes_read: 0,
            saw_start: false,
            saw_end: false,
            session_complete: false,
            schema_version: None,
            last_fim_event_sequence: None,
            process_snapshot_sequence: None,
        })
    }

    pub fn next_record(&mut self) -> Result<Option<EventLogRecord>, EventLogError> {
        let mut line = Vec::new();
        let bytes = {
            let mut limited = self
                .reader
                .by_ref()
                .take((MAX_EVENT_RECORD_BYTES + 2) as u64);
            limited.read_until(b'\n', &mut line)?
        };
        if bytes == 0 {
            return Ok(None);
        }
        self.bytes_read = self
            .bytes_read
            .checked_add(bytes as u64)
            .ok_or(EventLogError::SizeLimit)?;
        if self.bytes_read > MAX_EVENT_LOG_BYTES || bytes > MAX_EVENT_RECORD_BYTES + 1 {
            return Err(EventLogError::SizeLimit);
        }
        if line.pop() != Some(b'\n') {
            return Err(EventLogError::InvalidRecord(
                "truncated final JSONL record".to_owned(),
            ));
        }
        if line.is_empty() {
            return Err(EventLogError::InvalidRecord(
                "empty JSONL records are not allowed".to_owned(),
            ));
        }
        let record: EventLogRecord = serde_json::from_slice(&line).map_err(|error| {
            EventLogError::InvalidRecord(format!("invalid JSONL record: {error}"))
        })?;
        if !matches!(
            record.schema_version,
            LEGACY_EVENT_LOG_SCHEMA_VERSION | EVENT_LOG_SCHEMA_VERSION
        ) {
            return Err(EventLogError::UnsupportedSchema(record.schema_version));
        }
        if self
            .schema_version
            .is_some_and(|version| version != record.schema_version)
        {
            return Err(EventLogError::InvalidRecord(
                "event log records use inconsistent schema versions".to_owned(),
            ));
        }
        if record.sequence != self.expected_sequence {
            return Err(EventLogError::InvalidRecord(format!(
                "expected sequence {}, received {}",
                self.expected_sequence, record.sequence
            )));
        }
        if record
            .correlation_sequence
            .is_some_and(|related| related == 0 || related >= record.sequence)
        {
            return Err(EventLogError::InvalidRecord(
                "correlation sequence does not refer to an earlier record".to_owned(),
            ));
        }
        self.validate_record_type(&record)?;
        validate_payload(&record)?;
        self.validate_correlation(&record)?;
        self.schema_version = Some(record.schema_version);
        match record.record_type.as_str() {
            "fim_event" => self.last_fim_event_sequence = Some(record.sequence),
            "source_status"
                if record.payload.get("source").and_then(Value::as_str)
                    == Some("process_inventory")
                    && record.payload.get("state").and_then(Value::as_str)
                        == Some("snapshot_only") =>
            {
                self.process_snapshot_sequence = Some(record.sequence);
            }
            _ => {}
        }
        self.expected_sequence = self
            .expected_sequence
            .checked_add(1)
            .ok_or(EventLogError::SequenceOverflow)?;
        Ok(Some(record))
    }

    pub fn session_complete(&self) -> bool {
        self.saw_start && self.saw_end && self.session_complete
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn schema_version(&self) -> Option<u32> {
        self.schema_version
    }

    fn validate_record_type(&mut self, record: &EventLogRecord) -> Result<(), EventLogError> {
        if self.saw_end {
            return Err(EventLogError::InvalidRecord(
                "records must not follow session_end".to_owned(),
            ));
        }
        match record.record_type.as_str() {
            "session_start" if record.sequence == 1 && !self.saw_start => {
                self.saw_start = true;
            }
            "session_start" => {
                return Err(EventLogError::InvalidRecord(
                    "session_start must appear exactly once as sequence 1".to_owned(),
                ));
            }
            "fim_event" | "alert" | "source_status" if self.saw_start => {}
            "fim_event" | "alert" | "source_status" => {
                return Err(EventLogError::InvalidRecord(
                    "session_start must be the first record".to_owned(),
                ));
            }
            "session_end" if self.saw_start => {
                self.saw_end = true;
                self.session_complete = record
                    .payload
                    .get("complete")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }
            "session_end" => {
                return Err(EventLogError::InvalidRecord(
                    "session_start must precede session_end".to_owned(),
                ));
            }
            unknown => {
                return Err(EventLogError::InvalidRecord(format!(
                    "unknown record type {unknown:?}"
                )));
            }
        }
        Ok(())
    }

    fn validate_correlation(&self, record: &EventLogRecord) -> Result<(), EventLogError> {
        if record.record_type != "alert" {
            return Ok(());
        }
        let source = record
            .payload
            .get("evidence")
            .and_then(|evidence| evidence.get("source"))
            .and_then(Value::as_str);
        let expected = match source {
            Some("fim") => self.last_fim_event_sequence,
            Some("process_inventory_snapshot") => self.process_snapshot_sequence,
            _ => None,
        };
        if expected.is_none() || record.correlation_sequence != expected {
            return Err(EventLogError::InvalidRecord(
                "alert correlation does not reference its observed source record".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_payload(record: &EventLogRecord) -> Result<(), EventLogError> {
    let invalid = |message: &str| EventLogError::InvalidRecord(message.to_owned());
    match record.record_type.as_str() {
        "session_start" => {
            if record.payload.get("state").and_then(Value::as_str) != Some("started") {
                return Err(invalid("session_start payload is invalid"));
            }
        }
        "fim_event" => {
            let event = record
                .payload
                .get("event")
                .ok_or_else(|| invalid("fim_event is missing event data"))?;
            let event_type = event
                .get("event_type")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("fim_event is missing event_type"))?;
            let event_timestamp = event
                .get("timestamp_unix_ms")
                .and_then(Value::as_u64)
                .map(u128::from);
            let hash = event.get("sha256").and_then(Value::as_str);
            let has_hash = hash.is_some();
            if event.get("path").and_then(Value::as_str).is_none()
                || event
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(str::is_empty)
                || !matches!(event_type, "created" | "modified" | "deleted")
                || event_timestamp != Some(record.timestamp_utc_unix_ms)
                || (event_type == "deleted" && has_hash)
                || (event_type != "deleted" && !has_hash)
                || hash.is_some_and(|value| {
                    value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            {
                return Err(invalid("fim_event payload fields are invalid"));
            }
            if !matches!(
                record.payload.get("scan_cause").and_then(Value::as_str),
                Some(
                    "notification_triggered_rescan" | "periodic_rescan" | "overflow_reconciliation"
                )
            ) {
                return Err(invalid("fim_event scan_cause is invalid"));
            }
        }
        "alert" => {
            if record.correlation_sequence.is_none()
                || record
                    .payload
                    .get("rule_id")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                || record
                    .payload
                    .get("rule_version")
                    .and_then(Value::as_u64)
                    .unwrap_or_default()
                    == 0
                || record
                    .payload
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                || record
                    .payload
                    .get("timestamp_utc_unix_ms")
                    .and_then(Value::as_u64)
                    .map(u128::from)
                    != Some(record.timestamp_utc_unix_ms)
                || record
                    .payload
                    .get("evidence")
                    .and_then(Value::as_object)
                    .is_none()
                || !matches!(
                    record.payload.get("severity").and_then(Value::as_str),
                    Some("info" | "low" | "medium" | "high")
                )
            {
                return Err(invalid("alert payload fields are invalid"));
            }
        }
        "source_status" => {
            if record
                .payload
                .get("source")
                .and_then(Value::as_str)
                .is_none()
                || record
                    .payload
                    .get("state")
                    .and_then(Value::as_str)
                    .is_none()
                || record
                    .payload
                    .get("timestamp_utc_unix_ms")
                    .and_then(Value::as_u64)
                    .map(u128::from)
                    != Some(record.timestamp_utc_unix_ms)
            {
                return Err(invalid("source_status payload fields are invalid"));
            }
            for field in ["dropped_notifications", "dropped_paths"] {
                if record
                    .payload
                    .get(field)
                    .is_some_and(|value| !value.is_null() && value.as_u64().is_none())
                {
                    return Err(invalid("source_status counters must be unsigned integers"));
                }
                let saturated_field = format!("{field}_saturated");
                let counter = record.payload.get(field).and_then(Value::as_u64);
                let saturated = record.payload.get(&saturated_field);
                match record.schema_version {
                    LEGACY_EVENT_LOG_SCHEMA_VERSION if saturated.is_some() => {
                        return Err(invalid(
                            "legacy source_status records must not include saturation markers",
                        ));
                    }
                    EVENT_LOG_SCHEMA_VERSION => match (counter, saturated) {
                        (Some(count), Some(Value::Bool(is_saturated))) => {
                            if *is_saturated && count != u64::MAX {
                                return Err(invalid(
                                    "saturated source_status counters must equal u64::MAX",
                                ));
                            }
                        }
                        (Some(_), _) => {
                            return Err(invalid(
                                "source_status counters require an explicit saturation marker",
                            ));
                        }
                        (None, None) => {}
                        (None, Some(_)) => {
                            return Err(invalid(
                                "source_status saturation markers require a counter value",
                            ));
                        }
                    },
                    _ => {}
                }
            }
        }
        "session_end" => {
            if record
                .payload
                .get("complete")
                .and_then(Value::as_bool)
                .is_none()
            {
                return Err(invalid(
                    "session_end payload must include a boolean complete field",
                ));
            }
        }
        _ => return Err(invalid("unsupported event log record type")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::{DetectionAlert, DetectionEvidence, Severity};
    use crate::fim::FileEventType;

    fn sample_alert() -> DetectionAlert {
        DetectionAlert {
            rule_id: "fim.file_change".to_owned(),
            rule_version: 1,
            severity: Severity::Info,
            reason: "Synthetic file event".to_owned(),
            timestamp_utc_unix_ms: 20,
            evidence: DetectionEvidence {
                source: "fim".to_owned(),
                scan_cause: Some("periodic_rescan".to_owned()),
                event_type: Some(FileEventType::Created),
                file_path: Some("/watched/sample.txt".to_owned()),
                sha256: Some("a".repeat(64)),
                process: None,
                process_snapshot_only: None,
            },
        }
    }

    #[test]
    fn creates_new_log_links_alert_and_reads_clean_session() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("session.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        let source_sequence = writer
            .write_file_event(
                &FileIntegrityEvent {
                    timestamp_unix_ms: 10,
                    path: "/watched/sample.txt".to_owned(),
                    event_type: FileEventType::Created,
                    sha256: Some("a".repeat(64)),
                },
                ScanCause::PeriodicRescan,
            )
            .unwrap();
        writer
            .write_alert(&sample_alert(), Some(source_sequence))
            .unwrap();
        writer.write_session_end(30, true).unwrap();
        drop(writer);

        let mut reader = EventLogReader::open(&path).unwrap();
        let mut records = Vec::new();
        while let Some(record) = reader.next_record().unwrap() {
            records.push(record);
        }
        assert_eq!(records.len(), 4);
        assert_eq!(records[2].correlation_sequence, Some(source_sequence));
        assert!(reader.session_complete());
        let contents = fs::read_to_string(path).unwrap();
        assert!(!contents.contains("file_contents"));
        assert!(!contents.contains("command_line"));
    }

    #[test]
    fn refuses_existing_log_and_marks_missing_session_end_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("session.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        writer.write_session_start(1).unwrap();
        drop(writer);
        assert!(EventLogWriter::create(&path).is_err());

        let mut reader = EventLogReader::open(&path).unwrap();
        while reader.next_record().unwrap().is_some() {}
        assert!(!reader.session_complete());
    }

    #[test]
    fn rejects_truncated_records_and_invalid_sequence() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("truncated.jsonl");
        fs::write(
            &path,
            br#"{"schema_version":1,"sequence":1,"timestamp_utc_unix_ms":1,"record_type":"session_start","payload":{"state":"started"}}"#,
        )
        .unwrap();
        let mut reader = EventLogReader::open(&path).unwrap();
        assert!(reader.next_record().is_err());

        let path = temp.path().join("gap.jsonl");
        fs::write(
            &path,
            concat!(
                "{\"schema_version\":1,\"sequence\":1,\"timestamp_utc_unix_ms\":1,\"record_type\":\"session_start\",\"payload\":{\"state\":\"started\"}}\n",
                "{\"schema_version\":1,\"sequence\":3,\"timestamp_utc_unix_ms\":2,\"record_type\":\"source_status\",\"payload\":{}}\n"
            ),
        )
        .unwrap();
        let mut reader = EventLogReader::open(&path).unwrap();
        assert!(reader.next_record().unwrap().is_some());
        assert!(reader.next_record().is_err());
    }

    #[test]
    fn refuses_writes_that_would_exceed_either_log_limit() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("bounded.jsonl");
        let mut writer = EventLogWriter::create(&path).unwrap();
        let oversized = Value::String("x".repeat(MAX_EVENT_RECORD_BYTES));
        assert!(matches!(
            writer.write_record("source_status", 1, None, oversized),
            Err(EventLogError::SizeLimit)
        ));

        writer.bytes_written = MAX_EVENT_LOG_BYTES;
        assert!(matches!(
            writer.write_record("source_status", 1, None, Value::Null),
            Err(EventLogError::SizeLimit)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_event_log_inputs() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target.jsonl");
        let link = temp.path().join("link.jsonl");
        fs::write(&target, b"").unwrap();
        symlink(&target, &link).unwrap();
        assert!(matches!(
            EventLogReader::open(&link),
            Err(EventLogError::InvalidPath(_))
        ));
    }
}
