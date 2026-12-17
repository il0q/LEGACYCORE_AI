use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use legacycore_windows_agent::detection::{
    DetectionAlert, DetectionEngine, DetectionError, DetectionRecord, DetectionStatus,
};
use legacycore_windows_agent::event_log::{EventLogError, EventLogWriter};
use legacycore_windows_agent::fim::{watch_directories, FimError, FimWatcher};
use legacycore_windows_agent::intelligence::pipeline::analyze_event_logs;
use legacycore_windows_agent::report::build_report;
use legacycore_windows_agent::{inventory_processes, InventoryError};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match args.first() {
        Some(argument) if is_help_argument(argument) => {
            write_general_help()?;
        }
        None => {
            run_process_inventory()?;
        }
        Some(command) if command == OsStr::new("inventory") && has_help_argument(&args[1..]) => {
            write_general_help()?;
        }
        Some(command) if command == OsStr::new("inventory") && args.len() == 1 => {
            run_process_inventory()?;
        }
        Some(command) if command == OsStr::new("fim") => {
            if has_help_argument(&args[1..]) {
                write_fim_help()?;
            } else {
                run_file_integrity_monitor(&args[1..])?;
            }
        }
        Some(command) if command == OsStr::new("detect") => {
            if has_help_argument(&args[1..]) {
                write_detect_help()?;
            } else {
                run_detection(&args[1..])?;
            }
        }
        Some(command) if command == OsStr::new("status") => {
            if has_help_argument(&args[1..]) {
                write_status_help()?;
            } else {
                run_status(&args[1..])?;
            }
        }
        Some(command) if command == OsStr::new("report") => {
            if has_help_argument(&args[1..]) {
                write_report_help()?;
            } else {
                run_report(&args[1..])?;
            }
        }
        Some(command) if command == OsStr::new("intelligence") => {
            if has_help_argument(&args[1..]) {
                write_intelligence_help()?;
            } else {
                run_intelligence(&args[1..])?;
            }
        }
        Some(command) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown command: {}", command.to_string_lossy()),
            )
            .into());
        }
    }
    Ok(())
}

fn is_help_argument(argument: &OsStr) -> bool {
    argument == OsStr::new("--help") || argument == OsStr::new("-h")
}

fn has_help_argument(arguments: &[OsString]) -> bool {
    arguments.iter().any(|argument| is_help_argument(argument))
}

fn write_general_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "LEGACYCORE AI Windows Agent\n\
         Usage: legacycore-windows-agent [COMMAND] [OPTIONS]\n\
\n\
         Commands:\n\
           inventory                         Print a read-only process snapshot (default)\n\
           fim --watch-dir <PATH>            Monitor explicitly selected directories\n\
           detect --watch-dir <PATH> [OPTIONS]\n\
           status --event-log <PATH>         Summarize recorded source health\n\
           report --event-log <PATH> [OPTIONS]\n\
           intelligence --event-log <PATH> [OPTIONS]\n\
\n\
         Use --help or -h after any command. report and intelligence accept repeated\n\
         --event-log options; use their command help for output options.\n"
    )
}

fn write_fim_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "Usage: legacycore-windows-agent fim --watch-dir <PATH> [--watch-dir <PATH>...]\n\
         At least one explicit watch directory is required. FIM is read-only.\n"
    )
}

fn write_detect_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "Usage: legacycore-windows-agent detect --watch-dir <PATH> [OPTIONS]\n\
         Options:\n\
           --watch-dir <PATH>                 Add a watched directory (required; repeatable)\n\
           --rules <PATH>                     Load a rules file (optional; once)\n\
           --event-log <NEW_PATH>             Create a new local event log (optional; once)\n\
           --rescan-interval-seconds <N>       Set reconciliation interval, 5 through 3600 (default: 60)\n"
    )
}

fn write_status_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "Usage: legacycore-windows-agent status --event-log <PATH> [--event-log <PATH>...]\n\
         Reads one or more local event logs and prints their latest recorded health.\n"
    )
}

fn write_report_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "Usage: legacycore-windows-agent report --event-log <PATH> [OPTIONS]\n\
         Options:\n\
           --event-log <PATH>                 Read an event log (required; repeatable)\n\
           --output <NEW_PATH>                Create a new JSON report file (optional; once)\n\
           --intelligence                     Include the local Intelligence report\n\
           --help, -h                         Show this help\n\
         Without --intelligence, emits the versioned security report. With it, emits\n\
         a versioned wrapper containing both security and Intelligence reports.\n"
    )
}

fn write_intelligence_help() -> io::Result<()> {
    write!(
        io::stdout().lock(),
        "Usage: legacycore-windows-agent intelligence --event-log <PATH> [OPTIONS]\n\
         Options:\n\
           --event-log <PATH>                 Read an event log (required; repeatable)\n\
           --output <NEW_PATH>                Create a new JSON report file (optional; once)\n\
           --help, -h                         Show this help\n\
         Analysis is local and read-only. Malformed or incomplete records are not\n\
         treated as evidence that the system is safe.\n"
    )
}

#[derive(Debug)]
struct DetectionArgs {
    watch_dirs: Vec<PathBuf>,
    rules_path: Option<PathBuf>,
    event_log_path: Option<PathBuf>,
    rescan_interval: Duration,
}

fn parse_detection_args(args: &[OsString]) -> Result<DetectionArgs, io::Error> {
    let mut watch_dirs = Vec::new();
    let mut rules_path = None;
    let mut event_log_path = None;
    let mut rescan_interval = Duration::from_secs(60);
    let mut args = args.iter();

    while let Some(argument) = args.next() {
        if argument == OsStr::new("--watch-dir") {
            let path = args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "--watch-dir requires a path")
            })?;
            watch_dirs.push(PathBuf::from(path));
        } else if argument == OsStr::new("--rules") {
            if rules_path.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--rules may be specified only once",
                ));
            }
            rules_path = Some(PathBuf::from(args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "--rules requires a file path")
            })?));
        } else if argument == OsStr::new("--event-log") {
            if event_log_path.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--event-log may be specified only once",
                ));
            }
            event_log_path = Some(PathBuf::from(args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--event-log requires a new file path",
                )
            })?));
        } else if argument == OsStr::new("--rescan-interval-seconds") {
            let value = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--rescan-interval-seconds requires an integer",
                )
            })?;
            let seconds = value.to_str().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rescan interval must be a UTF-8 integer",
                )
            })?;
            let seconds = seconds.parse::<u64>().map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid rescan interval: {error}"),
                )
            })?;
            if !(5..=3600).contains(&seconds) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rescan interval must be between 5 and 3600 seconds",
                ));
            }
            rescan_interval = Duration::from_secs(seconds);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown detection argument: {}", argument.to_string_lossy()),
            ));
        }
    }

    if watch_dirs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "detect requires at least one explicit --watch-dir",
        ));
    }

    Ok(DetectionArgs {
        watch_dirs,
        rules_path,
        event_log_path,
        rescan_interval,
    })
}

fn run_detection(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let args = parse_detection_args(args)?;
    let mut engine = DetectionEngine::load(args.rules_path.as_deref(), &args.watch_dirs)?;
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    ctrlc::set_handler(|| {
        STOP_REQUESTED.store(true, Ordering::SeqCst);
    })?;

    let stdout = io::stdout();
    let mut output = BufWriter::new(stdout.lock());
    let mut event_log = if let Some(path) = args.event_log_path.as_deref() {
        match EventLogWriter::create(path) {
            Ok(writer) => Some(writer),
            Err(error) => {
                write_status(
                    &mut output,
                    DetectionStatus::new("event_log", "degraded", Some(error.to_string()))?,
                )?;
                return Err(Box::new(error));
            }
        }
    } else {
        None
    };

    if let Some(writer) = event_log.as_mut() {
        let timestamp = utc_now_unix_ms()?;
        if let Err(error) = writer.write_session_start(timestamp) {
            write_log_failure_status(&mut output, &error)?;
            return Err(Box::new(error));
        }
    }
    if event_log.is_some() {
        let recording_status = DetectionStatus::new(
            "event_log",
            "recording",
            Some("new per-run JSONL log created".to_owned()),
        )?;
        persist_status(&mut output, &mut event_log, &recording_status)?;
    }

    let mut watcher = match FimWatcher::new(&args.watch_dirs, Some(args.rescan_interval)) {
        Ok(watcher) => watcher,
        Err(error) => {
            write_status_with_log(
                &mut output,
                &mut event_log,
                DetectionStatus::new("fim", "degraded", Some(error.to_string()))?,
            )?;
            return Err(Box::new(error));
        }
    };

    let process_snapshot_time = utc_now_unix_ms()?;
    let mut incomplete_source = false;
    match inventory_processes() {
        Ok(processes) => {
            let status = DetectionStatus::new(
                "process_inventory",
                "snapshot_only",
                Some(format!(
                    "observed {} processes at UTC Unix milliseconds {}; later process starts are not monitored",
                    processes.len(),
                    process_snapshot_time
                )),
            )?;
            let snapshot_sequence = persist_status(&mut output, &mut event_log, &status)?;
            for alert in engine.match_process_snapshot(&processes, process_snapshot_time) {
                write_alert_if_new(
                    &mut output,
                    &mut engine,
                    &mut event_log,
                    alert,
                    snapshot_sequence,
                )?;
            }
            write_status(&mut output, status)?;
        }
        Err(InventoryError::UnsupportedPlatform) => {
            write_status_with_log(
                &mut output,
                &mut event_log,
                DetectionStatus::new(
                    "process_inventory",
                    "unsupported",
                    Some("process inventory is supported only on Windows".to_owned()),
                )?,
            )?;
        }
        Err(error) => {
            incomplete_source = true;
            write_status_with_log(
                &mut output,
                &mut event_log,
                DetectionStatus::new("process_inventory", "degraded", Some(error.to_string()))?,
            )?;
        }
    }
    write_status_with_log(
        &mut output,
        &mut event_log,
        DetectionStatus::new(
            "fim",
            "monitoring",
            Some(format!(
                "watching {} explicitly configured root(s); periodic reconciliation every {} seconds",
                args.watch_dirs.len(),
                args.rescan_interval.as_secs()
            )),
        )?,
    )?;

    loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            let fim_stopped = DetectionStatus::new(
                "fim",
                "stopped",
                Some("monitoring stopped by user request".to_owned()),
            )?;
            persist_status(&mut output, &mut event_log, &fim_stopped)?;
            let stopped = DetectionStatus::new("detection", "stopped", None)?
                .with_dedup_counts(engine.suppressed_repeats(), engine.dedup_cache_evictions());
            write_status_with_log(&mut output, &mut event_log, stopped)?;
            if let Some(writer) = event_log.as_mut() {
                if let Err(error) = writer.write_session_end(utc_now_unix_ms()?, !incomplete_source)
                {
                    write_log_failure_status(&mut output, &error)?;
                    return Err(Box::new(error));
                }
            }
            if incomplete_source {
                return Err(io::Error::other(
                    "detection stopped with an unavailable process inventory source",
                )
                .into());
            }
            return Ok(());
        }

        let batch = match watcher.next_batch(Duration::from_millis(200)) {
            Ok(batch) => batch,
            Err(error) => {
                let status = match &error {
                    FimError::OverflowReconciliation { counts, source } => {
                        DetectionStatus::new(
                            "fim",
                            "degraded",
                            Some(format!(
                                "overflow reconciliation failed: {source}; {} notifications and {} paths were dropped",
                                queue_count_label(
                                    counts.dropped_notifications,
                                    counts.dropped_notifications_saturated
                                ),
                                queue_count_label(
                                    counts.dropped_paths,
                                    counts.dropped_paths_saturated
                                )
                            )),
                        )?
                        .with_queue_overflow(*counts)
                    }
                    _ => DetectionStatus::new("fim", "degraded", Some(error.to_string()))?,
                }
                .with_dedup_counts(
                    engine.suppressed_repeats(),
                    engine.dedup_cache_evictions(),
                );
                write_status_with_log(&mut output, &mut event_log, status)?;
                return Err(Box::new(error));
            }
        };
        let Some(batch) = batch else {
            continue;
        };

        for event in &batch.events {
            let source_sequence =
                persist_file_event(&mut output, &mut event_log, event, batch.cause)?;
            for alert in engine.match_file_event(event, batch.cause)? {
                write_alert_if_new(
                    &mut output,
                    &mut engine,
                    &mut event_log,
                    alert,
                    source_sequence,
                )?;
            }
        }

        if let Some(counts) = batch.overflow {
            let detail = format!(
                "notification loss detected; reconciliation completed but transient changes may be unrecoverable ({} notifications, {} paths dropped)",
                queue_count_label(
                    counts.dropped_notifications,
                    counts.dropped_notifications_saturated
                ),
                queue_count_label(counts.dropped_paths, counts.dropped_paths_saturated)
            );
            let status = DetectionStatus::new("fim", "degraded", Some(detail))?
                .with_queue_overflow(counts)
                .with_dedup_counts(engine.suppressed_repeats(), engine.dedup_cache_evictions());
            write_status_with_log(&mut output, &mut event_log, status)?;
            return Err(Box::new(FimError::QueueOverflow(counts)));
        }

        let scan_status =
            DetectionStatus::new("fim", "monitoring", Some(batch.cause.as_str().to_owned()))?;
        persist_status(&mut output, &mut event_log, &scan_status)?;
        let runtime_status = DetectionStatus::new(
            "detection",
            "running",
            Some(batch.cause.as_str().to_owned()),
        )?
        .with_dedup_counts(engine.suppressed_repeats(), engine.dedup_cache_evictions());
        write_status_with_log(&mut output, &mut event_log, runtime_status)?;
    }
}

fn queue_count_label(count: u64, saturated: bool) -> String {
    if saturated {
        format!("at least {count}")
    } else {
        count.to_string()
    }
}

fn write_alert_if_new<W: Write>(
    output: &mut W,
    engine: &mut DetectionEngine,
    event_log: &mut Option<EventLogWriter>,
    alert: DetectionAlert,
    correlation_sequence: Option<u64>,
) -> Result<(), Box<dyn Error>> {
    if engine.should_emit(&alert, Instant::now()) {
        if let Some(writer) = event_log.as_mut() {
            if let Err(error) = writer.write_alert(&alert, correlation_sequence) {
                write_log_failure_status(output, &error)?;
                return Err(Box::new(error));
            }
        }
        write_record(output, &DetectionRecord::Alert(alert))?;
    }
    Ok(())
}

fn persist_file_event<W: Write>(
    output: &mut W,
    event_log: &mut Option<EventLogWriter>,
    event: &legacycore_windows_agent::fim::FileIntegrityEvent,
    cause: legacycore_windows_agent::fim::ScanCause,
) -> Result<Option<u64>, Box<dyn Error>> {
    let Some(writer) = event_log.as_mut() else {
        return Ok(None);
    };
    match writer.write_file_event(event, cause) {
        Ok(sequence) => Ok(Some(sequence)),
        Err(error) => {
            write_log_failure_status(output, &error)?;
            Err(Box::new(error))
        }
    }
}

fn persist_status<W: Write>(
    output: &mut W,
    event_log: &mut Option<EventLogWriter>,
    status: &DetectionStatus,
) -> Result<Option<u64>, Box<dyn Error>> {
    let Some(writer) = event_log.as_mut() else {
        return Ok(None);
    };
    match writer.write_status(status) {
        Ok(sequence) => Ok(Some(sequence)),
        Err(error) => {
            write_log_failure_status(output, &error)?;
            Err(Box::new(error))
        }
    }
}

fn write_status_with_log<W: Write>(
    output: &mut W,
    event_log: &mut Option<EventLogWriter>,
    status: DetectionStatus,
) -> Result<(), Box<dyn Error>> {
    persist_status(output, event_log, &status)?;
    write_status(output, status)
}

fn write_log_failure_status<W: Write>(
    output: &mut W,
    error: &EventLogError,
) -> Result<(), Box<dyn Error>> {
    let status = DetectionStatus::new("event_log", "degraded", Some(error.to_string()))?;
    write_status(output, status)
}

#[derive(Debug, Default)]
struct ReadLogsArgs {
    event_logs: Vec<PathBuf>,
    output_path: Option<PathBuf>,
    include_intelligence: bool,
}

fn parse_read_logs_args(
    args: &[OsString],
    allow_output: bool,
    allow_intelligence: bool,
) -> Result<ReadLogsArgs, io::Error> {
    let mut parsed = ReadLogsArgs::default();
    let mut args = args.iter();
    while let Some(argument) = args.next() {
        if argument == OsStr::new("--event-log") {
            let path = args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "--event-log requires a path")
            })?;
            parsed.event_logs.push(PathBuf::from(path));
        } else if argument == OsStr::new("--output") && allow_output {
            if parsed.output_path.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--output may be specified only once",
                ));
            }
            parsed.output_path = Some(PathBuf::from(args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--output requires a new file path",
                )
            })?));
        } else if argument == OsStr::new("--intelligence") && allow_intelligence {
            if parsed.include_intelligence {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--intelligence may be specified only once",
                ));
            }
            parsed.include_intelligence = true;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown report argument: {}", argument.to_string_lossy()),
            ));
        }
    }
    if parsed.event_logs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "at least one --event-log is required",
        ));
    }
    Ok(parsed)
}

fn run_status(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let args = parse_read_logs_args(args, false, false)?;
    let report = build_report(&args.event_logs)?;
    let coverage_state = report.coverage_state.clone();
    let status = serde_json::json!({
        "schema_version": 3,
        "generated_at_utc_unix_ms": report.generated_at_utc_unix_ms,
        "coverage_state": report.coverage_state,
        "complete_sessions": report.complete_sessions,
        "incomplete_sessions": report.incomplete_sessions,
        "component_health": report.component_health,
        "warnings": report.warnings,
        "interpretation": report.interpretation
    });
    write_json_to_stdout(&status)?;
    if matches!(coverage_state.as_str(), "degraded" | "incomplete") {
        return Err(
            io::Error::other(format!("last recorded agent coverage is {coverage_state}")).into(),
        );
    }
    Ok(())
}

fn run_report(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let args = parse_read_logs_args(args, true, true)?;
    let report = build_report(&args.event_logs)?;
    let mut encoded = if args.include_intelligence {
        let intelligence = analyze_event_logs(&args.event_logs)?;
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 3,
            "report": report,
            "intelligence": intelligence
        }))?
    } else {
        serde_json::to_vec(&report)?
    };
    const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
    if encoded.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "serialized report exceeds the 16 MiB output limit",
        )
        .into());
    }
    encoded.push(b'\n');
    match args.output_path {
        Some(path) => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(path)?;
            output.write_all(&encoded)?;
            output.flush()?;
        }
        None => {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            output.write_all(&encoded)?;
            output.flush()?;
        }
    }
    Ok(())
}

fn run_intelligence(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let args = parse_read_logs_args(args, true, false)?;
    let report = analyze_event_logs(&args.event_logs)?;
    let mut encoded = serde_json::to_vec(&report)?;
    const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
    if encoded.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "serialized intelligence report exceeds the 16 MiB output limit",
        )
        .into());
    }
    encoded.push(b'\n');
    match args.output_path {
        Some(path) => {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(path)?;
            output.write_all(&encoded)?;
            output.flush()?;
        }
        None => {
            let stdout = io::stdout();
            let mut output = stdout.lock();
            output.write_all(&encoded)?;
            output.flush()?;
        }
    }
    Ok(())
}

fn write_json_to_stdout(value: &serde_json::Value) -> Result<(), Box<dyn Error>> {
    let stdout = io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, value)?;
    writeln!(output)?;
    Ok(())
}

fn write_status<W: Write>(output: &mut W, status: DetectionStatus) -> Result<(), Box<dyn Error>> {
    write_record(output, &DetectionRecord::Status(status))
}

fn write_record<W: Write>(output: &mut W, record: &DetectionRecord) -> Result<(), Box<dyn Error>> {
    serde_json::to_writer(&mut *output, record)?;
    writeln!(output)?;
    output.flush()?;
    Ok(())
}

fn utc_now_unix_ms() -> Result<u128, DetectionError> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
}

fn run_process_inventory() -> Result<(), Box<dyn Error>> {
    let processes = inventory_processes()?;
    let stdout = io::stdout();
    let mut output = stdout.lock();
    serde_json::to_writer(&mut output, &processes)?;
    writeln!(output)?;
    Ok(())
}

fn run_file_integrity_monitor(args: &[OsString]) -> Result<(), Box<dyn Error>> {
    let mut watch_dirs = Vec::<PathBuf>::new();
    let mut args = args.iter();

    while let Some(argument) = args.next() {
        if argument == OsStr::new("--watch-dir") {
            let path = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--watch-dir requires a directory path",
                )
            })?;
            watch_dirs.push(PathBuf::from(path));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown FIM argument: {}", argument.to_string_lossy()),
            )
            .into());
        }
    }

    if watch_dirs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FIM requires at least one explicit --watch-dir",
        )
        .into());
    }

    let stdout = io::stdout();
    let mut output = BufWriter::new(stdout.lock());
    watch_directories(&watch_dirs, &mut output)?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("agent_failed: {error}");
        std::process::exit(1);
    }
}
