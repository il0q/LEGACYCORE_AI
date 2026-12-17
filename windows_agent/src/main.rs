use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use legacycore_windows_agent::detection::{
    DetectionEngine, DetectionError, DetectionRecord, DetectionStatus,
};
use legacycore_windows_agent::fim::{watch_directories, FimError, FimWatcher, QueueOverflow};
use legacycore_windows_agent::{inventory_processes, InventoryError};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match args.first() {
        None => {
            run_process_inventory()?;
        }
        Some(command) if command == OsStr::new("inventory") && args.len() == 1 => {
            run_process_inventory()?;
        }
        Some(command) if command == OsStr::new("fim") => {
            run_file_integrity_monitor(&args[1..])?;
        }
        Some(command) if command == OsStr::new("detect") => {
            run_detection(&args[1..])?;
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

#[derive(Debug)]
struct DetectionArgs {
    watch_dirs: Vec<PathBuf>,
    rules_path: Option<PathBuf>,
    rescan_interval: Duration,
}

fn parse_detection_args(args: &[OsString]) -> Result<DetectionArgs, io::Error> {
    let mut watch_dirs = Vec::new();
    let mut rules_path = None;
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
    let mut watcher = match FimWatcher::new(&args.watch_dirs, Some(args.rescan_interval)) {
        Ok(watcher) => watcher,
        Err(error) => {
            write_status(
                &mut output,
                DetectionStatus::new("fim", "degraded", Some(error.to_string()))?,
            )?;
            return Err(Box::new(error));
        }
    };

    let process_snapshot_time = utc_now_unix_ms()?;
    let mut incomplete_source = false;
    match inventory_processes() {
        Ok(processes) => {
            for alert in engine.match_process_snapshot(&processes, process_snapshot_time) {
                write_alert_if_new(&mut output, &mut engine, alert)?;
            }
            write_status(
                &mut output,
                DetectionStatus::new(
                    "process_inventory",
                    "snapshot_only",
                    Some(format!(
                        "observed {} processes at UTC Unix milliseconds {}; later process starts are not monitored",
                        processes.len(),
                        process_snapshot_time
                    )),
                )?,
            )?;
        }
        Err(InventoryError::UnsupportedPlatform) => {
            write_status(
                &mut output,
                DetectionStatus::new(
                    "process_inventory",
                    "unsupported",
                    Some("process inventory is supported only on Windows".to_owned()),
                )?,
            )?;
        }
        Err(error) => {
            incomplete_source = true;
            write_status(
                &mut output,
                DetectionStatus::new("process_inventory", "degraded", Some(error.to_string()))?,
            )?;
        }
    }
    write_status(
        &mut output,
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
            write_runtime_status(&mut output, &engine, "detection", "stopped", None)?;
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
                                counts.dropped_notifications, counts.dropped_paths
                            )),
                        )?
                        .with_queue_counts(counts.dropped_notifications, counts.dropped_paths)
                    }
                    _ => DetectionStatus::new("fim", "degraded", Some(error.to_string()))?,
                }
                .with_dedup_counts(
                    engine.suppressed_repeats(),
                    engine.dedup_cache_evictions(),
                );
                write_status(&mut output, status)?;
                return Err(Box::new(error));
            }
        };
        let Some(batch) = batch else {
            continue;
        };

        for event in &batch.events {
            for alert in engine.match_file_event(event, batch.cause)? {
                write_alert_if_new(&mut output, &mut engine, alert)?;
            }
        }

        if let Some(QueueOverflow {
            dropped_notifications,
            dropped_paths,
        }) = batch.overflow
        {
            let detail = format!(
                "notification loss detected; reconciliation completed but transient changes may be unrecoverable ({dropped_notifications} notifications, {dropped_paths} paths dropped)"
            );
            let status = DetectionStatus::new("fim", "degraded", Some(detail))?
                .with_queue_counts(dropped_notifications, dropped_paths)
                .with_dedup_counts(engine.suppressed_repeats(), engine.dedup_cache_evictions());
            write_status(&mut output, status)?;
            return Err(Box::new(FimError::QueueOverflow(QueueOverflow {
                dropped_notifications,
                dropped_paths,
            })));
        }

        write_runtime_status(
            &mut output,
            &engine,
            "detection",
            "running",
            Some(batch.cause.as_str().to_owned()),
        )?;
    }
}

fn write_alert_if_new<W: Write>(
    output: &mut W,
    engine: &mut DetectionEngine,
    alert: legacycore_windows_agent::detection::DetectionAlert,
) -> Result<(), Box<dyn Error>> {
    if engine.should_emit(&alert, Instant::now()) {
        write_record(output, &DetectionRecord::Alert(alert))?;
    }
    Ok(())
}

fn write_runtime_status<W: Write>(
    output: &mut W,
    engine: &DetectionEngine,
    source: &str,
    state: &str,
    detail: Option<String>,
) -> Result<(), Box<dyn Error>> {
    let status = DetectionStatus::new(source, state, detail)?
        .with_dedup_counts(engine.suppressed_repeats(), engine.dedup_cache_evictions());
    write_status(output, status)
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
