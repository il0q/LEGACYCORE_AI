use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

use legacycore_windows_agent::fim::watch_directories;
use legacycore_windows_agent::inventory_processes;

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
