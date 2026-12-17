# LEGACYCORE Windows Security Agent

This crate is a separate, read-only Windows security agent prototype. It does
not change or depend on the existing LEGACYCORE verification engine.

## Process inventory

With no command, or with the `inventory` command, the CLI takes a point-in-time
process snapshot and writes a JSON array containing each process's PID, parent
PID, and executable name:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml
cargo run --manifest-path windows_agent/Cargo.toml -- inventory
```

The inventory uses the documented Tool Help APIs
`CreateToolhelp32Snapshot`, `Process32FirstW`, and `Process32NextW`. It does not
open individual process handles, inspect command lines or image paths, or alter
process state. Run it as a standard user; administrator privileges are not
requested by this module.

## File integrity monitoring

FIM requires one or more explicit `--watch-dir` arguments. It recursively
monitors only those configured directory roots and emits newline-delimited JSON
events to standard output:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- fim --watch-dir C:\Data --watch-dir D:\Shared
```

Each event records `timestamp_unix_ms` (UTC Unix epoch milliseconds), an
absolute file path, an event type (`created`, `modified`, or `deleted`), and a
SHA-256 hash for created or modified files. Deleted events omit the hash.
Existing files establish a silent baseline when monitoring starts; they are
not reported as newly created. File contents are opened read-only. The module
does not write to, delete, quarantine, or block monitored files.
Paths that cannot be represented as Unicode JSON strings are reported as
errors rather than silently altered.

The monitor skips symlinks and filters scans to canonical paths beneath the
configured roots. Filesystem notifications trigger a rescan of those roots;
events are briefly coalesced to reduce redundant scans. The in-memory baseline
is not persisted, so changes made while the agent is stopped are not reported
as individual events. Notification backends may coalesce rapid changes, and
the current implementation does not guarantee detection of transient changes
that begin and end before a rescan.

## Safety and Windows limitations

- This is a user-mode prototype, not an installed Windows service or a
  tamper-resistant security product.
- FIM scans every regular file beneath each configured root after notifications;
  performance should be measured before monitoring large trees.
- Monitoring behavior depends on the platform notification backend and caller
  permissions. Permission, watcher, hashing, and serialization errors are
  reported rather than silently treated as clean results.
- The process list can change while it is being enumerated. A parent PID is
  only an observed numeric identifier and is not a durable process identity.
- Visibility and results depend on Windows behavior and the caller's access.
  Protected processes and other system restrictions are not bypassed.
- FIM does not monitor file metadata independently of content hashes, and it
  does not persist a baseline across restarts.
- The agent does not collect registry, network, service, logon, or
  security-product state. It performs no threat detection or policy
  enforcement.
- There is no kernel driver, process termination, quarantine, or other
  destructive action. Windows Defender and Windows Firewall are neither
  disabled nor replaced.
- Windows SKU/version compatibility has not yet been certified. Validate the
  build and behavior on each intended Windows version and architecture before
  claiming support.

## Development and tests

Run the portable unit tests and build on Linux/Codespaces or Windows:

```text
cargo test --manifest-path windows_agent/Cargo.toml
cargo build --manifest-path windows_agent/Cargo.toml
```

On Windows, also run the Windows-only process inventory test. The Windows API
dependency remains target-specific; the FIM notification and hashing
dependencies support both Windows and Linux/Codespaces.
