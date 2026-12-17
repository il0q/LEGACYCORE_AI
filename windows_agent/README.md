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

## Local rule-based detection

The `detect` command combines FIM changes with one point-in-time process
inventory snapshot. It requires explicitly configured watch roots and emits
local JSON Lines records to standard output:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- detect --watch-dir C:\Data
cargo run --manifest-path windows_agent/Cargo.toml -- detect --watch-dir C:\Data --rules windows_agent\detection.example.toml
```

Without `--rules`, the only built-in rule reports file changes at informational
severity. It does not label files malicious based on creation or extension.
Optional TOML rules support exact SHA-256 matches, configured file extensions,
file event types, and process executable names from the startup snapshot.
Rule and schema validation completes before monitoring starts; invalid or
unsupported configuration is rejected as a whole. See
`detection.example.toml` for the version-1 schema. Allowlist entries are scoped
to one rule and one exact hash, process name, or existing path prefix beneath a
configured watch root.

Each alert includes its rule ID and version, configured severity and reason,
UTC Unix-millisecond timestamp, and only the evidence available from its
source. Process alerts explicitly identify `process_inventory_snapshot` and
`process_snapshot_only`; processes that start later are not observed. On
non-Windows systems the process source is reported as unsupported while FIM
remains usable.

`detect` runs until Ctrl+C. It reconciles configured roots every 60 seconds by
default; `--rescan-interval-seconds` accepts 5 through 3600 seconds. A native
notification triggers a coalesced rescan; timer-driven reconciliation is
reported separately. Neither mechanism guarantees capture of transient
changes. The watcher queue is bounded to 1024 notifications and each
notification is limited to 256 paths. Overflow triggers a reconciliation,
reports dropped notification/path counts, and exits nonzero because transient
loss cannot be ruled out. Watcher, scan, and output failures are surfaced;
there is no success-shaped fallback. Duplicate alerts are suppressed for up
to 10 minutes with a bounded 4096-entry cache, and suppression/eviction counts
are included in status records.

## Local event log, status, and reports

`detect` can additionally write a local JSON Lines event log when given an
explicit, new file path:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- detect --watch-dir C:\Data --event-log C:\AgentLogs\session-001.jsonl
```

The log uses schema version 1 and contains sequenced source events, alerts,
source-health statuses, and a session-end marker. Alert records reference the
corresponding source-event sequence. The log records file metadata and hashes,
not file contents or process command lines. Process details are limited to
the inventory fields already exposed by Phase 1. No log path is selected
implicitly: the parent directory must exist and the target must not already
exist. Each run creates a new file; logs are not appended, overwritten,
rotated, or deleted automatically. On Unix the file is created with mode
`0600`; on Windows it inherits the selected directory's ACL.

The hard limit is 256 MiB per log and 1 MiB per record. If the limit is reached
or a write fails, `detect` emits an `event_log: degraded` status to standard
output and exits nonzero; monitoring stops. No events are silently discarded
to continue the run. The missing successful session-end marker causes later
reports to treat the session as incomplete.

Read one or more logs without changing them:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- status --event-log C:\AgentLogs\session-001.jsonl
cargo run --manifest-path windows_agent/Cargo.toml -- report --event-log C:\AgentLogs\session-001.jsonl --output C:\AgentLogs\report-001.json
```

`status` prints the last recorded agent coverage and exits nonzero for degraded
or incomplete coverage. `report` emits a versioned JSON summary to standard
output, or creates a new `--output` file without overwriting an existing file.
It accepts up to 64 logs and 512 MiB of combined input; reports include alert
counts, severity/rule totals, component status, loss indicators, and at most
256 alert examples / 4 MiB of sample data. `alert_samples_omitted` reports
omitted examples; the source logs remain the detailed record. Malformed,
truncated, out-of-sequence, or
unsupported-version logs are rejected rather than summarized as clean.
Statuses older than two minutes for a component still marked `monitoring` are
reported as stale. A `limited` status means a source such as process inventory
was unsupported; it is not a claim that the system is safe.

These commands summarize the most recently recorded agent observations; they
do not query a background service, Windows Defender, Windows Firewall, or
other uncollected telemetry. Keep logs and reports in a user-selected private
location. The existing repository `reports/` directory belongs to the legacy
verification workflow and is not used as a default destination.

Detection and FIM are read-only and local. They do not delete, modify,
quarantine, block, or terminate anything; they do not change Windows settings
or disable/replace Windows Defender or Windows Firewall. No data is sent over
the network. The default process inventory is still a single snapshot, not
continuous process monitoring. Phase 4 provides evidence and review records
only; it does not execute response actions.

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
  security-product state. Rule matches are local configured observations, not
  a general malware verdict or policy enforcement.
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
