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

## Local intelligence analysis

The `intelligence` command reads Event Log schema-version-1 (Phase 4) and
schema-version-2 JSON Lines logs without modifying them. New event logs are
written as schema v2. Intelligence and report outputs use schema v3. It
validates each record through the existing `EventLogReader` (schema, sequence,
payload, and alert source references), normalizes only the recorded FIM
changes, source statuses, and alerts, and emits a separately versioned local
JSON report:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- intelligence --event-log C:\AgentLogs\session-001.jsonl
cargo run --manifest-path windows_agent/Cargo.toml -- intelligence --event-log C:\AgentLogs\session-001.jsonl --output C:\AgentLogs\intelligence-001.json
cargo run --manifest-path windows_agent/Cargo.toml -- intelligence --event-log C:\AgentLogs\session-001.jsonl --event-log C:\AgentLogs\session-002.jsonl
```

Show command help with `--help` or `-h`; `intelligence --help` and
`report --help` list their actual options and output behavior.

The command accepts up to 64 logs (512 MiB combined) and writes at most 16 MiB
of JSON. `--output` creates a new file and never overwrites an existing file.
Malformed, unsupported-version, truncated, or out-of-sequence logs fail with
an error. A structurally valid but incomplete session is analyzed with
degraded coverage and an explicit limitation; it is not treated as clean.
The report uses schema version 3 and includes per-session coverage, confidence,
behavior findings, correlations, evidence-linked alerts, data-loss indicators,
and bounded samples of legacy alert references. Session IDs are stable
SHA-256-derived local identifiers over normalized log records; file-system
paths are not included.

Loss assessments distinguish `known` (a positive, explicitly recorded exact
counter or an exact count of analysis events excluded), `unknown` (a saturated
counter, incomplete or failed event log, or a degraded, unavailable, or
unreported source), and
`no_evidence` (no loss indicator was recorded; this is not proof that no loss
occurred). Missing legacy counters remain absent in output; explicit zero and
positive values are preserved. Counters are serialized as tagged `exact`
values or `saturated` lower bounds; saturated counts are never represented as
exact values. Since legacy v1 logs have no saturation marker, `u64::MAX` in a
v1 counter is conservatively treated as a saturated lower bound.
`dropped_notifications` and `dropped_paths` are queue counters and are never
interpreted as counts of file changes lost. Phase 4 event logs remain schema
version 1 and are read without implying they contain counters that were not
recorded. The Intelligence report and alerts advertise schema version 3 for
the updated loss representation.

The engine is divided into normalized event/evidence models, a conservative
correlation engine, a bounded deterministic behavior analyzer, risk and
confidence assessments, and an alert/report pipeline. Analysis uses only
existing log data; it adds no Windows source and makes no network connections.
It does not collect file contents, credentials, or command lines, and does
not modify FIM, detection rules, or the event-log schema.

The behavior analyzer uses 60-second windows based on FIM observation
timestamps, accepts events up to 5 seconds out of timestamp order, and requires
eight complete, non-empty FIM windows before a burst can be classified as an
anomaly. Its temporary local baseline uses the median and median absolute
deviation of previously observed active windows. Only windows containing
analyzed file events are represented in the input, so elapsed idle time does
not add zero-event baseline samples or advance warm-up. Without an explicit
coverage interval, the analyzer cannot distinguish genuine inactivity from a
period with no available events. Repeated-path activity is reported as an
observed pattern, not automatically as suspicious. Anomaly results cite source
event sequences and are only marked supported when FIM coverage is complete
and no relevant event or path details were dropped.

Risk is a 0–100 deterministic score: `info` (0–9), `low` (10–29), `medium`
(30–54), `high` (55–79), and `critical` (80–100). Repeated-path activity alone
scores informational. A burst needs a warmed-up baseline, multiple distinct
paths, and repeated anomalous windows before it can reach high or critical
levels. Every generated alert includes its score, rule IDs, explanation,
confidence, coverage, evidence references, correlation strengths, event
count, repeat count, and data limitations. Findings of the same rule are
aggregated into one deterministic alert per session; the repeat count records
the number of contributing windows. This deduplicates within one analysis, not
across separate reports or runs.

Confidence is distinct from risk: it describes the strength of the cited
evidence. Overall confidence is unknown when there are no behavior alerts,
and otherwise reflects the least confident generated alert. Coverage is also
separate: unsupported process inventory is `not_collected`, snapshot-only
inventory is `limited`, missing source status is `unknown`, and incomplete
logs, reported losses, late-event rejection, or bounded-output truncation
degrade coverage. Missing events never reduce the risk score or prove
inactivity. Since the process inventory is a startup snapshot and FIM events
contain no PID, process-to-file attribution is not available.

Correlation strengths are deliberately constrained. A `direct` correlation
is produced only when the source alert record contains an explicit validated
reference to an earlier source record. A `temporal` correlation means only
that two observations fall within a configured time window. A `contextual`
correlation means only that they share a recorded path, hash, or process
attribute within the same session. None of these alone claims that a process
created or changed a file. PID reuse cannot be resolved from the current
snapshot because process-start timestamps are not recorded; PID-only identity
is therefore not used to link activity.

The default analyzer and pipeline limits are:

| Limit | Default | Configurable maximum |
| --- | ---: | ---: |
| Input events per session | 10,000 | 10,000 |
| Baseline windows retained | 64 | 1,024 (and at least the warm-up count) |
| Warm-up active windows | 8 | 128 |
| Unique paths per window | 1,024 | No more than the configured event limit |
| UTF-8 bytes in retained path keys | 16 MiB | 64 MiB |
| UTF-8 bytes per path | 32 KiB | 64 KiB |
| Evidence references per evidence list | 32 | 32 |
| Event-time window | 60 seconds | 24 hours |
| Allowed event lateness | 5 seconds | No more than the configured window |
| Correlations per session | 10,000 | 10,000 |
| Retained correlation context-key bytes | 16 MiB | 16 MiB |
| Records per input log | 100,000 | 100,000 |
| Input logs per run | 64 | 64 |
| Combined input logs | 512 MiB | 512 MiB |
| Serialized intelligence report | 16 MiB | 16 MiB |

These are count and path-key payload limits, not a total-process-memory byte
budget. The retained-path byte limit counts the UTF-8 payload of each unique
path key stored in the per-window maps. It does not include allocator capacity,
map nodes, path counters and their event references, other evidence samples,
input events, or result buffers. Unique-path and event-count limits bound
several of those structures, but do not provide an exact total-memory ceiling.
Late events beyond the configured allowance are excluded and degrade analysis
coverage. The baseline is discarded after each analysis call. Process
snapshots are not used to attribute file changes; timestamps and repeated
paths do not establish which process changed a file. The analyzer stores no
file contents, credentials, or command lines and adds no telemetry source.
Correlations are scoped to one session. The legacy event-log reader validates
source references before the Intelligence pipeline uses them; older records
are not assumed to contain fields they did not record.

## Local event log, status, and reports

`detect` can additionally write a local JSON Lines event log when given an
explicit, new file path:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- detect --watch-dir C:\Data --event-log C:\AgentLogs\session-001.jsonl
```

New logs use schema version 2 and contain sequenced source events, alerts,
source-health statuses, and a session-end marker. Alert records reference the
corresponding source-event sequence. The log records file metadata and hashes,
not file contents or process command lines. Process details are limited to
the inventory fields already exposed by Phase 1. No log path is selected
implicitly: the parent directory must exist and the target must not already
exist. Each run creates a new file; logs are not appended, overwritten,
rotated, or deleted automatically. On Unix the file is created with mode
`0600`; on Windows it inherits the selected directory's ACL.

The reader remains compatible with Phase 4 schema-version-1 logs. Schema v2
status records attach an explicit saturation boolean to each recorded FIM
counter; a saturated value is a lower bound, not an exact count. Schema v1
has no saturation marker, so its `u64::MAX` counter is conservatively treated
as saturated; other recorded values remain exact as written.

The hard limit is 256 MiB per log and 1 MiB per record. If the limit is reached
or a write fails, `detect` emits an `event_log: degraded` status to standard
output and exits nonzero; monitoring stops. No events are silently discarded
to continue the run. The missing successful session-end marker causes later
reports to treat the session as incomplete.

Read one or more logs without changing them:

```powershell
cargo run --manifest-path windows_agent/Cargo.toml -- status --event-log C:\AgentLogs\session-001.jsonl
cargo run --manifest-path windows_agent/Cargo.toml -- report --event-log C:\AgentLogs\session-001.jsonl --output C:\AgentLogs\report-001.json
cargo run --manifest-path windows_agent/Cargo.toml -- report --event-log C:\AgentLogs\session-001.jsonl --intelligence
```

`status` prints the last recorded agent coverage and exits nonzero for degraded
or incomplete coverage. `report` emits a versioned JSON summary to standard
output, or creates a new `--output` file without overwriting an existing file.
Use `--help` or `-h` for general help; `report --help` and
`intelligence --help` show command-specific options. Add `--intelligence` to
`report` to produce a versioned wrapper containing the security summary under
`report` and the separate Intelligence report under `intelligence`.
The security summary, wrapper, `status` JSON, Intelligence report, and alerts
use schema version 3 for the tagged counter representation and explicit loss
assessments. Phase 4 event-log inputs remain schema version 1 and
backward-readable; no legacy record is rewritten or assumed to contain
unavailable fields.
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

Detection, FIM, reports, and intelligence analysis are read-only and local.
They do not delete, modify, quarantine, block, or terminate anything; they do
not change Windows settings or disable/replace Windows Defender or Windows
Firewall. No data is sent over the network. The default process inventory is
still a single snapshot, not continuous process monitoring. Phase 4 provides
evidence and review records only; it does not execute response actions.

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

The crate requires Rust 1.95 or newer. This minimum is required by the
`AtomicU64::try_update` API used by FIM and covers the standard-library APIs
and locked dependencies used by the crate.

Run the portable unit tests and build on Linux/Codespaces or Windows:

```text
cargo test --manifest-path windows_agent/Cargo.toml
cargo build --manifest-path windows_agent/Cargo.toml
```

On Windows, also run the Windows-only process inventory test. The Windows API
dependency remains target-specific; the FIM notification and hashing
dependencies support both Windows and Linux/Codespaces.
