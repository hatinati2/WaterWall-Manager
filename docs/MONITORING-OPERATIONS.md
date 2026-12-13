# Monitoring and runtime resource snapshots

## What the panel displays

The authenticated **Monitoring & Logs** page combines the administrator audit log with read-only host/Core resource observations and a private, bounded history of network-interface byte counters.

While the page is open, a refresh is performed on entry, on demand, and every 15 seconds:

- Host metrics: logical CPU count, 1/5/15 minute load averages, host uptime and host memory usage from bounded Linux procfs reads.
- Manager process metrics: resident memory, virtual memory, thread count and open file descriptors.
- Manager-owned WaterWall Core cgroup metrics: cumulative CPU time, quota (when configured), current/peak memory, cgroup task count and memory counters.
- Verified WaterWall Core MainPID metrics: cumulative CPU time, RSS, thread count and cumulative process I/O.
- Best-effort established TCP connection counts grouped by the configured TCP Listener local ports.
- Per-interface receive/transmit byte rates derived from consecutive samples, plus recent persisted counter history.
- Read-only systemd metadata: current service state, restart policy and most recent reported exit result/status.

## Trust and scope

The host snapshot reads fixed procfs files and the Manager process's own cgroup. Core-specific metrics are queried only after the backend verifies the fixed `waterwall-manager-core.service` ownership contract and its systemd metadata.

The cgroup API accepts the service unit identifier, but the backend resolves the ControlGroup itself from fresh systemd metadata; a browser cannot provide a cgroup path. The process API similarly resolves MainPID from verified systemd metadata; it never accepts a browser-supplied PID and does not return the PID, command line, environment, executable path or raw process identity.

Only the Manager-owned Core is selected for configuration inspection. The listener observer reads the current network namespace's TCP/UDP socket tables and compares local port numbers with that Core's configured listener ports; it does not enumerate processes or attribute sockets to a process. Network throughput sampling reads only `/proc/net/dev` in the network namespace visible to the Manager process. It may be a container namespace rather than the physical host namespace. Missing or denied procfs/cgroup data is reported as partial or unavailable rather than replaced with guesses.

Network sampling persists only validated interface labels and RX/TX byte counters in `network-metrics.sqlite3` inside the Manager's private state directory (file mode 0600). History is capped at 4096 samples and pruned after 24 hours; one response includes at most 60 recent samples by default. IP addresses, socket peers, packet contents, PIDs, process command lines and credentials are not read or stored.

Sampling does write this bounded Manager-local history database, but it does not change host network settings. No endpoint here starts, stops, restarts or reconfigures a WaterWall service, changes ports/firewall rules, or reads WaterWall credentials.

## How to interpret the values

Host load and memory include workloads outside WaterWall. Core cgroup measurements describe the service cgroup and descendants. MainPID measurements describe only the verified systemd main process.

CPU time and process/cgroup I/O byte counters are cumulative since the cgroup or process started. They are **not** per-second network throughput or CPU utilization percentages. Network RX/TX rates are calculated from the difference between two persisted `/proc/net/dev` samples and divided by their elapsed time. The first sample has no rate; counter decreases are treated as resets, and gaps longer than five minutes are marked stale. A Manager restart does not discard the history; rates can continue across it when the previous sample is recent and counters remain monotonic. The history is sampled every 15 seconds only while the Monitoring & Logs page is open. It is bounded to 4096 samples and a 24-hour age limit.

Network interface counters include all traffic visible on that interface, including other programs sharing it. They are not WaterWall Core-specific throughput and do not prove physical-host visibility when the Manager runs in a separate network namespace. The UI shows recent per-interface rates only when two valid consecutive samples exist. Established TCP counts are a separate best-effort snapshot: rows are grouped only by local port across the current network namespace, may include sockets not owned by WaterWall, and are not an application health signal. A partial IPv4/IPv6 table read is shown as partial rather than as an exact count. Load average is also not a CPU percentage.

The service's latest systemd exit result and restart policy are point-in-time metadata, not a restart-history timeline.


## Persistent operations history and read-only alerts

The same page also records a second, bounded Manager-local history in
operations-metrics.sqlite3 (file mode 0600). It stores only numeric host
metrics, Manager-owned Core cgroup counters, the fixed Core service state and
the systemd NRestarts counter. It does not store configs, credentials,
addresses, process identifiers, command lines or raw logs.

Sampling is requested by the authenticated page on entry, manual refresh and
the existing 15-second while-open refresh. There is no background sampler or
system service. History contains at most 8192 samples for seven days and
at most 2000 event records for 90 days. An API response is limited to 120
samples.

Core CPU usage in logical cores is derived only from two consecutive
Manager-owned Core cgroup usage_usec counters. One fully used CPU core is
1.0. Quota percentage is calculated only when a valid positive cgroup CPU
quota exists. A gap longer than five minutes, a counter decrease or a missing
sample produces no derived rate; gaps are never interpolated. Host uptime and
memory are host-visible values and include workloads outside WaterWall.

Restart history is observational rather than an independent service monitor.
The fixed Manager-owned Core unit's allowlisted systemd NRestarts property
is sampled. An increase between samples produces an observed-restart event;
a decrease is recorded as a counter reset, not counted as a restart. Events
cannot reconstruct restarts that occurred between missed samples, while the
Monitoring page was closed.

The current alert rules are read-only:
- Critical: waterwall-manager-core.service is in failed state.
- Warning: the Manager-owned Core is not active (including inactive).
- Warning: sampled host memory usage is at least 90%.
- Warning: sampled Manager-owned Core cgroup memory usage is at least 90%.

Alerts are updated only when an operations sample is recorded. They do not
restart, stop, reconfigure or otherwise control any service.

## Manager-owned configuration history and diffs

GET /api/core/tunnels includes an optional history field when the
Manager-owned generation snapshots are present and verify successfully. It
contains the currently registered generation and up to eight retained prior
generations. Each entry contains generation ID, mode, timestamp, tunnel IDs,
names, endpoint roles, node counts and aggregate counts. Diffs report counts
of tunnels added, removed or changed relative to the next older generation.

The root helper verifies the owner-bound snapshot descriptor and the exact
hashes of the snapshot files before deriving history. Hashes are used
internally for comparison and are never returned. Full graph JSON, settings,
credentials, keys, filesystem paths and file hashes are not included in the
history response. Missing, malformed or unverifiable history fails closed
rather than inventing a diff. The view is generation-based, not a continuous
file watcher; only Manager-controlled generation changes are represented.

## Sanitized diagnostic bundle

The authenticated endpoint GET /api/diagnostics/bundle downloads
waterwall-manager-diagnostics.zip. It contains only diagnostic.json and a
README describing scope and limitations. The JSON is produced from explicit
allowlists and is capped at 512 KiB.

The bundle may include bounded numeric host/Manager/Core counters, selected
systemd status fields, capability status, generation counts/diff counts,
read-only alert/event codes and aggregate administrator login-event counts.
It excludes configuration JSON, credentials, private keys, transfer codes,
raw logs, raw IP addresses, socket peers, PIDs, command lines, environment
variables, private filesystem paths, generation file hashes and arbitrary
service descriptions. It is not a full system inventory or a raw support
archive. Review its contents before sharing it outside the administrator's
trusted support boundary.

The diagnostic output does not prove tunnel reachability, application health,
actual traffic, failover, throughput, staging acceptance or production
readiness.

## Additional API sources

- POST /api/runtime/operations/sample?history_limit=60 — record one
  sanitized operations sample and refresh read-only alerts; limit 1–120.
- GET /api/runtime/operations/history?limit=60 — bounded recent operations
  samples, observed state/restart/uptime events and active alerts.
- GET /api/diagnostics/bundle — download the bounded sanitized diagnostic ZIP.
- GET /api/core/tunnels — includes optional verified Manager-owned
  generation metadata and tunnel-level diff counts.

Operations sampling is performed only while the authenticated Monitoring &
Logs page requests it. All API routes remain behind the normal authenticated
panel session; POST routes also require the panel's CSRF token.

## API sources

- `GET /api/runtime/host-metrics` — host and Manager-process snapshot.
- `GET /api/runtime/services` — discovery of this Manager's owned Core service only.
- `GET /api/runtime/services/metrics?unit=...` — cgroup-v2 metrics for a freshly discovered owned unit.
- `GET /api/runtime/services/process-metrics?unit=...` — counters for the verified systemd MainPID.
- `GET /api/runtime/services/ports?unit=...` — configured TCP/UDP listener port observation and best-effort established TCP counts.
- `POST /api/runtime/network-metrics/sample?history_limit=60` — record one bounded interface-counter sample and return current rates plus recent history. `history_limit` is limited to 1–120.
- `GET /api/audit?limit=100` — bounded administrator audit events.

All endpoints remain behind the normal authenticated panel session. The network sampling POST also requires the panel's CSRF token.
