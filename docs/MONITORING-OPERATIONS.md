# Monitoring and runtime resource snapshots

## What the panel displays

The authenticated **Monitoring & Logs** page combines the administrator audit log with a read-only resource snapshot.

While the page is open, a refresh is performed on entry, on demand, and every 15 seconds:

- Host metrics: logical CPU count, 1/5/15 minute load averages, host uptime and host memory usage from bounded Linux procfs reads.
- Manager process metrics: resident memory, virtual memory, thread count and open file descriptors.
- Manager-owned WaterWall Core cgroup metrics: cumulative CPU time, quota (when configured), current/peak memory, cgroup task count and memory counters.
- Verified WaterWall Core MainPID metrics: cumulative CPU time, RSS, thread count and cumulative process I/O.
- Best-effort established TCP connection counts grouped by the configured TCP Listener local ports.
- Read-only systemd metadata: current service state, restart policy and most recent reported exit result/status.

## Trust and scope

The host snapshot reads fixed procfs files and the Manager process's own cgroup. Core-specific metrics are queried only after the backend verifies the fixed `waterwall-manager-core.service` ownership contract and its systemd metadata.

The cgroup API accepts the service unit identifier, but the backend resolves the ControlGroup itself from fresh systemd metadata; a browser cannot provide a cgroup path. The process API similarly resolves MainPID from verified systemd metadata; it never accepts a browser-supplied PID and does not return the PID, command line, environment, executable path or raw process identity.

Only the Manager-owned Core is selected for configuration inspection. The listener observer reads the current network namespace's TCP/UDP socket tables and compares local port numbers with that Core's configured listener ports; it does not enumerate processes or attribute sockets to a process. Missing or denied procfs/cgroup data is reported as partial or unavailable rather than replaced with guesses.

The snapshot is read-only. It does not start, stop, restart or reconfigure a service, change a port or firewall, read WaterWall credentials or write files.

## How to interpret the values

Host load and memory include workloads outside WaterWall. Core cgroup measurements describe the service cgroup and descendants. MainPID measurements describe only the verified systemd main process.

CPU time and I/O byte counters are cumulative since the cgroup or process started. They are **not** per-second throughput, network traffic or CPU utilization percentages. Established TCP counts are a separate best-effort snapshot: rows are grouped only by local port across the current network namespace, may include sockets not owned by WaterWall, and are not an application health signal. A partial IPv4/IPv6 table read is shown as partial rather than as an exact count. Load average is also not a CPU percentage. The 15-second polling interval does not currently store a persistent time series or calculate throughput rates between samples.

The service's latest systemd exit result and restart policy are point-in-time metadata, not a restart-history timeline.

## API sources

- `GET /api/runtime/host-metrics` — host and Manager-process snapshot.
- `GET /api/runtime/services` — discovery of this Manager's owned Core service only.
- `GET /api/runtime/services/metrics?unit=...` — cgroup-v2 metrics for a freshly discovered owned unit.
- `GET /api/runtime/services/process-metrics?unit=...` — counters for the verified systemd MainPID.
- `GET /api/runtime/services/ports?unit=...` — configured TCP/UDP listener port observation and best-effort established TCP counts.
- `GET /api/audit?limit=100` — bounded administrator audit events.

The endpoints remain behind the normal authenticated panel and CSRF/session security middleware.
