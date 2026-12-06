# Isolated WaterWall runtime validation

This feature runs each endpoint config as a short-lived startup check inside
Linux bubblewrap. It is not a deployment operation.

## Requirements

- Linux.
- A WaterWall Core binary installed and registered by this Manager. The root
  ownership helper must verify it at the fixed path
  `/opt/waterwall-manager-core/current`; conventional host paths and
  `WATERWALL_BINARY` overrides are not considered.
- bubblewrap installed at /usr/bin/bwrap or /bin/bwrap.
- Kernel/user-namespace support sufficient for bubblewrap's user, PID, mount
  and network namespaces. If the namespace smoke test fails, no WaterWall
  config is run and there is no unsandboxed fallback.

## What happens

The API receives two in-memory config objects, runs manager-side graph
validation first, stages them in a private temporary directory with mode 0700
and files mode 0600, and creates a minimal core.json for each one. Both graphs
are exercised with this Manager's one ownership-verified local WaterWall Core
binary; the paired remote Manager's installed Core build is not inspected by
this validator.
The generated core settings use one worker and disable splice, TCP tuning and
BBR attempts. The temporary root is removed after each test.

Before each config launch, the validator also runs two preflights using that
config's exact staged /work and synthetic /etc mounts: /usr/bin/true checks
Bubblewrap setup, then the ownership-verified WaterWall binary's documented
--version command checks executable loading inside the sandbox. Neither
preflight reads a tunnel graph or starts a listener. A failed preflight stops
before config execution and returns only an allowlisted diagnostic code, stage,
fixed message, and exit status; raw Bubblewrap or binary output is never
returned. This separates staged-filesystem setup failures from failures that
occur after WaterWall has successfully executed inside the same sandbox profile.

Bubblewrap creates fresh user, PID, mount, network, IPC and UTS namespaces,
drops capabilities, exposes only read-only standard program/library trees and
the single WaterWall executable, mounts the staged config read-only, and gives
the process temporary writable /tmp/log paths. Host /proc/sys is mounted
read-only. Host home directories, application configuration directories and
private key directories are not mounted. The network namespace has no host
interfaces or routes.

The validator runs the documented config-input launch form with verbose
logging enabled, but only inside the disposable sandbox. It waits for the
official startup marker "Core: starting workers" (emitted after the node
manager has started its configured graphs), then checks that WaterWall remains
alive through the observation window. The CLI does not expose a distinct
positive socket-manager readiness signal. The sandbox process is then stopped
and all temporary files are deleted.

Captured output is bounded and never returned. Instead, the API derives a
small allowlisted diagnostic code, a coarse startup stage and a fixed
human-readable explanation from the output. It does not return log lines,
paths, node names, settings, parser excerpts or credentials. The per-endpoint
exit code is included only when WaterWall exits naturally before startup;
validator-triggered termination does not appear as a process failure. The API
also returns version-bound node-type evidence: only sanitized `type` labels
from each submitted graph are listed, and an endpoint is marked as observed
only when its combined graph passes the startup window.

## Result meanings

- startup_window_passed: both endpoint processes reached the startup marker and
  survived the post-marker grace window in their isolated sandboxes.
- rejected: one or both exited before the startup marker, or exceeded
  the diagnostic output limit.
- inconclusive: startup did not reach the marker before the time limit,
  or the sandbox process could not be started reliably.
- sandbox_unavailable: bubblewrap or required namespaces are unavailable.
  WaterWall is not run outside the sandbox.
- graph_validation_failed: a graph failed Manager-side validation before
  any external process was started.

A passed result verifies parsing, graph construction, node-manager startup and
the initial socket-manager startup window for the detected WaterWall version.
It does not independently prove that each node type works in isolation, does
not establish exhaustive node or cipher support, and does not prove peer
reachability, DNS success, external address binding, firewall access, host
port availability, end-to-end data transfer, throughput or production readiness. Capabilities are dropped and /dev/net/tun is absent, so privileged listeners and TUN/device nodes are outside this validation profile. Because it runs without host networking, destination
connectors must not be interpreted as connection-tested.

## API

POST /api/runtime/validate-pair accepts a JSON object with client_config and
server_config objects. It does not accept a command, binary path, working
directory, timeout or host filesystem path. The service first verifies this Manager's root-owned Core ownership record
and then uses only `/opt/waterwall-manager-core/current/Waterwall`. It does
not search conventional paths, accept an environment override, or execute
binaries belonging to other WaterWall installations.

## Authentication and transport

The endpoint is protected by the same installer-generated secret path and
single-admin session middleware as the rest of the private API. A valid session
cookie and matching CSRF cookie/header are required for this POST request. The
login and authentication-status routes are the only public authentication
routes below the secret path.

The panel is HTTP-only. Use loopback access or a trusted VPN for this test;
HTTP does not encrypt the password, session cookie, endpoint configs or API
responses. Never expose the panel directly to an untrusted network.

## Staging acceptance

Use the separate staging procedure in
[STAGING-RUNTIME-ACCEPTANCE.md](STAGING-RUNTIME-ACCEPTANCE.md). Do not use a
production Manager instance or a live tunnel config for the first acceptance
run.
