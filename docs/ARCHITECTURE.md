# Architecture

## Per-server Manager deployment

Every server intended to run one side of a WaterWall tunnel must have its own full WaterWall Manager installation. A Manager is not a central-only dashboard and is not a substitute for the WaterWall runtime.

Each host is independently manageable and contains:
- its own authenticated Manager web panel and FastAPI control plane;
- its own private Manager state, administrator credentials, audit records and backup store;
- its own local WaterWall binary and configuration tree (installed or discovered separately);
- its own local WaterWall service units and runtime state;
- an optional Agent identity used for authenticated coordination with other Manager installations.

A server can continue operating its local Manager and WaterWall services if another peer is offline. No peer may implicitly administer another host's local files or systemd units. Any future cross-host tunnel operation must explicitly identify and authorize every participating host.

## Roles and topology

The Manager on each host is the local authority for that host. For a tunnel spanning two or more hosts, each participating host has its own Manager installation and local runtime. The peer/Agent channel is a narrowly scoped coordination and inspection channel; it does not turn one host's Manager into an unrestricted remote root shell.

Browser -> that host's secret-path panel -> local FastAPI control plane -> local runtime inspection / future restricted local executor.

Manager-to-peer communication, when enabled, uses a separate authenticated TLS 1.3 mutual-authentication channel. Browser sessions, admin passwords, CSRF tokens and secret panel paths are never used as peer credentials. Agent private keys remain on the host that generated them.

## Current implementation boundary

The repository has implemented the local Manager panel, single-admin authentication, read-only local host and WaterWall inspection, config graph/catalog tooling, Manager-only backups, and foundational Agent identity/pairing primitives:
- Manager-local UUID and persistent SQLite peer registry;
- short-lived, single-use pairing invitation issuance and local proof-of-possession verification;
- explicit pending-peer approval and revocation;
- Ed25519 CA/certificate and TLS 1.3 mutual-authentication context builders;
- strict certificate-to-approved-peer binding and persistent request-ID replay protection;
- a typed, bounded, read-only Agent protocol parser and local dispatcher that maps authenticated requests to existing inspectors, verifies unit names against local discovery, and caps response size;
- an optional standalone inbound TLS 1.3 mTLS listener that checks approved peer identity, enforces replay protection, dispatches one length-prefixed request per connection, and applies connection/response limits. It is started only through the explicit Agent server CLI; it is not started by panel installation or upgrade.

These are security and inbound read-only transport foundations, not a working multi-host control plane. There is not yet a remote enrollment endpoint, Agent outbound connector/daemon, automated trust/certificate distribution, or complete peer connection lifecycle. The current Manager continues to perform its bounded read-only local inspections directly. No host is remotely enrolled or connected by installing or upgrading the current Manager.

## Components and intended responsibilities

- **Local Manager API:** administrator authentication, local inventory, validation, audit and orchestration of explicitly authorized local actions.
- **Local WaterWall runtime:** the actual WaterWall executable, configs and systemd service on that same host.
- **Peer Agent:** a restricted process on a participating host that authenticates to its paired Manager and exposes only versioned allowlisted operations. It must not expose arbitrary shell execution or caller-selected filesystem paths.
- **Peer registry:** host identity, public-key fingerprint, approval and revocation state, owned by each Manager.
- **Tunnel orchestration:** future prepare/commit/verify coordination across the exact selected hosts, with visible partial-failure and rollback state.

## Agent protocol and safety boundary

The initial protocol is defined in [Agent protocol v1](AGENT-PROTOCOL.md), and its optional inbound listener is documented in [Agent mTLS listener](AGENT-LISTENER.md). It permits only bounded read-only operations such as liveness, host metrics, WaterWall binary probe, service discovery, redacted config inspection, service metrics and port observations.

No v1 request can install software, write configuration, change a firewall, start/stop/restart a service or execute a command. Do not add a generic `exec`, `run_command` or caller-selected path operation.

Before enabling a peer for production use or shipping the outbound Agent daemon, implementation must include:
1. one-time enrollment bound to the intended Manager and explicit administrator approval;
2. TLS 1.3 mutual authentication with hostname/identity verification and no plaintext downgrade;
3. private-key storage local to each host and revocation enforcement;
4. strict protocol parsing, per-Agent authorization, request expiry and durable replay protection;
5. bounded connections, message/response sizes, timeouts, audit events and graceful shutdown;
6. live integration tests for valid, unapproved, revoked, expired and replayed peers.

## Future multi-host tunnel deployment

Cross-host deployment must be a separate, explicitly authorized workflow:
1. Build an immutable plan for every selected host and identify each host by its enrolled cryptographic identity.
2. Check local binary version, node capabilities, paths, permissions and port conflicts independently on every host.
3. Stage candidate configuration in a private host-local directory.
4. Validate JSON schema and graph semantics, then use only a runtime validation mode verified for that exact WaterWall build.
5. Back up only Manager-owned files and atomically replace only the intended managed files.
6. Apply service changes only to the exact approved WaterWall unit on that host.
7. Verify process state, listeners and end-to-end tunnel health.
8. Report each host's prepare, commit and verify result; never hide partial success.
9. On failure, execute the predeclared rollback for affected hosts and report rollback outcome.

No cross-host write/deployment or service lifecycle action is currently enabled.

## Node catalog and versioning

The official WaterWall documentation publishes a broad configurable-node inventory. This repo snapshots it in `catalog/waterwall-nodes.json`. The inventory is not a substitute for complete settings schemas.

Each schema must record exact setting names, JSON types, defaults, required/conditional fields, bounds, accepted data model (stream/datagram/packet/control), placement constraints, client/server pair, documentation URL and WaterWall version/build verified. Custom WaterWall builds may disable node types, so the installed binary must be probed before deployment.

A catalog entry does not imply runtime support. Unknown JSON keys are preserved only in Expert JSON mode; the UI must never silently discard fields.

## Config graph validation

The current non-mutating graph validator follows the published `nodes[]` config shape. It checks unique names, references from `next`, Router rule targets, documented chain-head/terminal placement, disconnected middle nodes and directed cycles. It applies extracted per-node schemas where available; the other catalogued nodes receive graph-level checks and an explicit schema-coverage warning. Legacy/custom node placements are not rejected solely because their field schema is unavailable.

Passing this manager-side check is not a WaterWall runtime validation. The exact installed binary/build must still be probed and asked to validate the staged config before deployment.

## Runtime discovery and validation boundary

The local runtime probe checks only a configured absolute `WATERWALL_BINARY` path or a small fixed list of conventional install locations. It resolves the path, checks file type, execute permission, ownership and writable bits, then invokes the canonical executable with `--version` only. No shell is used and no path or command is accepted from the HTTP request.

A successful version response confirms the executable identity/version string, not node availability or configuration compatibility. The current official CLI documents version and config-input launch options but no validation-only mode. A normal config launch continues into runtime setup, node graph construction, node startup and socket manager startup; on Linux it may also attempt host TCP, BBR and splice tuning. The Manager therefore runs startup checks only through bubblewrap with fresh user, PID, mount and network namespaces, dropped capabilities, read-only system/config mounts, a private temporary log filesystem and host sysctls mounted read-only. If bubblewrap or namespace creation is not available, the check is refused rather than falling back to an unsandboxed run.

A passed result verifies the config reached the node-start/socket-startup window; it does not verify connectivity to peers, external bind addresses, firewall or host port availability. Each config process is stopped and its staged files are deleted after the check.

## HTTP panel access

The panel's HTTP access is separate from the peer channel. HTTP-only browser access does not encrypt credentials or session traffic; use a trusted VPN or a TLS-terminating reverse proxy and restrict network access. The panel's secret URL path is sensitive and must not be logged, placed in referrers or shared publicly. Peer traffic must always use authenticated TLS 1.3 and must never fall back to plaintext.
