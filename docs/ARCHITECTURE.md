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

The repository now includes a restricted two-host deployment control plane in addition to the inbound read-only transport. Remote enrollment, certificate trust distribution, autonomous Agent daemon/heartbeat and automatic CA backup/rotation remain explicit operator tasks; installing or upgrading the Manager does not remotely enroll a host, start the Agent listener, or alter peer firewall rules.

## Components and intended responsibilities

- **Local Manager API:** administrator authentication, local inventory, validation, audit and orchestration of explicitly authorized local actions.
- **Local WaterWall runtime:** the actual WaterWall executable, configs and systemd service on that same host.
- **Peer Agent:** a restricted process on a participating host that authenticates to its paired Manager and exposes only versioned allowlisted operations. It must not expose arbitrary shell execution or caller-selected filesystem paths.
- **Peer registry:** host identity, public-key fingerprint, approval and revocation state, owned by each Manager.
- **Tunnel orchestration:** one local and one fixed-profile remote Manager coordinate Prepare, Commit, Verify, ordered activation, TCP health checks and compensating Rollback for the exact two Manager-owned endpoint candidates.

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

## Two-host tunnel deployment

The Tunnel Builder's 'Create and launch tunnel' workflow coordinates exactly two Managers. The initiating Manager prepares its locally owned endpoint and dispatches Prepare to one fixed outbound peer profile assigned the opposite local role. Both peers validate the same topology digest and exact Core version before the coordinator proceeds.

The Commit/activation barrier is:
1. Commit both staged candidates while each dedicated Manager Core service is stopped; persist the previous Manager-owned generation and a one-time-token-bound commit tombstone.
2. Verify each candidate's Manager ownership marker, generation UUID, config/nodes hashes and stopped service state.
3. Activate the server-role Manager first, then the client-role Manager, using only each peer's fixed waterwall-manager-core.service unit.
4. Health-check both services, their exact configured Manager-owned TCP listeners and their TCP targets. This probe confirms TCP reachability only; it does not send an application payload or prove application-level protocol success.

Any failure after Commit begins triggers compensating rollback for both exact candidates in reverse activation order. Rollback stops only the dedicated Manager-owned Core service, restores only the previous verified Manager config generation (or removes the first newly committed Manager config), and leaves it stopped. If a peer is unavailable, the coordinator reports rollback_required and retains its exact encrypted capability for a retry. This is a two-phase commit with compensating activation/rollback, not a mathematical distributed atomic transaction: a network partition can prevent immediate rollback confirmation on the unreachable host and is surfaced rather than hidden.

Each peer's operation must be authorized for the exact local endpoint role and bound to the deployment UUID, candidate UUID and one-time Prepare token. No shell, arbitrary paths, resource enumeration, other services, manual tunnels, or firewall changes are part of the workflow. The initiating Manager selects an already provisioned fixed outbound profile; the web UI cannot enter or override the remote host, port, TLS hostname, identities or certificate paths.


The current two-host workflow supports the TCP-forward and TCP+AEAD topology blueprints. Each peer independently checks its Manager-owned build identity, source/schema/graph/pair contracts and selected listener ports. Before activation, the root helper requires an exact audited build-capability profile covering every node in that peer's graph. The workflow does not claim general support for every documented node or application-layer protocol. Separate non-production operational acceptance against the exact supported WaterWall build remains a release prerequisite; it must not use runtime sandboxing or disposable Core startup.

## Node catalog and versioning

The official WaterWall documentation publishes a broad configurable-node inventory. This repo snapshots it in `catalog/waterwall-nodes.json`. The inventory is not a substitute for complete settings schemas.

Each schema must record exact setting names, JSON types, defaults, required/conditional fields, bounds, accepted data model (stream/datagram/packet/control), placement constraints, client/server pair, documentation URL and WaterWall version/build verified. Custom WaterWall builds may disable node types, so the selected Manager's exact installed build identity must match a source-audited capability profile before activation.

A catalog entry does not imply runtime support. Unknown JSON keys are preserved only in Expert JSON mode; the UI must never silently discard fields.

## Config graph validation

The current non-mutating graph validator follows the published `nodes[]` config shape. It checks unique names, references from `next`, Router rule targets, documented chain-head/terminal placement, disconnected middle nodes and directed cycles. It applies extracted per-node schemas where available; the other catalogued nodes receive graph-level checks and an explicit schema-coverage warning. Legacy/custom node placements are not rejected solely because their field schema is unavailable.

Passing this manager-side check is not proof that the installed Core supports every node in the graph. The Manager binds the root-owned installed binary to its exact release identity and requires a matching audited node-capability profile before activation. A missing or incomplete profile remains unknown and blocks activation. The frozen runtime sandbox is not invoked.

## Manager-owned Core lifecycle and runtime boundary

A Manager instance may inspect and manage only a Core binary and service
registered by that same Manager. The public runtime-probe, service-discovery,
service-config, service-metrics, port-observation and Agent dispatch paths are
scoped to the root-verified Manager ownership marker and the fixed
waterwall-manager-core.service unit. They do not enumerate host WaterWall
units or probe conventional binary paths.

The optional Core lifecycle feature installs official amd64/arm64 release
assets into /opt/waterwall-manager-core, verifies the GitHub-published
SHA-256 digest and ELF architecture, creates a dedicated unit, and provides
bounded status/log/action APIs. Existing WaterWall binaries, services, ports
and configs are intentionally invisible to those APIs and are never adopted.
Start and Restart require a config generated by this Manager and whose exact
content hash is registered in the root ownership marker. The Core service is
not started during installation and no firewall rules are changed.

The historical Bubblewrap startup-window validator is disabled and
preserved only in the [deferred archive](../archive/deferred-runtime-validation/README.md).
The legacy API returns HTTP 410 without launching a Core process, namespace or
sandbox. Current development uses source inspection, official schema/graph/pair
validation and exact-build capability profiles. Later operational acceptance
is a separate non-production release gate and must not revive the frozen
runtime-validation direction. See [Core lifecycle](CORE-LIFECYCLE.md).

## HTTP panel access

The panel's HTTP access is separate from the peer channel. HTTP-only browser access does not encrypt credentials or session traffic; use a trusted VPN or a TLS-terminating reverse proxy and restrict network access. The panel's secret URL path is sensitive and must not be logged, placed in referrers or shared publicly. Peer traffic must always use authenticated TLS 1.3 and must never fall back to plaintext.
