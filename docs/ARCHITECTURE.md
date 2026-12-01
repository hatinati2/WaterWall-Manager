# Architecture

## Per-server deployment

Every server that runs WaterWall hosts its own installation:
- FastAPI control plane and React UI.
- Restricted local Agent that manages only approved WaterWall service units and manager-owned config files.
- Local SQLite state and private secret storage.
- The existing WaterWall binary/config tree, discovered rather than assumed.

Each installation remains usable when remote peers are offline. Paired Agents coordinate two-sided or multi-hop tunnel deployment.

## Components

Browser -> HTTP panel + secret URL path -> FastAPI -> local typed Agent API -> WaterWall runtime/systemd.
The local Agent communicates with remote Agents through a separate authenticated encrypted channel. Agent credentials are not derived from the web-admin session or secret URL path.

## Current implementation boundary

The current Manager backend still performs its existing bounded, read-only local host and WaterWall inspections directly; a separate Agent daemon and remote transport are not shipped yet. The initial typed Agent request contract is implemented in [Agent protocol v1](AGENT-PROTOCOL.md). It is schema/parser scaffolding only: there is no Agent listener, pairing flow, peer registry, TLS/mTLS transport, replay store or remote command dispatcher. Do not expose this parser as a network endpoint before those controls exist.

## Target backend modules

- api: authenticated routes and typed request/response models.
- auth: one administrator, Argon2id password hash, TOTP, sessions, CSRF/origin validation and throttling.
- catalog: versioned node metadata, settings schemas and compatibility constraints.
- builder: config-file graph validation, stream/datagram/packet type checking, config compiler, JSON editor and visual node builder.
- runtime: binary discovery, version/capability probe, config validation, systemd lifecycle and health checks.
- agents: enrollment, unique peer identity, encrypted RPC and command authorization.
- tunnels/servers: local and peer inventory, tunnel lifecycle and deployment state.
- monitoring: process/resource/traffic metrics only where actually exposed.
- backups/audit: snapshots, diffs, rollback and redacted administrator action history.

## Node catalog/versioning

The official WaterWall documentation publishes a broad configurable-node inventory. This repo snapshots it in catalog/waterwall-nodes.json. The inventory is not a substitute for complete settings schemas.

Each schema must record exact setting names, JSON types, defaults, required/conditional fields, bounds, accepted data model (stream/datagram/packet/control), placement constraints, client/server pair, documentation URL and WaterWall version/build verified. Custom WaterWall builds may disable node types, so the installed binary must be probed before deployment.

Unknown JSON keys are preserved only in Expert JSON mode; the UI must never silently discard fields. A catalog entry does not imply runtime support.

## Config graph validation

The current non-mutating graph validator follows the published `nodes[]` config shape. It checks unique names, references from `next`, Router rule targets, documented chain-head/terminal placement, disconnected middle nodes and directed cycles. It applies extracted per-node schemas where available; the other catalogued nodes receive graph-level checks and an explicit schema-coverage warning. Legacy/custom node placements are not rejected solely because their field schema is unavailable.

Passing this manager-side check is not a WaterWall runtime validation. The exact installed binary/build must still be probed and asked to validate the staged config before deployment.

## Safe configuration deployment

1. Build an immutable plan for every target host.
2. Check host identity, binary version, node capabilities, paths, permissions and port conflicts.
3. Stage new config files in a private directory.
4. Validate JSON schema and graph semantics.
5. Invoke only a validation/check command confirmed for that exact WaterWall build; never assume a CLI flag exists.
6. Back up manager-owned files and atomically replace only those files.
7. Restart the exact configured systemd unit.
8. Check process state, listener availability and end-to-end health probe.
9. Mark success only when required checks pass.
10. On failure, restore prior files and service state and report rollback outcome.

Multi-host deployment uses prepare, commit and verify phases. Partial failures must remain visible and recoverable.

## HTTP panel access

Default port is 18765 and is configurable. The listener/firewall must permit both public and VPN access as requested. Generate a random 256-bit secret path on first setup; do not put it in query strings, analytics, external asset URLs or referrers. Redact it from logs. Incorrect paths return 404; rotation invalidates old paths and sessions.

HTTP cookies cannot rely on the Secure attribute while the panel is served over HTTP. Use HttpOnly, SameSite=Strict, short session lifetimes, CSRF protection, strict Origin/Host checks and TOTP. These controls do not encrypt HTTP traffic.


## Runtime discovery and validation boundary

The local runtime probe checks only a configured absolute `WATERWALL_BINARY` path
or a small fixed list of conventional install locations. It resolves the path,
checks file type, execute permission, ownership and writable bits, then invokes
the canonical executable with `--version` only. No shell is used and no path or
command is accepted from the HTTP request.

A successful version response confirms the executable identity/version string,
not node availability or configuration compatibility. The current official CLI
documents version and config-input launch options but no validation-only mode.
A normal config launch continues into runtime setup, node graph construction,
node startup and socket manager startup; on Linux it may also attempt host TCP,
BBR and splice tuning. The Manager therefore runs startup checks only through
bubblewrap with fresh user, PID, mount and network namespaces, dropped
capabilities, read-only system/config mounts, a private temporary log filesystem
and host sysctls mounted read-only. If bubblewrap or namespace creation is not
available, the check is refused rather than falling back to an unsandboxed run.
A passed result verifies the config reached the node-start/socket-startup window;
it does not verify connectivity to peers, external bind addresses, firewall or
host port availability. Each config process is stopped and its staged files are
deleted after the check.
