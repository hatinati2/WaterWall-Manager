# Development roadmap

Items are planned unless implemented code and tests demonstrate otherwise. The initial scaffold is not a production panel.

## Phase 0 — foundation
- [x] Confirm repository access and document product constraints.
- [x] Add backend and frontend development scaffolds.
- [x] Snapshot the 96-entry public configurable-node inventory from WaterWall-Docs commit `1ce8d08171ffc73bb22db2988fb151a757b80e53` (All Nodes documentation version 157), preserving the deprecated-node marker.
- [x] Add CI workflow; backend tests, Ruff lint and frontend build passed on the first scaffold run.
- [x] Add CodeQL scanning for Python, JavaScript/TypeScript and GitHub Actions workflows on pull requests, pushes to `main`, and a weekly schedule.
- [x] Configure Dependabot weekly version-update pull requests for backend pip dependencies, frontend npm dependencies and GitHub Actions.
- [x] Verify that the Dependency Review workflow can access repository dependency data: it completed successfully for PR #224 (run `49175258211`) on 2026-12-14. Keep the exact UI states of Dependabot alerts and Dependabot security updates separately unverified until inspected. See [Repository security settings](REPOSITORY-SECURITY-SETUP.md).
- [x] Add a Dependency Review workflow for pull requests to `main`, failing on newly introduced moderate-or-higher vulnerabilities. Its initial live run failed on the Dependency Graph prerequisite; a subsequent run succeeded on PR #224 (run `49175258211`). The workflow is now operational for that run, but it is not yet a required status check.
- [ ] Verify the individual live states of Dependabot alerts and Dependabot security updates in repository Settings. The connected integration cannot read these controls; do not assume they are enabled based on the weekly version-update configuration or on the owner's report that security checkboxes were changed.
- [x] Configure and verify the repository Ruleset named `main` on 2026-12-14. The Ruleset is `active`, targets exactly `refs/heads/main`, has an empty bypass list, requires Pull Requests with zero mandatory human approvals, blocks deletions and force pushes, and permits merge, squash, and rebase methods. See [Repository security settings](REPOSITORY-SECURITY-SETUP.md).
- [x] Add global core.json settings reference and machine-readable inventory.
- [x] Add read-only backend APIs for node/core catalogs, summary, family filtering and node lookup.
- [x] Connect the frontend Node Catalog page to the backend API instead of a static JSON import.
- [x] Add non-mutating `core.json` validation for documented fields, ranges, enums and nested settings.
- [x] Add an expert `core.json` editor and validation report to the Core Settings page.

## Phase 1 — installation and admin security
- [x] Add an Ubuntu 24.04+ one-line installer with dependency checks and non-destructive preflight.
- [x] Add an interactive HTTP panel-port prompt; validate 1024-65535 and check IPv4/IPv6 bind availability.
- [x] Add installer helpers for one admin username and password (hidden input + confirmation).
- [x] Generate a random secret URL path and session key; write settings to a mode-0600 environment file.
- [x] Add backend single-admin login, path restriction, session cookie, CSRF checks and basic login throttling.
- [x] Persist failed-login throttling across Manager restarts and expose a bounded, privacy-preserving administrator login audit in Monitoring & Logs.
- [x] Add the frontend login page and serve built assets under the secret panel path.
- [x] Complete the top-level one-line installer and connect port/admin prompts to the panel service.
- [x] Add a dedicated unprivileged systemd service, frontend build/static serving, and local health check.
- [x] Add a UFW allow rule for only the selected panel TCP port when UFW is already active; never enable UFW or edit other ports.
- Public and VPN reachability plus firewall preview.
- [x] Origin/Host hardening, persistent rate limits and audit log.
- [x] Add the panel systemd unit. A restricted local Agent unit remains planned.
- [x] Create and verify a private, Manager-only state backup archive.
- [x] Add a root-only Manager state restore command with archive re-verification, SQLite integrity checks, owner/mode mapping, sibling staging and rollback across the Manager state and environment targets.
- [x] Add a root-only, backup-first Manager upgrade command with staged frontend build, fresh virtual environment, local health check and source/environment rollback.
- [x] Add a root-only Manager-only uninstall command with dry-run, explicit state retention/removal, verified pre-uninstall backup and service-account safeguards.

## Phase 2 — host/runtime management

- [x] Scope public WaterWall binary probing, service discovery, config
  inspection, service metrics and listener-port observation to the Core
  ownership marker of the local Manager. Broad host-wide discovery is not
  exposed through Manager APIs.
- [x] Install/update official WaterWall Core releases for amd64 and arm64 with
  GitHub-published SHA-256 verification, ZIP/ELF validation and side-by-side
  version storage.
- [x] Create the dedicated waterwall-manager-core.service unit and restricted
  root helper; expose Start/Stop/Restart controls, bounded status and
  secret-redacted journal logs in the panel.
- [x] Enforce exclusive tunnel ownership: never discover, adopt, change or
  stop WaterWall binaries, services, configs, ports or firewall rules that
  were not created and registered by this Manager.
- [deferred / dormant] Historical isolated networkless startup-window
  validation is retained only in the deferred archive. It is not imported by
  active API workflows, invoked during development or CI, and is not a feature
  prerequisite. Do not revive it without explicit project-owner approval.
- [deferred / dormant] Historical node-type observations from isolated startup
  markers are not treated as installed-build capability evidence.
- [x] Generate each local endpoint graph from the Manager Tunnel Builder,
  run source/schema/graph/pair validation plus read-only listener conflict
  checks, and register or stage only the explicitly selected local endpoint
  with hashes and provenance. Draft registration/preparation never starts
  Core or deploys to a remote host.
- [x] Add read-only TCP and UDP listener conflict diagnostics scoped to
  only the selected Manager-generated bind addresses/ports; compare only
  sockets of the same transport, fail closed when the relevant kernel tables
  or bind addresses cannot be verified, and recheck in the systemd guard.
- [x] Retain the immediately previous hash-verified Manager-owned config
  generation and provide stopped-service rollback/toggle; reject corrupt or
  unowned history and re-check ports before restoring.
- [deferred / dormant] No isolated-runtime acceptance procedure is part
  of the current roadmap. The preserved historical implementation and notes
  remain archived; a future alternative operational acceptance design would
  require separate explicit project-owner approval and must not revive the
  frozen runtime sandbox direction.

## Phase 3 — catalog and config engine\n- [x] Pin all 96 node schemas, the node inventory and Core Settings to explicit WaterWall / WaterWall-Docs commits; validate the manifest in CI and report upstream drift weekly or on manual dispatch. See [Catalog source provenance](CATALOG-PROVENANCE.md).
- Exact settings schemas for every public documented node.
- [x] JSON Schema meta-validation and cross-field tests for 96 extracted node schemas.
- [x] Add a schema workbench in Node Catalog with field metadata, example JSON and node validation for extracted nodes.
- [x] Extract SOCKS5, VLESS and Trojan client/server schemas with local/database authentication rules.
- [x] Extract HTTP and TLS client/server schemas, including HTTP/1.1 split mode, WebSocket, TLS versions, ALPN, ECH, fragmentation and record shaping.
- [x] Add pinned offline WireGuard and QUIC configuration examples from the official WaterWall source; validate node schemas, complete graphs, WireGuard static-peer pairing, and QUIC ALPN pairing.
- [x] Allow documented terminal `TunDevice` and `RawSocket` packet edges to omit node-level `next` in both schemas and graph validation.
- [x] Add full config-graph validation for duplicate names, missing `next`/Router targets, chain heads/ends, disconnected nodes and cycles.
- [x] Add source-pinned Stream/Datagram/Packet side contracts, relative-layer checks, bridge diagnostics and Tunnel Builder compatibility guidance. See [Graph connection types](GRAPH-CONNECTION-TYPES.md).
- [x] Add documented VLESS client/server checks for UUID membership, AuthenticationClient references, and TCP/UDP command compatibility.
- [x] Add documented Trojan client/server checks for SHA224 credential compatibility, AuthenticationClient references, and TCP/UDP command compatibility.
- [x] Add documented SOCKS5 client/server authentication, TCP/UDP command, listener-provider, and dual-transport compatibility checks.
- [x] Add documented HTTP client/server version, Host/path/method, WebSocket, HTTP/1.1 split, upgrade-token, and TLS-presence compatibility checks.
- [x] Add source-confirmed VMess UUIDv5/local-or-managed identity, TCP/UDP command, body-security, and packetaddr pair checks.
- [x] Extract RealityClient/RealityServer schemas and compare only their required shared password, effective algorithm, salt and KDF settings.
- [x] Extract QuicClient/QuicServer schemas and compare their exact shared ALPN protocol identifier.
- [x] Extract KcpClient/KcpServer schemas and validate FEC negotiation plus the negotiated close interval.
- [x] Extract UdpOverTcpClient/UdpOverTcpServer schemas and record their fixed datagram framing pair.
- [x] Extract KeepAliveClient/KeepAliveServer schemas with directional ping/watchdog settings and fixed five-byte framing.
- [x] Validate KeepAliveClient/KeepAliveServer pairing without comparing client-local timers to server settings.
- [x] Extract ConnectionFisherClient/ConnectionFisherServer schemas from version-153 references.
- [x] Validate ConnectionFisher candidate-count bounds and document its fixed public peer markers.
- [x] Extract the BlackHole chain-end schema with case-insensitive mode aliases and explicit no-next semantics.
- [x] Extract the SpeedLimit schema and validate exact rate cardinality, mode values, and uint64 bucket/refill arithmetic.
- [x] Extract Disturber settings with their exact defaults, percentage semantics, and runtime delay-clamping behavior.
- [x] Source-audit TesterClient/TesterServer, SpeedTestClient/SpeedTestServer, Disturber, LoggerTunnel, PingClient/PingServer and KeepAliveClient/KeepAliveServer against pinned WaterWall main C sources and matching official references; add Manager-only schema validation tests.
- [x] Extract PacketCounter IPv4-range/protocol schemas and validate normalized protocol uniqueness and report-total overflow.
- [x] Extract PacketSplitStream's required `up`/`down` named-branch schema and prohibit ordinary `next`.
- [x] Validate PacketSplitStream branch existence, cycles, distinctness, self-reference and exclusive predecessor binding.
- [x] Extract IpOverrider new/legacy formats, shared options, address precedence, and IPv6 runtime limitation.
- [x] Extract VmessClient and VmessServer schemas from their synchronized official node references, including DNS policy, identity aliases, local/managed authentication, framing modes and bounded server resource settings.
- [x] Extract WireGuardClient/WireGuardServer, TunDevice and RawSocket schemas with key, address and capture-filter checks.
- [x] Extract Router/SniffRouter, ConnectionToPackets/PacketsToConnection, Bridge and SoftIpLimiter schemas with their documented semantic constraints.
- [x] Extract HttpProxyClient/HttpProxyServer and Bgp4Client schemas with proxy authentication and protocol settings.
- [x] Add documented WaterWall TlsClient/TlsServer SNI, ALPN, TLS-version and certificate-trust boundary checks.
- [x] Add documented WaterWall MuxClient/MuxServer keepalive, per-parent child-cap and aggregate-admission compatibility checks.
- [x] Add documented WaterWall Encryption normal/packet mode byte limits, KDF/frame ranges and AEAD algorithm constraints.
- [x] Align the explicit client/server pair map with every client-side paired_node relation in the 96-node catalog; keep endpoint transport connector mappings optional where multiple local/remote paths can exist.
- [x] Compare AuthenticationClient name/secret credentials with the selected AuthenticationServer auth-clients entry, including multiple control clients sharing one server.
- [x] Compare ReverseClient/ReverseServer shared handshake length and optional secret without exposing credential values.
- [x] Compare Ping6 peer mode and mirrored inner IPv6 endpoint identifiers.
- [x] Compare Tester stream/packet mode, deterministic chunk count and optional packet IPv4 request envelope; keep sender-local controls independent.
- [x] Document HalfDuplex dynamic intro matching and SpeedTest HELLO-negotiated settings without inventing static equality rules.
- [x] Add source-backed pair contracts for Ping, ENet and GNS without inventing equality rules for endpoint-local settings.
- [x] Add WireGuard static-peer public-key/PSK matching and connection-mode AuthenticationClient reference checks; document the inaccessible dynamic account-table boundary.
- Additional checks for newly introduced or changed upstream protocol pairs and installed-build version gates.
- [x] Add lossless full-config JSON import/export in the Tunnel Builder, preserving the original UTF-8 text and rejecting malformed imports without replacing the current draft; cover exact browser round-trips and import failures. See [Lossless JSON import/export](LOSSLESS-JSON-IMPORT-EXPORT.md).
- Presets still planned: TCP+Mux, TLS, Reality, SOCKS5, HTTP Proxy, VLESS, VMess, Trojan, QUIC, KCP, UDP-over-TCP, reverse tunnel, TUN, WireGuard and packet bridges. The initial TCP-forward and TCP+AEAD variants are available through the topology blueprint.

## Phase 4 — visual tunnel builder
- [x] Add JSON-based full-config editor and graph validation report to the Tunnel Builder.
- [x] Add a high-level, geography-independent TCP topology builder that generates both endpoint graphs.
- [x] Add the first schema-driven dual-endpoint graph editor slice: full documented node palette, schema-derived settings, drag-to-reorder node cards, named `next` links, raw node JSON for special branches/references, pair mapping suggestions and in-memory compatibility/compile diagnostics.
- [x] Add dedicated visual controls for Router/SniffRouter routes, PacketSplitStream up/down branches, Bridge pairs, HalfDuplex paths, RealityServer destination and protocol-server fallback targets. Detailed match criteria remain schema/raw-JSON editable.
- [x] Add drag-to-connect handles for ordinary `next` edges on the Advanced Graph Editor canvas.
- [x] Add named connection handles for Router/SniffRouter routes, PacketSplitStream branches, Bridge pairs and other supported special references, with click-to-connect and drag-to-connect affordances.
- [x] Display every available Client and Server connection/layer check with compatible, incompatible, ambiguous or needs-review status, explanations, graph paths and suggested bridges where available.
- [x] Add schema-derived controls for common scalar/enumerated/object settings.
- [x] Add conditional-form support for MuxClient, HeaderClient, nested TLS fragment settings, SOCKS5 target alternatives/credential aliases, and HTTP Proxy body-mode/content-length/HEAD constraints.
- [x] Evaluate nested JSON Schema `if`/`then`/`else`, `allOf`, `anyOf` and `not` conditions in schema-backed Advanced Graph settings, including the official DomainResolver native/direct/chain/resolve=false rules. Preserve conflicting existing values and require explicit removal.
- [x] Add a schema-driven nested object `oneOf` editor for documented object alternatives, including DNS behavior variants in ConnectionToPackets and HttpProxyClient. Preserve fields that do not belong to the selected variant as explicit conflicts until the operator removes or corrects them; initialize only schema-defined constants/defaults and required values.
- Simple/Advanced modes and raw JSON editor.
- [x] Two-sided config compiler and custom-node support with validation.
- [x] Generic high-level TCP topology blueprint: simple forwarding and AEAD-encrypted forwarding.

## Phase 5 — multi-server operations
- [x] Define a bounded, strict, read-only Agent request envelope v1 with an explicit operation allowlist and parser tests. This is protocol scaffolding only; it is not a running Agent or transport.
- [x] Add durable one-time pairing invitations, Ed25519 proof-of-possession and explicit pending/approved/revoked peer states.
- [x] Add administrator-only pairing invitation, peer listing, approval and revocation API routes with CSRF enforcement and private state storage.
- [x] Replace manual pairing as the default with a CA-signed five-minute `WWM1.` code, direct TLS 1.3 enrollment, exact one-time bootstrap dispatch, automatic public certificate/CA exchange and retry-safe completion. Normal Agent operations remain strict mTLS; no firewall rule is modified.
- [x] Add the one-code Servers UI with a manual recovery expander and automatically infer the complementary Client/Server role from the stored peer profile.
- [x] Add TLS 1.3 mutual-authentication contexts, Ed25519 certificate-to-approved-peer/SAN binding, short-lived CA-signed Agent client certificates, and durable per-Agent replay checks. **RED LINE D — frozen runtime Sandbox policy:** any optional Core startup sandbox or namespace-isolated runtime validator is deferred/dormant for the remainder of this project. Do not enable, expand, require, or invoke them during standard development, install, upgrade, or deployment workflows. Revisit only after project completion if the owner explicitly decides to do so. The outbound Manager connection remains on-demand.
- [x] Provision and securely store the Manager Agent CA as a single owner-only PEM bundle with idempotent, fail-closed creation.
- [x] Provision and persist a CA-signed Manager server TLS identity from explicit DNS/IP SANs; validate its serverAuth usage, SAN set, CA signature and private file permissions.
- [x] Stage a separate public-only Manager Agent CA trust certificate and assemble a TLS 1.3 mTLS server context requiring client certificates. Public certificate/CA transfer remains operator-controlled and out-of-band.
- [x] Add an alternative import path for externally issued Manager certificate chains and matching keys; validate DNS and IP SAN identities and verify chain signatures against the system trusted CA store. No ACME issuance or renewal automation.
- [x] Add a local-only, one-time Manager-Agent certificate provisioning command for private-CA or externally issued public certificates, with DNS/IP SANs, strict file permissions and non-secret identity metadata. It does not start a listener.
- [x] Add local-only fixed-destination outbound peer profiles with immutable profile IDs, TLS hostname/trust pinning, enrolled Agent certificate identity binding, private key storage and a local provisioning/list CLI. The panel API accepts only profile IDs and exposes safe metadata. See [Outbound Manager peer profiles](AGENT-OUTBOUND-PEERS.md).
- [x] Add an on-demand outbound TLS 1.3 mTLS client that connects to one explicitly configured remote Manager; there is no autonomous outbound Agent daemon, generic transport target, or automatic firewall rule.
- [x] Connect the inbound Agent listener to separate strict protocol families: read-only Agent v1 and role-scoped deployment v1 Prepare/Cancel/Commit/Verify/Activate/Health/Rollback. Deployment writes require a distinct per-peer administrator grant for the exact local endpoint role.
- [x] Add separate authenticated mTLS deployment protocol v2 Prepare/Cancel for multi-tunnel manifest references. Authenticate approved Agent identity before parsing, persist request-ID replay protection, require the exact local-role deployment grant, compile/stage only local drafts, validate the exact generation/Core-binary receipt, and make cancellation exact-generation and retryable after a lost response. V2 does not commit or activate Core.
- [x] Add the one-local/one-remote deployment coordinator: the initiating Manager stages its own endpoint through its local ownership boundary, then asks exactly one opposite-role remote Manager to stage its own endpoint over mTLS.
- [x] Verify Manager identities, request IDs, deployment UUID, opposite roles, canonical topology digest, distinct candidate IDs, matching Core versions and candidate expiry before reporting the pair prepared.
- [x] Store local and remote one-time prepare tokens only in a private AES-GCM encrypted coordinator record; support exact candidate cancellation, retryable cleanup, and explicit unknown remote outcomes bounded by remote candidate expiry.
- [x] Add tests for mTLS Prepare/Cancel, role and peer authorization, identity mismatch, partial preparation, cancellation recovery, profile tampering, profile destination constraints and API secret redaction.
- [x] Add an explicit recovery-only profile rebind for known remote candidates after client-certificate renewal or operator-verified TLS server CA rotation; pin Manager/Agent identity, enrolled key, role and exact endpoint.
- [x] Add an operator-driven Agent enrollment CLI: generate a local Ed25519 identity, prepare and accept one-use pairing proof out of band, require explicit administrator approval and exact role grant, and issue public Agent certificate/Manager CA trust files for secure manual transfer. The initiating Agent private key remains on its own host.
- [x] Add an opt-in, systemd-hardened service for the inbound Agent listener with a fixed private mode-0600 config file; install/upgrade preserve its prior active state, and uninstall removes only its stamped Manager-owned unit with rollback coverage. It remains disabled/inactive until an administrator configures and explicitly enables it; no firewall rule is opened.
- Back up and rotate the Manager Agent CA; automate remote enrollment and trust distribution, and automate certificate renewal/recovery. The current supported bootstrap still uses secure out-of-band file transfer.
- [x] Add an explicit two-host Commit/Verify/Activate workflow: commit both exact staged candidates while both dedicated services are stopped; verify Manager ownership and hashes on both peers; activate the server endpoint before the client; then verify the Manager-owned service, listener and TCP target on both hosts.
- [x] Add compensating cross-host rollback on any Commit/Verify/Activate/Health failure. Rollback stops only each exact Manager-owned Core unit, restores only its immediately previous Manager-owned config generation (or removes the first newly committed generation), and leaves the services stopped. A disconnected peer is reported as rollback_required with an explicit same-deployment retry endpoint; distributed all-or-nothing guarantees cannot be made across a network partition.
- [x] Add the Tunnel Builder's explicit 'Create and launch tunnel' workflow, paired opposite-role profile selection, per-Agent Client/Server deployment grants, two-host progress/health reporting and incomplete-rollback retry UI.
- [x] Add a private persistent library for up to 100 independent Client/Server tunnel design drafts per Manager, with list/get/update/delete APIs and no Core side effects.
- [x] Add local multi-tunnel Core generations with up to 32 independently registered Manager-owned node graphs, canonical hash-bound manifests, combined listener-conflict checks, stopped-service add/update/remove and eight retained whole-generation rollback snapshots.
- [x] Define a strict, versioned protocol-v2 manifest contract and canonical design fingerprints for future coordinated multi-tunnel deployment. This is contract-only; it does not stage, commit, activate or contact a peer Manager. See [Multi-tunnel deployment contract](MULTI-TUNNEL-DEPLOYMENT.md).
- [x] Resolve v2 manifests against each Manager's own private saved designs, verify full design fingerprints and local roles, recompile every Client/Server pair and produce a redacted local generation summary without Core or peer side effects.
- [x] Stage complete local multi-tunnel candidates with per-graph/file/manifest/Core-wrapper hashes, installed Core version and exact binary SHA-256, combined listener-conflict checks, 32-tunnel/16 MiB bounds, one-time token, expiry, retry-safe cancellation and explicit interrupted-cleanup state. Staging does not change active Core files/service state or contact the peer Manager; exact-build runtime acceptance remains a separate required gate.
- [x] Coordinate two-host multi-tunnel Prepare/Cancel over mTLS: reserve the deployment UUID, prepare local and opposite-role remote candidates from the same manifest, compare Manager identity/role/manifest/tunnel count/WaterWall version, retain role-specific generation hashes and exact per-host Core-binary fingerprints, and store both one-time tokens only in a private AES-GCM recovery record. Add sanitized status, exact-generation cancellation retries, explicit unknown remote outcomes and automatic-expiry bounds. This stage never commits or activates Core.
- [x] Implement receiver-side v2 Commit/Verify/Activate/Health/Rollback operations in the root-helper boundary and authenticated mTLS dispatcher. Bind every action to exact candidate/generation/role/manifest/generation fingerprints and the one-time Prepare capability. Use the Manager-owned Core service, not Bubblewrap or a second disposable Core process.
- [x] Extend the encrypted two-host coordinator to persist both exact v2 receipts, enforce Commit/Verify barriers, activate Server before Client, inspect both health receipts, and compensate with exact-generation Rollback. Handle lost responses and network partitions with retryable `rollback_required` state. Live cutover remains a separate approved maintenance-window operation and has not been run on production.
- [x] Integrate the Multi-Tunnel v2 browser workflow with the private design library and fixed outbound peer profiles: select up to 32 matching designs, validate the local manifest, prepare both Managers, display sanitized endpoint receipts, explicitly confirm live Deploy, cancel staged candidates, refresh status and retry exact rollback. The panel clearly separates TCP reachability from application-level health; no production VPS is changed by the UI integration.

## Phase 6 — monitoring and operations
- [x] Add an authenticated, read-only Monitoring & Logs resource snapshot for host load, memory, uptime, Manager process usage and the locally Manager-owned Core's cgroup/MainPID CPU, memory, thread and cumulative I/O counters.
- [x] Refresh live resource snapshots only while the Monitoring & Logs page is open; explicitly distinguish cumulative counters from throughput/utilization rates and host-wide metrics from the Core service cgroup.
- [x] Add best-effort established TCP connection counts grouped by configured listener local port. Counts remain namespace-wide and explicitly un-attributed; partial socket-table reads remain partial.
- [x] Add bounded private network-interface RX/TX byte-counter history and derive per-interface receive/transmit rates from consecutive procfs samples. Retain at most 4096 samples for up to 24 hours; mark first, stale and reset samples as unavailable. Metrics are scoped to the Manager process's current network namespace and are not attributed to WaterWall Core.
- [x] Add bounded private persistent operations samples for host uptime/memory and Manager-owned Core cgroup counters; derive Core CPU cores/quota from valid consecutive samples, record systemd NRestarts deltas/state changes and uptime/counter resets. Sampling occurs only while Monitoring & Logs is open (or manually refreshed); seven-day retention, at most 8192 samples, 90-day event retention and bounded responses. No background monitor is installed.
- [x] Add read-only alert state for Manager-owned Core failed/inactive status and sampled host/Core memory at or above 90%; alert changes are recorded with operational samples and never trigger service/network actions.
- [x] Expose current and up to eight retained prior verified Manager-owned config generations with metadata-only tunnel-level add/remove/change counts. Snapshot integrity is checked before diff; configs, settings, credentials and file hashes are not returned.
- [x] Add a bounded sanitized diagnostic ZIP from explicit allowlists. It excludes config JSON, secrets, keys, raw logs, IPs, socket peers, PIDs, command lines, environment and private paths; it is not a full system inventory.
- [deferred] Run integration/stress tests against the actual Manager-owned Core services on disposable, non-production staging hosts only, with explicit staging authorization; do not launch separate disposable Core processes and do not use production as a test environment.

## Release gate

A feature is not complete merely because a UI control exists. During implementation, it needs a documented schema, compatibility validation, generated-config tests, and failure/rollback tests for any live-service changes. Operational acceptance remains a separate release gate and must first be performed on disposable, non-production staging hosts. For multi-tunnel v2, staging uses explicit Manager-owned service activation, health checks and exact-generation rollback; no Bubblewrap or disposable Core process is used. Production deployment is a later, separate owner-authorized operation. Automated tests alone do not authorize deployment.

- [x] Extract the combined TCP/UDP wrapper schemas (`TcpUdpConnector` and `TcpUdpListener`) against the pinned core C implementations and official references.

- [x] Complete source-derived JSON Schemas for all 96 public inventory nodes, with explicit C-source provenance and Manager semantic validation; runtime support remains a separate exact installed-build capability-profile gate.

## Deferred validation phase (after product completion)

The implementation phase must focus on completing the product scope before returning
to the final host-level deployment and recovery checks.

1. Complete the remaining product features in the roadmap, including the advanced
   graph editor, multi-tunnel-per-host management, and monitoring/operations.
2. Run the planned temporary product tests.
3. Run the planned permanent/stability tests.
4. Only after those phases, run an explicitly approved two-host staging test
   on disposable, non-production hosts using the Manager-owned services, with
   server-first activation and exact rollback on either side if health checks
   fail. Do not use Bubblewrap or a separate disposable Core process. Production
   deployment is not part of this staging acceptance test.

Existing automated unit and regression checks remain in CI to prevent code
regressions. The deferral applies to live cutover testing; it is not permission to deploy
configurations that have not passed the applicable production validation and
rollback gates.


## Phase 7 — beginner-first multi-protocol tunnel setup

- [x] Make the first-run Tunnel Builder a guided flow with plain-language tunnel-family selection. The three-minute usability target remains unverified until timed first-time-operator testing.
- [x] Keep the existing encrypted TCP code wizard as one fast preset within the TCP family, not the only tunnel type.
- [x] Expose every currently auto-composable linear stream pair in guided settings: Encryption, Header, Mux, Obfuscator, TLS and Reality.
- [x] Add a dedicated RTMP/RTMPS-over-TCP template with the documented Client/Server graph, matched app/stream names and verified TLS mode.
- [x] Add static, schema-validated local-only proxy templates for SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP proxy (HTTP + CONNECT), with loopback-only unauthenticated listeners and downloadable configs.
- [x] Add a remote-exit VLESS-over-TLS template with loopback SOCKS5 TCP/UDP ingress, local UUID authentication, paired VLESS/TLS validation and separate Client/Server downloads.
- [x] Add a VMess-over-TLS remote-exit template with loopback SOCKS5 TCP/UDP ingress, modern VMess AEAD (`aes-128-gcm`), shared UUID authentication, verified TLS, paired Client/Server validation and separate endpoint downloads.
- [x] Add a Trojan-over-TLS remote-exit template with loopback SOCKS5 TCP/UDP ingress, a generated high-entropy shared raw password, verified TLS, paired Client/Server validation and separate endpoint downloads.
- [x] Add an HTTP/1.1 WebSocket + TLS remote-exit template using the official VMess-over-WebSocket example, loopback SOCKS5 TCP/UDP ingress, matching Host/path/ALPN, shared UUID and separate Client/Server configs.
- [x] Add paired endpoint transfer/import flows for the generated VLESS/TLS, VMess/TLS, Trojan/TLS and VMess/WebSocket/TLS remote-exit templates. Each builder saves a private Server-side draft; the existing authenticated Agent mTLS path sends only the exact allowlisted Client graph and the receiver registers it stopped after role, graph and port checks.
- [x] Add dedicated, topology-correct UDP/datagram templates:
  - [x] QUIC over UDP with paired Client/Server configs, TLS verification fields and static graph/pair validation.
  - [x] KCP over UDP with paired Client/Server configs, optional matching FEC settings and static graph/pair validation.
  - [x] UDP-over-TCP with paired Client/Server configs, fixed-framing pair validation and separate endpoint downloads.
  - [x] ENet over UDP with paired Client/Server configs, schema defaults and static graph/pair validation.
  - [x] GNS over UDP with paired Client/Server configs, independent per-side send-rate controls and static graph/pair validation.
- [x] Add paired Client endpoint transfer for all five UDP/datagram templates. Each template has a strict topology validator; UDP-over-TCP receiver listener checks the local UDP bind separately from TCP sockets. Only the Client endpoint is sent via the existing authenticated Agent mTLS channel, and the receiving Core remains stopped. See [Secure Client endpoint transfer](SECURE-AGENT-CLIENT-TRANSFER.md). Arbitrary Advanced Graph layouts remain excluded.
- [x] Add a guided TCP ReverseClient/ReverseServer template using reciprocal Bridge branches, strict direct-adjacency validation, a required Server peer-listener IPv4 allowlist, and matching reverse-handshake settings. Add a verified TLS peer carrier by default (TlsClient after ReverseClient; TlsServer before ReverseServer), retain plain TCP only for trusted/private networks, and statically validate both graphs plus the TLS/Reverse node pairs. An exact audited installed-build capability profile is required before activation; certificate-file checks, end-to-end traffic and application-level health remain separate non-production operational acceptance gates. No runtime sandbox is used. See [TCP Reverse tunnel template](REVERSE-TUNNEL-TEMPLATE.md).
- [x] Add protected TLS and Reality V2 reverse carrier variants. Reality uses a separate Server visitor destination, a shared short secret, a verified Client TLS cover handshake and strict Bridge/Reverse adjacency validation. Exact installed-Core support remains a release prerequisite.
- [x] Add an optional MuxClient/MuxServer reverse carrier over the guided TCP, TLS and Reality parent streams. Keep Mux separate from encryption, preserve Reverse/Bridge adjacency, and statically validate its paired ordered-stream path. Exact installed-Core support remains a release prerequisite.
- [x] Add a dedicated Multi-Path TCP template using paired ConnectionStripeClient/ConnectionStripeServer nodes over independently established reliable TCP members, with optional per-member TLS, a bounded member count, IPv4 peer allowlisting, strict pair validation and separate endpoint downloads. This remains a fixed-service stream template, not a generic Router or packet graph.
- [x] Add a guided Half-Duplex TCP template using the official shared-next HalfDuplexClient/HalfDuplexServer topology, two TLS-protected transport lines per logical stream, Server-certificate verification, an IPv4 peer allowlist, explicit HalfDuplex/TLS/TCP pair checks, Client-only WWM-TEMPLATE1 transfer and separate endpoint downloads. The internal 17-byte pair intro is documented as routing metadata, not authentication; no firewall or Core operation is performed.
- [x] Add a dedicated static-peer WireGuard packet-mode template in the Network family, separate from the linear TCP composer. Generate the source-backed `TunDevice -> WireGuardClient -> UdpConnector` and `UdpListener -> WireGuardServer(mode=packet) -> TunDevice` graphs; validate redacted endpoint schemas/graphs and keep private keys/PSK out of Manager API requests. Browser X25519 verification is used where available; otherwise require explicit operator verification.
- [x] Add a dedicated guided WireGuard connection-mode recipe for the separate account-backed `AuthenticationClient`/`AuthenticationServer` flow. Generate `WireGuardServer(mode=connection)` without a static peer list, derive the Client key locally from the account password, keep the separate one-account users database out of Manager APIs/storage, validate redacted Client/Server graphs, and download the three reviewed files separately. Keep it distinct from static-peer packet mode. See [Guided WireGuard Account-backed Connection Mode](WIREGUARD-CONNECTION-MODE-TEMPLATE.md).
- [x] Add a dedicated single-host TUN/RawSocket packet-to-connection gateway with optional metadata-only Router routing, separate from the linear TCP composer. Validate `TunDevice|RawSocket -> PacketsToConnection -> [Router] -> TcpUdpConnector`, require explicit RawSocket capture acknowledgement, limit RawSocket filtering to source IPv4 plus TCP/UDP, and document Linux `rp_filter`, NFQUEUE/iptables/xt_bpf and PTC protocol/fragment boundaries. The builder only validates/downloads JSON; it does not apply routes, change sysctls/firewall, or activate Core. Exact installed-Core support remains a release gate. See [Packet adapter and Router template](PACKET-ADAPTER-ROUTER-TEMPLATE.md).
- [x] Implement the reusable five-minute `WWM-TEMPLATE1:` Client-only transfer format and saved-design export/import flow. Export requires both endpoint graphs and their pair mappings to pass compile validation; the receiving Manager validates and atomically stores only the Client graph as a private local endpoint draft. The nonce ledger rejects reuse on that receiving Manager. The code excludes the Server graph and its final local-service destination. Import does not register/write Core config or start/stop services. Legacy `WWM1:` and full-design `WWM-ADVANCED1:` remain unchanged. The offline code is single-use per receiving Manager, not globally bound to one recipient; its SHA-256 checksum is not a signature.
- [x] Expose the reusable `WWM-TEMPLATE1:` workflow directly from all supported paired guided templates: generic linear TCP, VLESS/TLS, VMess/TLS, VMess/WebSocket/TLS, Trojan/TLS, QUIC, KCP, UDP-over-TCP, ENet, GNS, RTMP/RTMPS, TCP Reverse, Half-Duplex TCP and ConnectionStripe multi-path. Each template keeps import available before local generation and enables issuance only after its own paired graph validation; import stores a local Client draft and offers its JSON for download without Core registration or activation. Static-peer WireGuard is explicitly excluded until a browser-only Client transfer can keep private key and PSK material out of Manager APIs/storage; single-host proxy and packet-gateway templates are not paired endpoints. See [Guided Client endpoint transfer](GUIDED-TEMPLATE-ENDPOINT-TRANSFER.md).
- [x] Add a browser-only `WWM-WGCLIENT1:` static-peer WireGuard Client handoff. The Client private key and optional PSK remain in browser memory and the transfer code; the receiving Manager API receives only a redacted Client graph, and the imported full config is never persisted in Manager storage. See [Browser-only WireGuard Client handoff](WIREGUARD-CLIENT-TRANSFER.md).
- [x] Expose the exact Manager-owned Core release identity from the root ownership record: version, architecture, official asset name, published archive SHA-256 and verified installed-binary SHA-256. Add a root-helper capability gate to manual Start/Restart and single-/multi-tunnel activation; unknown or unsupported node evidence fails closed before systemd is called. Existing running services are not stopped or modified by this gate. No runtime sandbox is invoked.
- [x] Audit the official WaterWall v1.6.3 Linux release workflow, exact Linux configure presets, CMake node-inclusion defaults/platform guards and published archive digests. Establish the source-derived compile-time node baseline: 93 included node types and 7 explicitly unsupported, removed, legacy or placeholder types. See [Installed Core capability profiles](INSTALLED-CORE-CAPABILITY-PROFILES.md).
- [x] Add a bounded read-only per-Manager capability report. The privileged helper accepts node type labels only (never full graphs/settings/credentials), is bound to the exact Manager-owned Core artifact and returns source/build provenance plus supported, unsupported and unknown node sets.
- [x] Bind generic graph/pair and guided builder validation responses to the local Manager's compile-time profile; show the result in TCP, UDP, Reverse, WireGuard, packet adapter, local proxy and Advanced Graph Builder views. Keep structural validation available when no owned Core exists, but report capability as unknown/unavailable and block activation.
- [x] Expand the v1.6.3 exact artifact-bound Linux capability matrix to all five assets the current Manager selector can choose: Clang x64, GCC x64, GCC x64 old-CPU, GCC arm64 and GCC arm64 old-CPU. Verify each published archive digest, exact CMake preset, release matrix packaging option and old-CPU-only instruction flags; all five profiles retain the same source-derived node inclusion set. Record the canonical audit inputs in [the v1.6.3 build-profile manifest](CORE-BUILD-PROFILE-MANIFEST-v1.6.3.json).
- [x] Align the Agent Prepare guides and multi-tunnel Prepare API message with the frozen no-sandbox policy. Prepare performs source/schema/pair and selected-port checks only; exact-build configuration acceptance and end-to-end operational checks remain a separately authorized non-production staging gate.
- [ ] Add separately audited profiles for future supported Core releases or newly introduced/selected assets. Never inherit a profile across a different artifact, archive digest or build recipe; any absent or mismatched profile remains unknown and blocks activation.
- [x] Design a no-sandbox, Manager-owned two-host staging acceptance procedure with per-host exact-build fingerprints, Server-first activation, application-payload verification, failure/rollback gates and sanitized evidence collection. See [Non-production operational acceptance plan](NON-PRODUCTION-OPERATIONAL-ACCEPTANCE.md).
- [ ] Execute that procedure only after separate project-owner staging authorization identifies both disposable hosts, roles, test window, approved network path and rollback authority. Verify exact installed-Core configuration acceptance, service startup, protocol handshake, end-to-end application traffic, endpoint health, exact rollback/failure recovery and performance. Do not revive the frozen runtime sandbox; this gate remains separate from compile-time evidence.
- [x] Prepare a timed first-time-operator usability protocol with per-template task cards, strict 180-second timing, independent completion criteria, warning-comprehension checks and secret-safe evidence collection. See [Beginner Tunnel Builder timed usability test protocol](BEGINNER-USABILITY-TEST-PROTOCOL.md). This is protocol preparation only; no human study has been performed.
- [ ] Test the three-minute target with first-time operators and record timing, completion rate and common failure points.
- [x] Keep Advanced Graph Editor available for uncommon designs. It remains accessible under Tunnel Builder's expandable Advanced tools section; Playwright verifies the editor heading, full 96-node palette, and adding nodes to Client and Server graphs. Historical isolated-runtime procedures remain archived/dormant and must not be reintroduced into normal development, CI, or deployment flows.

The protocol-family coverage matrix and safety requirements are maintained in [Beginner-first multi-protocol tunnel setup](BEGINNER-TUNNEL-WIZARD.md). The runtime-validation procedures are preserved under [the deferred engineering archive](../archive/deferred-runtime-validation-2026-12-11/README.md).


## Phase 8 — structured temporary product testing

- [x] Create a first-pass feature-to-test inventory and evidence-gap matrix in [Structured product test matrix](PRODUCT-TEST-MATRIX.md). This records the existing automated test modules and the CI baseline; it is not a coverage percentage or a claim that operational acceptance has passed.
- [ ] Review actual test functions behind high-risk modules and map product requirements to named positive, negative, boundary, and recovery cases.
- [ ] Close safe offline/CI regression gaps for Manager ownership, Agent identity/role/replay controls, transfer-format compatibility, secret redaction, idempotency, backup/restore, and exact rollback.
- [ ] Review each supported guided template independently for schema, graph/pair rules, generated config, unknown-capability blocking, warning comprehension, and import/export.
- [ ] Run focused and full CI suites after any test additions; record exact job names, commit SHA, and evidence level.
- [ ] Keep two-host Core traffic/rollback acceptance separate and unexecuted until explicit written non-production authorization is granted.
- [ ] Keep the 180-second beginner usability target unverified until the prepared protocol is run with genuinely inexperienced participants.

## Final phase — repository branch-policy hardening (deferred)

Complete this repository-configuration task only at project close-out, after temporary product testing, regression/stability testing, the planned non-production acceptance review, and the beginner usability study have been assessed. It is intentionally not a blocker for the current product-testing phase.

Until then, the active `main` Ruleset continues to require Pull Requests and block branch deletion and force pushes. CI and CodeQL continue to run, but their passing results are not yet mandatory merge conditions.

- [ ] Populate and verify the `main` Ruleset required status checks using the exact names offered by GitHub: CI (`backend`, `frontend`, `shell`, `uninstall-integration`) and CodeQL (`Analyze (actions)`, `Analyze (javascript-typescript)`, `Analyze (python)`).
- [ ] Consider adding `Dependency Review` only after its prerequisite and a fresh successful run are verified.
- [ ] Enable strict up-to-date enforcement for `main` in the same final Ruleset review, then verify the saved live configuration.
