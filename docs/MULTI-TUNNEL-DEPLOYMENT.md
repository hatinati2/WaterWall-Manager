# Multi-tunnel deployment contract

## Current implementation scope

The Multi-Tunnel v2 backend now supports the complete two-Manager lifecycle:
manifest resolution against each Manager's private design library, local
candidate staging, authenticated mTLS Prepare/Cancel, exact-generation
Commit/Verify/Activate/Health/Rollback, and an encrypted coordinator recovery
record. The explicit Deploy sequence commits and verifies both stopped
endpoints, activates Server before Client, checks both endpoint health receipts,
and attempts exact-generation rollback when a phase fails.

The browser workflow is connected to the v2 API. It selects saved drafts,
validates the local manifest, prepares both endpoints, displays both sanitized
receipts, and requires a separate operator confirmation for live Deploy. It
also exposes candidate cancellation, status refresh and exact rollback retry.

This is not a claim of application-level connectivity. Current health coverage
is limited to the Manager-owned Core service and configured TCP listener and
connector reachability; it sends no application payload. UDP-specific health,
per-node runtime support evidence, isolated startup acceptance and real
end-to-end Telegram/application validation remain separate work. The existing
protocol v1 and WWM1 workflows remain independent.

## Why the request carries fingerprints, not graphs

Each Manager already has a private saved-design library. A complete advanced
design can contain node settings, passwords, private keys or other credentials.
The v2 prepare request therefore carries only a bounded manifest of design
names and SHA-256 fingerprints. Both Managers must already have the exact same
saved designs locally, obtained through the existing private design-transfer
flow.

The new `tunnel_design_sha256` helper validates a design using the same
normalization rules as the private library, then hashes its canonical JSON.
The digest changes when any design content changes, including credentials.
The digest is an identity check, not encryption, sender authentication or a
signature. It must not be used to publish or log the underlying design.

## Protocol v2 manifest

A request contains:

- Protocol version `2` and operation
  `waterwall.multi_tunnel.prepare`.
- A unique request ID and deployment ID, with a bounded issue/expiry window.
- The explicit local endpoint role (`client` or `server`).
- A manifest version and between 1 and 32 entries.
- For each entry, a trimmed display name and a lowercase SHA-256 design
  fingerprint.
- No graph, node settings, credentials, runtime-skip flag or destination data.

Names are unique case-insensitively and design fingerprints are unique within
the manifest. The canonical manifest digest sorts entries by normalized name,
so both Managers produce the same digest regardless of JSON object key order,
entry order, or their local endpoint role.

The protocol keeps the existing 32 KiB message limit, 60-second request
lifetime and clock-skew rules. Unknown fields, duplicate JSON keys, malformed
fingerprints, invalid roles, duplicate references and out-of-window requests
are rejected.

A strict v2 prepared-generation receipt is now defined and validated. It
binds the candidate ID, generation ID, local role, shared manifest digest,
role-specific generation digest, Core wrapper digest, tunnel count, exact
WaterWall version, exact installed Core binary SHA-256, one-time prepare token
and prepared/expiry timestamps. Receipts are bounded to the existing maximum
prepared-candidate lifetime.

## Privacy and compatibility

No endpoint graph, node setting, password, private key, prepare token,
filesystem path, remote host or command is included in the manifest request.
The one-time token is excluded from the manifest and appears only in the
authenticated prepared receipt after local staging. It is persisted only as
a verifier hash, not as plaintext in the root ownership marker or staged files.

Protocol v1 remains a separate model and parser. No v1 fields or semantics are
changed by this contract.

## Local manifest resolution

The read-only `POST /api/core/tunnels/resolve` operation resolves each
manifest entry against this Manager's private saved-design library. It
requires one exact name/fingerprint match, checks the draft's selected local
role, recompiles both endpoint graphs and pair mappings, and creates the local
role's graph artifact in memory. The API returns only names, design/config
fingerprints and node counts; it never returns graphs, credentials or local
draft IDs. It does not write Core files, stage a candidate, contact a peer or
change the service.

## Local multi-tunnel candidate staging

The authenticated `POST /api/core/tunnels/prepare` operation resolves
the shared v2 manifest against the Manager's local private drafts and stages a
complete generation under a distinct private directory. It recompiles both
endpoint graphs, selects the local role, checks listener conflicts within the
candidate graphs, and binds the candidate to its manifest/generation hashes,
installed WaterWall version and exact Core binary SHA-256. Staging is permitted
while the current Core is running only when that service and its current config
are proven to be Manager-owned; the active files and service remain unchanged.
The full host TCP listener preflight is deferred until Commit, after the
Manager-owned Core unit has been stopped at the explicit cutover boundary.
The staged set consists of a Core wrapper, a manifest and one graph file per
tunnel; the helper records and verifies every file hash and bounded metadata.

The candidate is limited to 32 tunnels and 16 MiB of aggregate graph data.
It expires after 300 seconds by default (30–600 seconds allowed). A random
one-time token is returned only by the authenticated prepare response and is
stored on disk only as a SHA-256 verifier. The matching
`POST /api/core/tunnels/candidates/{candidate_id}/discard` endpoint
supports token-bound cancellation. Expiry/cancellation delete only verified
candidate files, use a bounded tombstone history for retries, and retain an
explicit cleanup-pending marker if cleanup is interrupted.

This stage is local and prepare-only. It does not update active Core configs,
register or start the service, contact the peer Manager, dispatch the v2 Agent
protocol, commit or activate a generation, or claim a two-host deployment.
The legacy WWM1 and single-tunnel deployment paths are unchanged.

## Coordinated two-host multi-tunnel Prepare/Cancel

The initiating Manager uses
`POST /api/core/multi-tunnel/deployment/prepare` with an explicit
deployment UUID, the shared manifest, its local role and one fixed outbound
peer-profile ID. The coordinator reserves the UUID before staging either
endpoint, prepares its local candidate through the same local ownership
boundary, then sends one manifest-only v2 Prepare to the opposite-role Manager
over TLS 1.3 mTLS. The receiving Manager independently resolves its own
private saved drafts and stages only its local endpoint graphs.

Before reporting `prepared`, the initiating Manager verifies the
authenticated remote Manager ID, request ID, operation, deployment ID,
opposite role, candidate/generation identities, shared manifest digest,
tunnel count, candidate expiry and matching WaterWall version. The
Client-side and Server-side generation hashes are role-specific and are
retained separately; they are not expected to be equal. Each exact installed
Core binary SHA-256 is also retained with its own Manager receipt. Binary
fingerprints may differ across CPU architectures; they are recorded and
checked per host rather than incorrectly requiring byte-identical executables.

Both one-time cancellation tokens are persisted only inside a separate
private AES-GCM encrypted coordinator record. Status and API responses remove
the tokens. A failed or mismatched pair triggers exact-generation cancellation
of every known candidate. A lost remote response is recorded as an unknown
outcome, not treated as proof that no candidate exists; receiver-side expiry
bounds that unknown state. The coordinator supports retrying cancellation
without repeating a newer candidate operation.

The matching status and recovery operations are
`GET /api/core/multi-tunnel/deployments/{deployment_id}` and
`POST /api/core/multi-tunnel/deployments/{deployment_id}/cancel`.
They do not expose tokens, certificates, private-key paths or host commands.

A paired `prepared` result confirms matching staged generations and
build fingerprints; it does not mean that Core is running or that the tunnel is
healthy.

## Exact installed Core identity preflight and node-support gate

Before a paired Prepare, the browser now queries the exact selected outbound peer
through a read-only, identity-bound TLS 1.3 mTLS probe. Each Manager reports only
its Manager-owned Core version, per-host binary SHA-256 and platform identity.
The caller requires the remote response Manager ID to match the ID pinned in the
selected peer profile. Executable paths and raw probe output are not returned.

The two WaterWall version strings must match before the coordinator reports the
pair prepared. Per-host binary SHA-256 values and platform identities are
reported separately: different CPU architectures may legitimately use
different official executables for the same WaterWall version, so identical
hashes are not required.

This build identity is not proof of node-level support. A matching version or
hash does not establish that the exact selected node types, settings, graph
layers or protocols run on the installed Core. The TCP health operation does
not establish that either. No independently approved non-sandbox node-support
evidence provider currently exists; RED LINE C remains unchanged and no
Bubblewrap, namespace, sandbox or disposable-Core validation is invoked.

As a result, each newly prepared two-host record carries
`node_support_validation_required=true`,
`node_support_validation_performed=false` and
`node_support_status="unknown"`. Candidate staging remains non-active and
does not change the live Core generation. The coordinator refuses Commit and
Activate while these fields remain unknown. The authenticated receiving Agent
dispatcher independently rejects direct Commit and Activate requests under
the same fail-closed policy. The v2 request currently carries no independently
approved node-support proof, so direct peer Commit/Activate remain disabled
until a future evidence provider and receiver-side verification are implemented.
Exact candidate cancellation and exact-generation Rollback remain available
for recovery.

This is an intentional fail-closed release gate. In the current implementation,
new multi-tunnel candidates can be prepared after exact version agreement, but
they cannot be live-deployed until independently approved node-support
evidence is implemented for both Managers. See
[Remote Core build identity and node-support gate](REMOTE-CORE-BUILD-IDENTITY.md).

## Local v2 lifecycle operations

The authenticated mTLS receiver now supports five exact-generation
operations: Commit, Verify, Activate, Health and Rollback. The dispatcher checks
the explicit Client/Server deployment grant, then passes the candidate,
deployment, generation, role, manifest digest, generation digest and one-time
Prepare capability to the local lifecycle boundary. The helper independently
checks all of those values against its root-owned record before any service or
file change. The Prepare token is supplied through private helper input, never
as an argument or public receipt.

Commit is the explicit cutover boundary. It stops only the Manager-owned Core
unit, snapshots the immediately previous Manager-owned generation, checks the
host's TCP listener ports, and then installs the exact staged multi-tunnel
generation while leaving the service stopped. Verify checks the exact files
and hashes while stopped. Activate starts only that Manager-owned service.
Health confirms the service is active and probes configured TCP listeners and
TCP connector targets. It does not send application payloads and is not an
end-to-end application test. Rollback stops the Manager-owned service and
restores only the exact immediately previous generation, or removes the first
new generation after verifying each file hash. It leaves the service stopped.

The local lifecycle helpers and authenticated mTLS dispatcher are
implemented, and the two-host coordinator persists exact-generation receipts
and lifecycle phases in its encrypted record. However, the new node-support
gate now blocks Commit and Activate for all newly prepared deployments while
support remains unknown. The normal Deploy sequence therefore cannot currently
proceed past Prepare. This gate is enforced by both the coordinator and the
receiving Agent dispatcher, not only by the browser UI. Cancellation of
prepared candidates and exact Rollback of a previously committed/partially
activated generation remain available for recovery. The public Manager API
retains separate explicit Deploy and Rollback routes; Deploy returns a
fail-closed error while node-support evidence is absent. Prepare alone never
starts or stops Core.

The backend lifecycle implementation is merged to `main`; the browser
integration is developed separately and must pass its own CI and review before
it is released. Neither implementation has been deployed to either production
VPS or exercised against the working Telegram tunnel. No production service
was changed while implementing this workflow.

This path does not use Bubblewrap, a Sandbox or a second disposable Core
process. Commit/Activate are live service operations and may briefly interrupt
the current tunnel, so a real cutover requires an operator-approved maintenance
window. The existing single-tunnel workflow remains separate and unchanged.
