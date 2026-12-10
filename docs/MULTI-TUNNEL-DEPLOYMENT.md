# Multi-tunnel deployment contract

## Scope of this increment

This increment defines a versioned protocol and a prepare-only workflow
for coordinating a saved multi-tunnel design set between two independently
managed WaterWall Manager instances. It includes manifest-only mTLS Prepare
and Cancel, local candidate staging, and an initiating Manager coordinator
that compares both prepared receipts and stores the one-time capabilities in a
private encrypted recovery record.

It does **not** perform isolated runtime acceptance of the installed Core
binary, commit or activate a generation, change a systemd service, or claim
end-to-end tunnel health. The existing protocol v1 and single-tunnel deployment
workflow remain unchanged.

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
endpoint graphs, selects the local role, performs a combined host TCP listener
preflight, and binds the candidate to its manifest/generation hashes, installed
WaterWall version and exact Core binary SHA-256. The staged set consists of a
Core wrapper, a manifest and one graph file per tunnel; the helper records and
verifies every file hash and the bounded tunnel metadata.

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

A paired `prepared` result is not runtime acceptance. The initiating
Manager now exposes
`POST /api/core/multi-tunnel/deployments/{deployment_id}/runtime-validate`.
It re-verifies each exact candidate with its one-time token and local
root-owned helper, resolves the shared manifest again against the Manager's
private saved drafts, and confirms that every design/config fingerprint still
matches the staged generation.

Each Manager then runs the complete multi-tunnel Core wrapper and all of its
graph files together in a fresh Bubblewrap sandbox. The sandbox uses isolated
network/PID/mount namespaces, read-only staged files, dropped capabilities and
private temporary logs. There is no unsandboxed fallback. The installed
Manager-owned WaterWall executable must match the candidate's exact version
and SHA-256 before the run, and the same build identity is checked again after
the sandbox exits. The process is stopped after the bounded startup observation
window; no systemd service, active Core file, host firewall or host listener is
changed.

The v2 mTLS operation `waterwall.multi_tunnel.runtime.validate` is
strictly bound to the deployment, candidate, generation, endpoint role,
manifest/generation digests and one-time token. The initiating Manager verifies
the remote Manager identity, response/request IDs, every candidate receipt
field and the exact remote binary fingerprint. Client and Server binary
fingerprints are kept separately because different CPU architectures may
legitimately use different executables. The state becomes
`runtime_validated` only when both sides return positive exact-build
evidence. Rejection, sandbox unavailability, lost responses and interrupted
operations remain rejected/incomplete/unknown rather than being treated as
success. Sanitized evidence is stored in the separate private AES-GCM
coordinator record; status responses never disclose tokens.

This check proves only that the combined endpoint graph loaded and reached
WaterWall's startup marker in an isolated observation window on the exact
installed build. It is not an end-to-end peer-connectivity test, does not
validate public binds/firewall rules/host port conflicts, and does not
independently prove every node type. Privileged listeners and TUN/device nodes
are outside this sandbox profile. The coordinator still has no Commit,
Activate, Start or distributed rollback operation.

## Remaining implementation stages

1. Add an explicit two-host multi-tunnel Commit/Verify, server-first activation, live health checks and compensating rollback workflow for the exact staged generations. Require both exact-build runtime acceptance results first; surface incomplete rollback rather than claiming atomic success across a network partition.
2. Add failure-injection, recovery, rollback and operator-facing UI coverage before enabling distributed activation controls.

The active single-tunnel workflow must remain available until the multi-tunnel
path has passed its separate review and acceptance gates.
