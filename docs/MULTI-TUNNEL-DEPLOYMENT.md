# Multi-tunnel deployment contract

## Scope of this increment

This increment defines the first versioned contract for coordinating a saved
multi-tunnel design set between two independently managed WaterWall Manager
instances. It is intentionally limited to protocol models, canonical content
fingerprints and automated contract tests.

It does **not** dispatch protocol v2 over the Agent listener, stage a Core
candidate, write a Core manifest, commit or activate a generation, change a
systemd service, or deploy anything to another host. The existing protocol v1
and single-tunnel deployment workflow remain unchanged.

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
- An optional strict boolean indicating that isolated runtime validation is
  skipped. It defaults to false and remains a warning-bearing decision for any
  future workflow; it does not turn a skipped check into a successful check.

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

## Remaining implementation stages

1. Add authenticated mTLS dispatch for the v2 manifest-only prepare/cancel
   operations, with strict opposite-role grants, replay protection, peer
   identity checks, receipt validation and encrypted recovery records.
2. Coordinate matching prepared generations on both Managers; verify the
   shared manifest digest, role-specific generation receipts and exact Core
   binary fingerprints before presenting an explicit commit decision.
3. Add two-host commit/verify, server-first activation, health checks and
   compensating rollback for the exact multi-tunnel generation on both
   Managers. Surface incomplete rollback rather than claiming atomic success
   across a network partition.
4. Add contract, failure-path, rollback and GitHub Actions coverage before any
   operator-facing deployment controls are enabled.

The active single-tunnel workflow must remain available until the multi-tunnel
path has passed its separate review and acceptance gates.
