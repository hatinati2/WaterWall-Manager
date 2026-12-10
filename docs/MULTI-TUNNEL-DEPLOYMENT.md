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

A prepared v2 receipt is defined for the next implementation stage. It binds
the candidate ID, generation ID, local role, manifest digest, Core config
digest, tunnel count, exact WaterWall version and one-time prepare token.
Receipts are strictly validated and bounded to the existing maximum
prepared-candidate lifetime.

## Privacy and compatibility

No endpoint graph, node setting, password, private key, prepare token, path,
remote host or command is included in the manifest request. The one-time token
appears only in the prepared receipt after a future staging operation, not in
the manifest itself.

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

## Remaining implementation stages

1. Stage one complete hash-bound multi-tunnel candidate per Manager, including
   combined listener-conflict checks, exact Core-version binding and
   generation receipts. Preparing must not change the active Core config or
   service state.
3. Add authenticated mTLS dispatch for the new v2 operation with strict role
   authorization, replay protection, cancellation and encrypted recovery
   records.
4. Add explicit two-host commit, verify, server-first activation, health checks
   and compensating rollback for the exact multi-tunnel generation on both
   Managers. Surface incomplete rollback rather than claiming atomic success
   across a network partition.
5. Add contract, failure-path, rollback and GitHub Actions coverage before any
   operator-facing deployment controls are enabled.

The active single-tunnel workflow must remain available until the multi-tunnel
path has passed its separate review and acceptance gates.
