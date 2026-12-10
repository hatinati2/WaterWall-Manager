# Agent protocol v1

## Status

Agent protocol v1 defines a bounded, strict, read-only operation contract. Its request parser and local typed dispatcher do not accept shell commands, filesystem paths, environment variables, arbitrary systemd properties or lifecycle actions. Unit-scoped requests are limited to metadata from the local Manager's ownership-verified Core runtime.

An optional standalone TCP listener accepts protocol v1 over TLS 1.3 mutual authentication. It verifies the client certificate against an approved registry peer, validates the exact Agent URI SAN, durably records request IDs to reject replay, and dispatches only the typed read-only allowlist. It is started only by the explicit waterwall-manager-agent-server CLI; it is not started by the installer, panel service or upgrade. See AGENT-LISTENER.md.

## Read-only request envelope

Every Agent v1 request is UTF-8 JSON with:

- protocol_version: integer literal 1.
- request_id: UUID-form request identifier.
- issued_at and expires_at: Unix epoch seconds; positive lifetime no longer than 60 seconds and at most 30 seconds of future clock skew.
- operation: one exact operation name from the allowlist below.
- args: operation-specific object; unknown fields are rejected.

The request is one 4-byte unsigned big-endian length followed by one JSON body, limited to 64 KiB. The response has the same framing and is limited to 256 KiB. One connection carries one request and is closed after the response.

## Initial read-only operation allowlist

| Operation | Arguments | Intended behavior |
| --- | --- | --- |
| agent.ping | none | Report Agent liveness and protocol compatibility |
| host.metrics.read | none | Return a bounded point-in-time host resource snapshot |
| waterwall.runtime.probe | none | Read the local Manager-owned WaterWall binary version using the documented version probe only |
| waterwall.services.discover | none | Discover only the local Manager-owned Core service metadata |
| waterwall.service.config.inspect | unit | Return the existing redacted config-inspection projection |
| waterwall.service.metrics.read | unit | Return existing bounded cgroup-v2 service counters |
| waterwall.service.ports.observe | unit | Return existing port-number observations; no owner attribution |

unit must be a bounded, syntactically valid .service unit name. The request cannot supply a path, executable, command, shell fragment, environment variable, PID, cgroup path or arbitrary systemd property.

## Separate deployment protocol v1

Deployment protocol v1 is not an extension of the Agent v1 read-only allowlist. It is a second, strict operation family carried over the same authenticated TLS 1.3 mTLS listener:

- waterwall.config.prepare: accepts a deployment UUID, request UUID, short validity window, one explicit local_role, and a strict high-level topology blueprint. It rebuilds and validates the topology locally and stages only the receiver's own Manager-owned endpoint candidate.
- waterwall.config.prepare.cancel: cancels only the specified candidate using that candidate's one-time prepare token.
- waterwall.config.commit: installs the exact prepared candidate into this Manager's active config slot while its dedicated Core service is stopped.
- waterwall.config.verify: confirms the exact deployment/candidate/role and config/nodes hashes remain active and Core is stopped.
- waterwall.config.activate: starts only this Manager's fixed Core service for that exact committed candidate.
- waterwall.config.health: confirms this Manager-owned service and its configured TCP listener and target are reachable.
- waterwall.config.rollback: stops only this Manager's fixed Core service and restores the previous Manager-owned generation or removes the first newly committed generation.

The receiver requires the peer to be approved and to have an independent administrator grant for the exact requested local role. Ordinary pairing approval is not enough. A client-role grant does not authorize server operations and vice versa. Every mutating request is also bound to the exact deployment UUID, candidate UUID, local role and one-time Prepare token.

A successful Prepare response includes the receiver's Manager UUID and a strict receipt: request/deployment/candidate UUIDs, local role, topology/config/nodes hashes, Core version, prepared/expiry timestamps, and one-time token. The token is returned only over the authenticated channel. The receiver stores only its token verifier; the initiating Manager stores the one-time token only inside its owner-only AES-GCM encrypted coordinator record.

The prepare operation cannot activate the candidate, replace active config/history, start/stop/restart Core, change firewall rules, execute a shell, or access an arbitrary path. It validates both generated graphs but stages only its own explicitly requested endpoint.

## Separate multi-tunnel deployment protocol v2

Protocol v2 is a separate mTLS deployment family for coordinating references
to saved multi-tunnel drafts. It does not change the read-only Agent v1 or the
single-tunnel deployment v1 contracts.

- `waterwall.multi_tunnel.prepare` carries a deployment UUID, request UUID,
  short validity window, explicit local role, and a bounded manifest of tunnel
  names plus canonical design SHA-256 fingerprints. It never carries graphs,
  node settings, credentials, private keys or filesystem paths.
- The receiving Manager authenticates the enrolled Agent certificate first,
  durably accepts the request ID for replay protection, checks the explicit
  deployment grant for exactly the requested local role, resolves the manifest
  against its own private saved-draft library, recompiles every Client/Server
  pair, and stages only its local endpoint graphs in the root-owned candidate
  directory.
- The prepared receipt returns the receiver Manager UUID, request/deployment/
  candidate/generation IDs, local role, manifest and role-specific generation
  hashes, Core wrapper hash, tunnel count, exact WaterWall version and exact
  installed Core binary SHA-256, prepared/expiry timestamps and one-time token.
  The token is returned only over the authenticated mTLS channel and is
  persisted by the root helper only as a verifier hash.
- `waterwall.multi_tunnel.prepare.cancel` is bound to the exact candidate,
  generation, deployment, local role, manifest/generation hashes and one-time
  prepare token. The receiver verifies the active candidate or a matching
  bounded cancellation tombstone before acknowledging cancellation. A lost
  Cancel response can therefore be retried with a fresh request ID without
  touching a newer candidate.
- Both operations require an approved peer and the independent administrator
  deployment grant for the exact local endpoint role. Ordinary pairing
  approval is insufficient. V1 and v2 share the same approved certificate
  identity and durable Agent request-ID replay protection.

The initiating Manager now has a separate prepare-only coordinator at
`POST /api/core/multi-tunnel/deployment/prepare`. It stages its
own endpoint, sends one opposite-role v2 Prepare over the fixed outbound mTLS
profile, verifies the remote Manager identity and matching manifest/version,
and stores both strict receipts and one-time cancellation tokens in a
private AES-GCM encrypted coordinator record. The two role-specific generation
hashes and the exact binary SHA-256 for each Manager are retained separately;
binary hashes need not be equal across different CPU architectures.

The coordinator exposes sanitized status through
`GET /api/core/multi-tunnel/deployments/{deployment_id}` and retryable
exact-generation cancellation through
`POST /api/core/multi-tunnel/deployments/{deployment_id}/cancel`.
Unknown remote outcomes are explicit and bounded by candidate expiry. Public
status never returns Prepare tokens.

V2 remains Prepare/Cancel only. A paired prepared result has not passed the
separate exact-build runtime acceptance gate and does not permit Commit,
Activate, Core Start, health claims or distributed rollback. The existing
single-tunnel deployment v1 flow remains unchanged.

## Manager-initiated two-host prepare

The panel initiating a tunnel is itself one endpoint; it prepares its local Core through the existing local Manager lifecycle boundary. It then contacts exactly one opposite-role remote Manager using a fixed outbound peer profile installed by the local CLI. The profile pins the remote Manager ID, Agent ID, role, host, port, TLS hostname, local Agent client certificate and server trust material.

The coordinator verifies the remote Manager ID from the authenticated response, request ID, operation, deployment ID, opposite role, canonical topology digest, distinct candidate IDs and matching Core versions. It records both receipts and their tokens encrypted at rest. Status responses never expose tokens or private-key/certificate paths.

The coordinator reports prepared only when both the local and remote candidates are verified. Known candidates are cancelled with their exact ID and one-time token when a pair cannot be accepted. A network timeout or identity mismatch is an unknown remote outcome, not proof that no candidate exists; unknown outcomes are exposed explicitly and bounded by the receiver's automatic candidate TTL. Cleanup failures can be retried using the encrypted record. There is no third Manager and no peer self-pairing.

API surfaces:

- GET /api/agents/outbound-peers
- POST /api/core/config/deployment/prepare with exactly deployment_id, topology, local_role, and remote_profile_id (prepare-only, no activation)
- POST /api/core/multi-tunnel/deployment/prepare with exactly deployment_id, manifest, local_role, remote_profile_id and optional timeout_seconds (v2 prepare-only)
- GET /api/core/multi-tunnel/deployments/{deployment_id}
- POST /api/core/multi-tunnel/deployments/{deployment_id}/cancel
- POST /api/core/config/deployment/deploy with exactly deployment_id, topology, local_role, and remote_profile_id (complete coordinated workflow)
- GET /api/core/config/deployments/{deployment_id}
- POST /api/core/config/deployments/{deployment_id}/cancel
- POST /api/core/config/deployments/{deployment_id}/rollback (retry an incomplete compensation)

All remain behind the panel's administrator session and CSRF controls.

## Pairing, provisioning and remaining transport work

Pairing invitations, Ed25519 proof-of-possession, explicit approval/revocation, Agent certificate issuance, the inbound mTLS listener, local outbound peer-profile provisioning and the one-local/one-remote coordinator exist as separate pieces.

There is still no automatic remote enrollment endpoint, Agent daemon, background outbound connection, heartbeat, automatic trust distribution, CA backup/rotation or certificate renewal. Peer credentials must be provisioned securely out of band. The listener is started explicitly; no firewall rule or systemd unit is added automatically.

Never reuse the panel admin password, session cookie, CSRF token, secret URL path or session signing key for Agent authentication. Never downgrade Agent transport to plaintext HTTP. These are control-channel identities, not WaterWall tunnel TlsServer/TlsClient configuration; see AGENT-TLS-CERTIFICATES.md.

## Ownership and coordinated activation

Each Manager may stage, commit, verify, activate, health-check or roll back only the Core resources it created and registered itself. Missing or invalid ownership is a hard deny. Every operation is tied to the exact deployment UUID, candidate UUID, local role and one-time Prepare token. The deployment coordinator must never enumerate or adopt unrelated host tunnels or target a remote resource by a name/path supplied in a request.

Commit occurs on both stopped Managers before verification and activation. The server role is activated first, then the client. Both peers must return their owner-bound service/listener/target health receipts before the coordinator reports active. A failure triggers compensating rollback for both exact candidates. Since a network partition can prevent a remote rollback acknowledgement, the system reports rollback_required and retains only that deployment's encrypted one-time capability for explicit retry; it never claims distributed atomicity while a peer is unreachable.

The protocol still has no generic service lifecycle action, arbitrary shell, filesystem path, host-wide resource discovery or firewall mutation. Agent permissions do not authorize any unrelated resource.

The Manager-local invitation, Ed25519 proof-of-possession and peer approval primitives are documented in AGENT-PAIRING.md.


## Multi-tunnel v2 lifecycle message contract

The v2 envelope reserves five exact-generation lifecycle operations:
`waterwall.multi_tunnel.commit`, `verify`, `activate`, `health` and
`rollback`. Each message is bound to the deployment UUID, candidate UUID,
generation UUID, endpoint role, canonical manifest and generation SHA-256
fingerprints, and the one-time Prepare capability. The strict parser rejects
unknown fields, unknown operations, non-canonical IDs, invalid digests,
incorrect roles, malformed capabilities and expired requests.

The receiver-side dispatcher and root helper now implement all five
operations. Each command is passed through a fixed allow-listed helper bridge;
the one-time Prepare token travels through the private helper input channel,
not command-line arguments. Before any operation, the helper verifies the
exact candidate, deployment, generation UUID, manifest digest, generation
digest, endpoint role and token against its root-owned deployment record.

The paired two-host coordinator does not yet invoke these operations. This is
therefore not a complete or user-triggered multi-tunnel deployment workflow.
The next stage must persist both exact receipts and encrypted recovery evidence,
Commit both endpoints while stopped, Verify both, Activate Server before Client,
and perform health checks and compensating exact-generation Rollback on both
Managers. It must surface rollback_required when a peer is unreachable; it
must never claim atomic success across a network partition.

Runtime acceptance uses only the actual Manager-owned Core service and its
configured listener/connector checks. It does not use Bubblewrap, a Sandbox or
a second disposable Core process. Commit/Activate are live service operations
that may interrupt the current tunnel and require an operator-approved
maintenance window; no operation is run automatically by this message contract.
