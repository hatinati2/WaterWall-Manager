# Agent pairing and identity foundation

## Status

The current implementation provides local cryptographic and persistent registry primitives only. It does not expose a pairing API, a network listener, an Agent daemon, remote RPC, TLS/mTLS transport, or a frontend peer-management screen. No host is enrolled or connected by merging this code.

## Manager identity and storage

- The Manager receives a stable UUID stored in the Agent registry database.
- The database must live in a dedicated Manager-owned state directory that is not writable by other users.
- The database file is created with mode 0600; an existing file must be a regular file, owned by the Manager service account, and have no group/other permission bits.
- Symlink paths, noncanonical paths and insecure database files are rejected.
- The registry uses SQLite transactions with BEGIN IMMEDIATE so invitation consumption and peer creation are atomic under concurrent requests.
- Only SHA-256 hashes of invitation tokens are stored. The plaintext is returned once at issue time and must never be logged.

A future installer change must create and own the state directory for the Manager service account before any API endpoint uses this registry. The current installer and running panel are not modified by this feature.

## One-time invitation flow

1. An authenticated administrator requests a pairing invitation.
2. The Manager returns a wwm1. token once. Its default lifetime is 10 minutes and the allowed lifetime is 30–600 seconds.
3. The Agent generates an Ed25519 keypair locally. The private key stays on that Agent and must be saved with owner-only permissions.
4. The Agent presents its public key and signs a domain-separated proof message that binds the Manager UUID, invitation token and public key.
5. The Manager verifies proof-of-possession, invitation expiry, Manager binding and unused status in one database transaction.
6. A successful enrollment consumes the token atomically and creates a peer with status pending_approval. A token cannot enroll a second identity.
7. The administrator reviews the Agent fingerprint and explicitly approves or rejects the pending peer. Only an approved peer may be considered for future authenticated sessions.
8. The administrator can revoke a pending or approved peer. Revoked identities remain in the registry for auditability and cannot be re-approved through the pending-only approval operation.

## Peer identity

- Every peer has a Manager-local UUID and a stable sha256: fingerprint of its Ed25519 public key.
- Duplicate public keys are rejected, including keys belonging to pending or revoked peers.
- Registry listing exposes the peer ID, fingerprint, display name, status and timestamps, but never returns raw public key bytes.
- Agent enrollment does not create another panel administrator; the panel remains single-admin.

## Not yet implemented

- Authenticated API routes and frontend UI for issuing tokens, reviewing pending peers, approving or revoking them.
- Outbound Agent-to-Manager TLS 1.3 mutual authentication and certificate/trust management.
- Durable per-Agent replay tracking, session rotation/revocation enforcement and response signing.
- Agent daemon packaging, restricted systemd unit and local capability sandbox.
- Typed request dispatch from the protocol-v1 parser to existing local read-only inspection functions.
- Any write/deployment or service lifecycle operations.

The current panel is HTTP-only, but this does not relax the Agent transport requirement: Agent communication must use authenticated encryption and must never downgrade to plaintext. The enrollment primitives must not be exposed over the network until the transport and replay controls are implemented and tested.
