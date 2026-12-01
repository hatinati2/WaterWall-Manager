# Agent pairing and identity foundation

## Status

The current implementation provides local cryptographic and persistent registry primitives plus authenticated administrator API routes for invitation issuance and peer administration. The authenticated frontend peer-management page is available under Servers. It includes TLS 1.3 mutual-authentication context builders, short-lived CA-signed Agent client-certificate issuance for approved registry identities, strict certificate URI/EKU binding and durable request replay checks as library primitives. A Manager-owned Ed25519 CA is provisioned on first explicit use and reused from private state storage. It does not expose an Agent enrollment endpoint, network listener, Agent daemon, remote RPC or a running TLS transport. No host is enrolled or connected by merging this code.

## Manager identity and storage

- The Manager receives a stable UUID stored in the Agent registry database.
- The database must live in a dedicated Manager-owned state directory that is not writable by other users.
- The database file is created with mode 0600; an existing file must be a regular file, owned by the Manager service account, and have no group/other permission bits.
- Symlink paths, noncanonical paths and insecure database files are rejected.
- The registry uses SQLite transactions with BEGIN IMMEDIATE so invitation consumption and peer creation are atomic under concurrent requests.
- Only SHA-256 hashes of invitation tokens are stored. The plaintext is returned once at issue time and must never be logged.\n- The Manager Agent CA is stored as one PEM bundle at `manager-ca/manager-ca.pem` below the state directory. The subdirectory is mode 0700 and the bundle is mode 0600, owned by the Manager service account. The private key is unencrypted PEM protected by these filesystem permissions; it is never returned by the public provisioning result or certificate-issuance result.\n- CA creation is serialized with a Manager-local file lock. Provisioning is idempotent and never replaces an existing bundle; invalid, expired, symlinked, hard-linked or insecure material fails closed. The root is self-signed Ed25519 with a 10-year validity and path length zero.

The systemd unit declares StateDirectory=waterwall-manager with mode 0700 and configures WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager. The API also verifies that the configured directory is canonical, service-owned, and private before opening the registry. This affects future installations/updates only; no running panel or VPS was modified here.

## One-time invitation flow

1. An authenticated administrator creates an invitation from the Servers page or calls POST /api/agents/pairing-invitations (CSRF protected). The UI offers 1, 5 or 10 minute lifetimes.
2. The Manager returns a wwm1. token once. Its default lifetime is 10 minutes and the allowed lifetime is 30–600 seconds.
3. The Agent generates an Ed25519 keypair locally. The private key stays on that Agent and must be saved with owner-only permissions.
4. The Agent presents its public key and signs a domain-separated proof message that binds the Manager UUID, invitation token and public key.
5. The Manager verifies proof-of-possession, invitation expiry, Manager binding and unused status in one database transaction.
6. A successful enrollment consumes the token atomically and creates a peer with status pending_approval. A token cannot enroll a second identity.
7. An authenticated administrator reviews peers through GET /api/agents and explicitly approves a pending peer with POST /api/agents/{agent_id}/approve. Only an approved peer may be considered for future authenticated sessions.
8. The administrator can revoke a pending or approved peer with POST /api/agents/{agent_id}/revoke. Revoked identities remain in the registry for auditability and cannot be re-approved through the pending-only approval operation.

## Peer identity

- Every peer has a Manager-local UUID and a stable sha256: fingerprint of its Ed25519 public key.
- Duplicate public keys are rejected, including keys belonging to pending or revoked peers.
- Registry listing exposes the peer ID, fingerprint, display name, status and timestamps, but never returns raw public key bytes.
- Agent enrollment does not create another panel administrator; the panel remains single-admin.

## Not yet implemented

- A remote Agent enrollment endpoint; the current enrollment proof verification remains a local registry operation.
- Backup and rotation of the Manager CA, Manager server-certificate provisioning, and CA trust distribution to Agents. A first-use CA store and a certificate-issuance wrapper now exist as library primitives only; no administrator endpoint or UI for CA lifecycle has been added.
- Wiring the TLS contexts into a dedicated listener and outbound Agent connector, with connection limits, rate limits and operational shutdown handling.
- Agent daemon packaging, restricted systemd unit and local capability sandbox.
- Typed request dispatch from the protocol-v1 parser to existing local read-only inspection functions.
- Any write/deployment or service lifecycle operations.

The current panel is HTTP-only, but this does not relax the Agent transport requirement: Agent communication must use authenticated encryption and must never downgrade to plaintext. The current implementation deliberately exposes no network enrollment or Agent listener. A future listener must use these TLS contexts and replay checks, load only service-owned certificate material, and pass the live handshake/revocation integration tests before any port is opened.
