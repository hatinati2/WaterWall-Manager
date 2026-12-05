# Agent pairing and identity foundation

## Status

The repository includes a complete local pairing registry and administrator-controlled pairing UI under **Servers**. The receiving Manager can create a short-lived one-use invitation; the initiating host creates an Ed25519 keypair locally and signs proof-of-possession bound to that Manager ID and invitation. The new `waterwall-manager-agent-enroll` CLI makes this workflow usable without an enrollment network endpoint:

- `identity create` creates the initiating Agent's private key once under the local Manager state directory.
- `prepare` creates a mode-0600 enrollment request using the one-time token and local signature. The request contains only the public key and proof, never the private key.
- `accept` consumes the request on the receiving Manager and creates a `pending_approval` peer.
- After an administrator explicitly approves the peer and grants the exact local endpoint role, `issue-certificate` issues a short-lived Agent client certificate and exports only public certificate/CA trust material for secure out-of-band transfer.

The optional standalone Agent listener and the two-host deployment coordinator are also implemented. The listener requires TLS 1.3 mTLS, validates the exact approved Agent URI identity and replay state, and exposes read-only inspection plus owner-bound deployment operations. The Tunnel Builder can coordinate Prepare, Commit, Verify, server-first activation, TCP health checks and compensating rollback across one local Manager and exactly one remote Manager.

This does **not** make enrollment or certificate delivery automatic. Pairing requests and public trust/certificate files must be transferred through an independently authenticated channel (for example SSH/SCP); the listener must be explicitly started on the receiving Manager, and no firewall rule or persistent Agent systemd service is created. See [Two-server tunnel quickstart](TWO-SERVER-QUICKSTART.md) and [Agent listener](AGENT-LISTENER.md).
## Manager identity and storage

- The Manager receives a stable UUID stored in the Agent registry database.
- The database must live in a dedicated Manager-owned state directory that is not writable by other users.
- The database file is created with mode 0600; an existing file must be a regular file, owned by the Manager service account, and have no group/other permission bits.
- Symlink paths, noncanonical paths and insecure database files are rejected.
- The registry uses SQLite transactions with BEGIN IMMEDIATE so invitation consumption and peer creation are atomic under concurrent requests.
- Only SHA-256 hashes of invitation tokens are stored. The plaintext is returned once at issue time and must never be logged.
- The Manager Agent CA is stored as one PEM bundle at `manager-ca/manager-ca.pem` below the state directory. The subdirectory is mode 0700 and the bundle is mode 0600, owned by the Manager service account. The private key is unencrypted PEM protected by these filesystem permissions; it is never returned by the public provisioning result or certificate-issuance result.
- CA creation is serialized with a Manager-local file lock. Provisioning is idempotent and never replaces an existing bundle; invalid, expired, symlinked, hard-linked or insecure material fails closed. The root is self-signed Ed25519 with a 10-year validity and path length zero.
- The Manager server identity is stored separately in `manager-server-identity/` with a mode-0700 directory and mode-0600 certificate/key files. Its Ed25519 key is generated locally, and the CA-signed certificate is restricted to `serverAuth` with only explicitly supplied DNS/IP Subject Alternative Names. A repeated request reuses the certificate only when the exact SAN set matches and the certificate is still valid; it never replaces identity material automatically.
- The public CA trust certificate is staged separately at `manager-ca/ca-cert.pem`, containing only the CA certificate (no private key), with mode 0644 inside the mode-0700 CA directory. It is local trust material only and is not copied to Agents.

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

## Remaining work

- Add a dedicated, sandboxed systemd service for the Agent listener, with explicit enablement, bounded lifecycle and ownership-verified install/upgrade/uninstall handling. It must remain opt-in and must not open firewall ports automatically.
- Automate enrollment request delivery and public certificate/CA trust distribution without exposing private keys or weakening independent identity verification.
- Back up and rotate the Manager Agent CA; provide deliberate Agent certificate renewal/recovery and Manager server-certificate renewal/rotation.
- Add a guided UI for the local bootstrap and remote peer profile instead of relying on the CLI and manual secure file transfer.
- Complete disposable-host live mTLS/listener and two-host deployment acceptance tests, including disconnect/rollback recovery.
