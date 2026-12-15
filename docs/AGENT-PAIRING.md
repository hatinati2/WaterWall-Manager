# Agent pairing and identity foundation

## Status

The default **Servers** onboarding path uses one short-lived `WWM1.` connection code. The initiating Manager creates its Ed25519 identity locally and signs proof-of-possession bound to the invitation. The code contains a random one-use token, endpoint metadata, role, the public Manager signing certificate and (when available) the existing panel WebSocket fallback endpoint. Both Managers derive the same 32-byte PSK with HKDF-SHA256 and use `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` for a mutually authenticated encrypted exchange. The PSK is never transmitted. The receiving Manager verifies the token and Ed25519 proof, automatically approves the new Agent because creating the invitation is explicit administrator consent, grants only the role recorded in the invitation, and returns the public client certificate plus CA trust. The initiating Manager validates and stores the peer profile automatically. Private keys never leave their own Manager.

The bootstrap operation is deliberately narrow and separate from the existing Agent transport. On the existing public listener port, a fixed `WWMN` preface selects the Noise pairing path; TLS records continue to the loopback-only backend for normal Agent traffic. A peer can reach only the exact `agent.pairing.bootstrap` operation after proving the invitation PSK. All normal Agent inspection and deployment operations still require TLS 1.3 mTLS, the exact approved Agent URI identity and replay validation. Direct TCP is preferred. When it fails, the same signed invitation automatically falls back to the existing panel WebSocket route. Both transports use the same Noise handshake and encrypted payloads. Retrying the same signed exchange after a dropped response is idempotent; a different request cannot reuse the consumed token.

The two-host deployment coordinator remains a separate explicit lifecycle: Prepare, Commit, Verify, server-first Activate, TCP health checks and compensating rollback across one local Manager and exactly one remote Manager. Pairing itself does not write Core files, deploy a tunnel, restart the Core service or change firewall rules. See [Two-server tunnel quickstart](TWO-SERVER-QUICKSTART.md) and [Agent listener](AGENT-LISTENER.md).

The new panel flow does not require SSH/SCP or manual certificate bundles. The prior four-step bundle workflow remains under **Manual pairing and recovery (advanced)** for troubleshooting and compatibility; the `waterwall-manager-agent-enroll` CLI also remains available. The Agent listener is enabled only by the explicit invitation action. No firewall rule is created or modified.
## Manager identity and storage

- The Manager receives a stable UUID stored in the Agent registry database.
- The database must live in a dedicated Manager-owned state directory that is not writable by other users.
- The database file is created with mode 0600; an existing file must be a regular file, owned by the Manager service account, and have no group/other permission bits.
- Symlink paths, noncanonical paths and insecure database files are rejected.
- The registry uses SQLite transactions with BEGIN IMMEDIATE so invitation consumption and peer creation are atomic under concurrent requests.
- The invitation registry stores only SHA-256 token hashes. On the initiating Manager, the exact signed retry request (which necessarily contains the one-use token) is retained in a service-owned mode-0600 file under `agent-pairing/outgoing-attempts/` until certificate import succeeds. This lets a dropped connection resume the same exchange; the file is removed after successful import and is never logged.
- The Manager Agent CA is stored as one PEM bundle at `manager-ca/manager-ca.pem` below the state directory. The subdirectory is mode 0700 and the bundle is mode 0600, owned by the Manager service account. The private key is unencrypted PEM protected by these filesystem permissions; it is never returned by the public provisioning result or certificate-issuance result.
- CA creation is serialized with a Manager-local file lock. Provisioning is idempotent and never replaces an existing bundle; invalid, expired, symlinked, hard-linked or insecure material fails closed. The root is self-signed Ed25519 with a 10-year validity and path length zero.
- The Manager server identity is stored separately in `manager-server-identity/` with a mode-0700 directory and mode-0600 certificate/key files. Its Ed25519 key is generated locally, and the CA-signed certificate is restricted to `serverAuth` with only explicitly supplied DNS/IP Subject Alternative Names. A repeated request reuses the certificate only when the exact SAN set matches and the certificate is still valid; it never replaces identity material automatically.
- The public CA trust certificate is staged separately at `manager-ca/ca-cert.pem`, containing only the CA certificate (no private key), with mode 0644 inside the mode-0700 CA directory. It is local trust material only and is not copied to Agents.

The systemd unit declares StateDirectory=waterwall-manager with mode 0700 and configures WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager. The API also verifies that the configured directory is canonical, service-owned, and private before opening the registry. This affects future installations/updates only; no running panel or VPS was modified here.

## Recovering after an accidental revoke

Revocation is intentionally irreversible: revoked Agent rows remain in the
receiving Manager's registry for auditability, and an Agent fingerprint cannot
be enrolled again on that Manager. Creating another invitation while the
joining Manager still uses the same local Agent key will therefore not restore
the connection.

To pair again, rotate the **local Agent identity on the Manager that will enter
the new connection code**. Run this as the dedicated Manager account:

```bash
sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  /opt/waterwall-manager/venv/bin/waterwall-manager-agent-enroll identity rotate --confirm
```

The command creates a new Ed25519 Agent key and atomically replaces only
`agent-identity/agent-key.pem`. The previous private key is preserved in the
private `agent-identity/retired/` directory, with owner-only permissions. It
does not delete revoked registry rows, change the Manager UUID or Agent CA,
remove outbound peer profiles, restart Core, change tunnels, or modify firewall
rules. Existing outbound profiles keep their own credentials; the new pairing
creates a separate profile ID.

After rotation, create a **fresh** one-time invitation on the receiving Manager
and connect from the Manager whose identity was rotated. Do not retry a code
or signed pairing attempt created before rotation. For a reverse-direction
pairing, rotate the local Agent identity on that other initiating Manager too.

## One-time connection-code flow

1. An authenticated administrator on the receiving Manager creates an invitation from **Servers → Create a code**. The panel defaults to a five-minute lifetime and creates the existing Manager-owned Agent listener on the explicitly selected TCP endpoint.
2. The API returns a `WWM1.` code containing the one-use token, listener endpoint, endpoint role, validity window and public Manager CA certificate. It contains no private key. Treat the full code as a temporary password and transfer it privately.
3. The initiating Manager submits the code to `POST /api/agents/pairing/connect` (authenticated and CSRF protected). It creates or reuses its local Ed25519 identity and a signed request. The private key remains in the initiating Manager's protected state directory.
4. The initiating Manager derives the invitation PSK and first attempts the advertised TCP endpoint using Noise NNpsk0. The Noise prologue binds the Manager ID and invitation ID. If the direct TCP exchange cannot complete, the initiating Manager automatically uses the signed WebSocket fallback on the existing panel route. The invitation token itself is never sent as a network message.
5. The listener routes the `WWMN` preface to the bounded Noise pairing handler. Only after a successful Noise handshake can the exact `agent.pairing.bootstrap` envelope be decrypted and processed. It verifies the invitation token, Manager binding, Ed25519 proof and signed exchange ID. It cannot reach the regular Agent dispatcher or Core lifecycle handlers.
6. Creating the invitation is the administrator's explicit consent to enrollment. The receiver atomically consumes the token, registers and approves the Agent, and grants only the endpoint role encoded in the invitation. The receiver issues a client certificate for the exact enrolled public key and returns only the public certificate and public CA.
7. The initiating Manager validates the certificate chain and its local public-key fingerprint, configures the outbound peer profile and removes the persisted retry request. The remote Manager role is known from the invitation; Tunnel Builder infers the complementary local role.
8. A lost response can be retried using the exact same signed exchange and identity. The receiver resumes only if the existing Agent, origin Manager, exchange ID, listener and role all match. A new request cannot reuse an already consumed token. Expired invitations must be recreated.
9. Either Manager can revoke its Agent peer through `POST /api/agents/{agent_id}/revoke`. Revoked identities remain in the registry for auditability.

The listener never changes firewall rules or adds a public port. The selected TCP endpoint is the preferred path; the existing panel WebSocket route is used automatically when direct TCP cannot complete. The quick flow establishes a peer profile only; it does not compile, deploy or activate a WaterWall Core tunnel.

## Peer identity

- Every peer has a Manager-local UUID and a stable sha256: fingerprint of its Ed25519 public key.
- Duplicate public keys are rejected, including keys belonging to pending or revoked peers.
- Registry listing exposes the peer ID, fingerprint, display name, status and timestamps, but never returns raw public key bytes.
- Agent enrollment does not create another panel administrator; the panel remains single-admin.

## Remaining work

- Back up and rotate the Manager Agent CA; provide deliberate Agent certificate renewal/recovery and Manager server-certificate renewal/rotation.
- Complete disposable-host live two-Manager Noise acceptance over direct TCP and panel WebSocket fallback, including invalid/expired code, wrong PSK, dropped-response retry, revocation and concurrent-token tests.
- Complete two-host deployment acceptance on an isolated staging pair, including application-level proxy validation and exact rollback recovery.
