# Agent protocol v1

## Status

This document, the strict request parser and the local typed dispatcher define a bounded read-only Agent operation contract. `agents/dispatch.py` maps each parsed operation to an existing local inspection function. It accepts no shell commands, filesystem paths, environment variables, arbitrary systemd properties or lifecycle actions. Unit-scoped requests resolve the unit again through local WaterWall service discovery and use only the discovered metadata.

The dispatcher is a local read-only boundary, and an optional standalone TCP listener now wires it to an authenticated TLS 1.3 mTLS server. The listener accepts one length-prefixed protocol request per connection, checks the TLS-verified client certificate against an approved registry peer, persists replay protection, dispatches the operation, and returns a bounded response. It is started only by the explicit `waterwall-manager-agent-server` CLI; it is not started by the installer, Manager panel service, or upgrade. See [Agent mTLS listener](AGENT-LISTENER.md).

The listener is an inbound server component only. There is still no remote enrollment endpoint, Agent outbound connector/daemon, automated trust or certificate distribution, or complete multi-server connection lifecycle. The Manager TLS contexts, Agent CA and server identity are local provisioning primitives; no port or firewall rule is changed automatically.

Agent protocol v1 requests remain read-only and cannot start, stop, restart, reload, install, write a config, change a firewall, or execute a shell command. A separate deployment protocol v1 is described below; it can only stage or cancel a hash-bound, Manager-owned configuration candidate after an independent per-peer administrator grant. It cannot activate Core.

## Request envelope

Every request is a UTF-8 JSON object with these fields:

- `protocol_version`: integer literal `1`.
- `request_id`: UUID-form request identifier.
- `issued_at` and `expires_at`: Unix epoch seconds. The lifetime must be positive and no longer than 60 seconds; the parser permits at most 30 seconds of future clock skew.
- `operation`: one exact operation name from the allowlist below.
- `args`: an operation-specific object. Unknown fields are rejected.

Example:

```json
{
  "protocol_version": 1,
  "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
  "issued_at": 1800000000,
  "expires_at": 1800000030,
  "operation": "waterwall.service.metrics.read",
  "args": {
    "unit": "waterwall.service"
  }
}
```

## TCP transport framing

The optional listener uses one request per TCP/TLS connection:
- 4-byte unsigned big-endian body length;
- exactly one UTF-8 JSON request body, limited to 64 KiB;
- one 4-byte unsigned big-endian response length and JSON response, limited to 256 KiB;
- the server closes the connection after the response.

The listener requires TLS 1.3 and a client certificate. It authenticates the certificate against an approved registry peer and accepts the request ID durably before dispatch. Connections and operations have bounded concurrency and timeouts. Malformed or rejected requests receive only a generic error; the server does not echo the raw request or internal exception.

## Initial operation allowlist

| Operation | Arguments | Intended behavior |
| --- | --- | --- |
| `agent.ping` | none | Report Agent liveness and protocol compatibility |
| `host.metrics.read` | none | Return a bounded point-in-time host resource snapshot |
| `waterwall.runtime.probe` | none | Read the local WaterWall binary version using the documented version probe only |
| `waterwall.services.discover` | none | Discover WaterWall systemd units through read-only metadata |
| `waterwall.service.config.inspect` | `unit` | Return only the existing redacted config-inspection projection |
| `waterwall.service.metrics.read` | `unit` | Return existing bounded cgroup-v2 service counters |
| `waterwall.service.ports.observe` | `unit` | Return existing port-number observations; no owner attribution |

`unit` must be a bounded, syntactically valid `.service` unit name. The request cannot supply a filesystem path, executable path, command, shell fragment, environment variable, PID, cgroup path, or arbitrary systemd property.

## Parser limits and behavior

- Maximum encoded message size: 64 KiB.
- UTF-8 JSON only; duplicate object keys are rejected.
- All models reject unknown fields and use strict types.
- Dependency on an operation outside the allowlist is rejected; there is no generic command operation.
- Invalid, expired, or excessively future-dated requests fail closed.
- The parser returns a typed request object or a generic protocol error. It does not return Pydantic internals or echo caller-supplied secret-like values.

The local dispatcher accepts only an `AuthenticatedAgentRequest` produced by the transport authentication/replay-check path, and rejects peers that are not in approved state. It returns a response envelope containing protocol version, request ID, operation name and result. Encoded responses are capped at 256 KiB; oversized or non-JSON-safe results fail closed rather than being truncated.

The request ID is not, by itself, replay protection. The inbound listener authenticates the TLS-verified Ed25519 certificate against an approved registry peer before dispatch, then atomically persists the request ID per Agent until expiry and rejects duplicates (including concurrent duplicates). It allows at most 4,096 unexpired request IDs per Agent. An outbound Agent daemon/connector is still not implemented.

## Remaining transport and enrollment work

1. Each Agent generates its own unique private key locally. The private key never leaves that host.
2. The Manager issues a cryptographically random, single-use enrollment token with a short expiry (target: 10 minutes). Store only a verifier/hash; bind the token to the intended Manager and consume it atomically.
3. The administrator explicitly approves the new Agent identity and displayed host fingerprint. Enrollment must not create another web administrator.
4. The Agent must initiate an outbound TLS 1.3 mutual-authenticated connection to the Manager. Client/server TLS context builders and the Manager's optional inbound mTLS listener now exist, but the outbound Agent connector is not implemented. The peer certificate's Ed25519 key must match an approved registry fingerprint. The Manager server identity can use a private self-signed CA or an imported externally issued domain certificate; domain certificate issuance/renewal is not automated. Trust distribution for private-CA mode, CA backup/rotation and a live outbound client are still required before cross-host connections can be enabled. These are control-channel certificates, not WaterWall tunnel TlsServer/TlsClient settings; see [certificate choices and WaterWall compatibility](AGENT-TLS-CERTIFICATES.md). Never downgrade to plaintext HTTP.
5. Give each Agent a unique revocable identity. Rotation/revocation must invalidate future sessions and queued requests.
6. Apply per-Agent operation allowlists, bounded message/response sizes, strict time windows, replay protection, connection limits and redacted audit events. The optional listener now enforces the protocol size limits, replay protection, approved-peer check, single-request framing and bounded concurrency for read-only v1 operations.
7. Do not reuse the panel admin password, session cookie, CSRF token, secret URL path or session signing key for Agent authentication.

The HTTP-only panel requirement applies to browser access. It does not permit plaintext Agent-to-Manager transport.

## Future write operations

Remote configuration deployment and remote service lifecycle actions remain absent from Agent protocol v1. The separate deployment prepare contract in [Two-host deployment prepare protocol](AGENT-DEPLOYMENT-PREPARE.md) is accepted by the mTLS listener as a distinct operation family. It exposes only prepare and token-bound cancel, and only for a peer with an explicit local administrator grant for the exact local endpoint role; ordinary Agent approval is not enough. Each receiving Manager rebuilds and validates the topology and stages only its own endpoint through the same local panel boundary. No remote commit, Core service action, arbitrary path, shell or generic command is exposed. Outbound Manager identity/transport and the two-host coordinator remain unimplemented. Never add a generic `exec`, `run_command` or caller-selected path field. Agent-side service discovery and probing are also limited to the remote Manager's ownership-verified Core.


## Pairing and persistent identity

The Manager-local invitation, Ed25519 proof-of-possession and peer approval primitives are documented separately in [Agent pairing and identity](AGENT-PAIRING.md). They remain local library functions only; this protocol is not reachable over a network.
