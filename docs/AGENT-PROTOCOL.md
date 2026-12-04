# Agent protocol v1

## Status

This document, the strict request parser and the local typed dispatcher define a bounded read-only Agent operation contract. `agents/dispatch.py` maps each parsed operation to an existing local inspection function. It accepts no shell commands, filesystem paths, environment variables, arbitrary systemd properties or lifecycle actions. Unit-scoped requests resolve the unit again through local WaterWall service discovery and use only the discovered metadata.

The dispatcher is a local library boundary, not a network service. It does **not** implement an Agent daemon, network listener, remote enrollment endpoint, certificate issuance/rotation, live TLS connection, or multi-server deployment. TLS 1.3 context builders, peer certificate binding and persistent request-ID replay checks remain transport primitives and are not yet wired to a live listener.

No request in this protocol can start, stop, restart, reload, install, write a config, change a firewall, or execute a shell command.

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

The request ID is not, by itself, replay protection. The transport library now authenticates the TLS-verified Ed25519 certificate against an approved registry peer before parsing, then atomically persists the request ID per Agent until expiry and rejects duplicates (including concurrent duplicates). It allows at most 4,096 unexpired request IDs per Agent. These checks are not yet wired to a listener or Agent daemon.

## Required transport and enrollment before any listener ships

1. Each Agent generates its own unique private key locally. The private key never leaves that host.
2. The Manager issues a cryptographically random, single-use enrollment token with a short expiry (target: 10 minutes). Store only a verifier/hash; bind the token to the intended Manager and consume it atomically.
3. The administrator explicitly approves the new Agent identity and displayed host fingerprint. Enrollment must not create another web administrator.
4. The Agent must initiate an outbound TLS 1.3 mutual-authenticated connection to the Manager. Library contexts now require a client certificate on the Manager side and verify the Manager certificate plus hostname on the Agent side. The peer certificate's Ed25519 key must match an approved registry fingerprint. A short-lived Agent client-certificate signing primitive now exists for approved registry identities. The Manager Agent CA and Manager TLS server identity can be provisioned as local library primitives. The Manager server identity can use a private self-signed CA or an imported externally issued domain certificate; domain certificate issuance/renewal is not automated. The Manager TLS context can be assembled locally with mandatory client-certificate verification, but trust distribution for private-CA mode, CA backup/rotation and a live listener/client are still required before connections can be enabled. These are control-channel certificates, not WaterWall tunnel TlsServer/TlsClient settings; see [certificate choices and WaterWall compatibility](AGENT-TLS-CERTIFICATES.md). Never downgrade to plaintext HTTP.
5. Give each Agent a unique revocable identity. Rotation/revocation must invalidate future sessions and queued requests.
6. Apply per-Agent operation allowlists, bounded message/response sizes, strict time windows, replay protection, connection limits and audit events.
7. Do not reuse the panel admin password, session cookie, CSRF token, secret URL path or session signing key for Agent authentication.

The HTTP-only panel requirement applies to browser access. It does not permit plaintext Agent-to-Manager transport.

## Future write operations

Configuration deployment and service lifecycle actions are intentionally absent from v1. They require a separate versioned operation contract, per-operation authorization, immutable prepare/commit/verify plans, host identity checks, managed-path confinement, backups, idempotency, explicit rollback behavior and failure-injection tests. Never add a generic `exec`, `run_command` or caller-selected path field.


## Pairing and persistent identity

The Manager-local invitation, Ed25519 proof-of-possession and peer approval primitives are documented separately in [Agent pairing and identity](AGENT-PAIRING.md). They remain local library functions only; this protocol is not reachable over a network.
