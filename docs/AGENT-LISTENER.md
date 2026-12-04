# Agent mTLS listener

## Scope

The Manager now has an optional, standalone TCP listener for the read-only Agent protocol v1. It is an inbound server component only. It accepts a request only after a TLS 1.3 mutual-authentication handshake, confirms that the client certificate belongs to an approved registry peer, durably rejects replayed request IDs, and dispatches the request through the typed local read-only dispatcher.

The listener is **not** started by the installer, the panel service, or an upgrade. It has no systemd unit and makes no firewall changes. It exposes no enrollment route and cannot provision a remote Agent. The Agent outbound connector/daemon and secure enrollment/certificate delivery workflow are still missing. Do not expose a production listener or open a public firewall port as a standalone feature.

## Protocol framing and resource limits

- Each TCP connection carries exactly one request and is closed after one response.
- The request is a 4-byte unsigned network-byte-order length followed by one UTF-8 JSON protocol-v1 request.
- Request bodies are limited to 64 KiB; invalid lengths are rejected.
- Responses use the same 4-byte length prefix and are limited to 256 KiB.
- TLS is restricted to TLS 1.3 and the server requires a client certificate.
- The listener processes at most 16 concurrent connections by default, applies bounded read/write/operation timeouts, and does not enable connection reuse.
- Malformed, expired, replayed, unknown, revoked, or unapproved requests fail closed with a generic rejection response. Request payloads and secrets are never logged.

The transport certificate must contain the enrolled Ed25519 public key and the exact Agent URI identity for the approved registry entry. The protocol dispatcher accepts only the transport's authenticated request object and checks the peer's approved status again.

## Explicit manual invocation (development only)

The CLI is installed as `waterwall-manager-agent-server` by the backend package, but must be invoked explicitly under the Manager service account. It requires an IP bind address, a non-privileged TCP port, and at least one DNS/IP name that Agents will use to verify the Manager's TLS certificate.

Example syntax only:

```bash
WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
  waterwall-manager-agent-server \
  --listen-host 10.0.0.10 \
  --listen-port 24786 \
  --ip-address 203.0.113.10
```

Replace the example addresses with the actual private bind address and the DNS name or IP address that the Agent will connect to. Use a private/VPN interface and restrictive peer allowlisting. The command provisions/reuses Manager-owned TLS identity material in the private Manager state directory and prints the public CA trust-file path and server certificate fingerprint. The CA private key never leaves the Manager state directory.

This is not yet an end-to-end deployment procedure: there is no remote Agent enrollment client, no automated trust distribution, and no outbound Agent daemon. Certificate files must not be copied through an untrusted channel. Do not run this command on a public interface until the complete pairing, provisioning, revocation and connection lifecycle is implemented and tested.

## Current limitations

- No remote pairing/enrollment endpoint or Agent bootstrap command.
- No Agent process that stores its own private key and opens an outbound connection to a Manager.
- No live connection retry/backoff, heartbeat, health dashboard, or graceful peer lifecycle management.
- No automatic certificate/CA trust distribution, rotation, or renewal workflow.
- No write/deployment or WaterWall service lifecycle operation is exposed.
