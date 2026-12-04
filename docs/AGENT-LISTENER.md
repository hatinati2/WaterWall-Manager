# Agent mTLS listener and Manager-to-Manager prepare

## Scope

The optional standalone TCP listener accepts two separate authenticated operation families:

1. Agent protocol v1: read-only host and Manager-owned Core inspection.
2. Deployment protocol v1: only role-scoped waterwall.config.prepare and token-bound waterwall.config.prepare.cancel.

Both families require TLS 1.3 mutual authentication. The listener verifies the TLS client certificate against an approved Agent registry identity, checks the exact Agent URI SAN, and durably rejects replayed request IDs. Deployment operations additionally require a separately granted, revocable permission for the exact local endpoint role (client or server). Approval of an Agent alone never authorizes deployment preparation.

The deployment receiver delegates Prepare to the same local Manager Core lifecycle boundary used by the panel. It validates the strict topology blueprint, rebuilds both endpoint graphs, validates the pair, checks only the selected local endpoint's listener ports, runs isolated startup validation, and stages only a short-lived candidate owned by this Manager. Cancel accepts only the candidate UUID and its one-time preparation token. It cannot activate Core.

The listener exposes no generic command, shell, arbitrary path, service/PID, firewall, commit, start, stop, restart, or host-wide resource discovery operation. It never imports or adopts tunnels that were not created and registered by this Manager.

## Protocol framing and resource limits

- Each TCP connection carries exactly one request and is closed after one response.
- The frame is a 4-byte unsigned big-endian length followed by one UTF-8 JSON object.
- Agent v1 request bodies are limited to 64 KiB.
- Deployment v1 request bodies are limited to 32 KiB.
- Responses are limited to 256 KiB.
- TLS is restricted to TLS 1.3; client certificates are mandatory.
- The listener applies bounded connection concurrency and read/write/operation timeouts.
- Duplicate JSON keys, unknown fields, invalid time windows, replayed IDs, unapproved/revoked peers, absent per-role deployment grants, malformed responses, and ownership failures fail closed.
- Raw request payloads, credentials and one-time tokens are not logged.

The outbound Manager client verifies the configured server hostname and trust chain, and presents the Agent client certificate stored in the selected local peer profile. The receiving Manager independently validates the enrolled Agent identity and deployment permission.

## Administrator-controlled deployment permission

Pairing approval and deployment permission are separate controls. For one approved peer, a local administrator can grant only one local role with:

POST /api/agents/{agent_id}/deployment-permission

Exact body:

    {
      "enabled": true,
      "local_role": "server"
    }

The only allowed fields are enabled and local_role. Use enabled=false to revoke that exact role. The read endpoint returns client_role_authorized and server_role_authorized separately. A server grant cannot prepare the client graph.

All panel routes retain the Manager's existing administrator-session and CSRF protections.

## Explicit manual invocation (development / controlled deployment only)

The CLI is installed as waterwall-manager-agent-server, but the listener is not started by the installer, panel service or upgrade. It has no systemd unit and makes no firewall changes. Start it only under the Manager service account, on a private/VPN bind address, after peer enrollment, certificate provisioning and per-role permission have been completed.

Example syntax:

    WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
      waterwall-manager-agent-server \
      --listen-host 10.0.0.10 \
      --listen-port 24786 \
      --ip-address 203.0.113.10

Replace the example bind address and TLS SAN with the actual private interface and certificate name. Do not expose the listener on a public interface without a separate network/firewall review.

## Manager-initiated outbound prepare

The initiating panel is one endpoint of the two-host tunnel. It stages its own endpoint with its own Core ownership marker and contacts exactly one configured remote Manager profile for the opposite endpoint. This does not require a third Manager or a self-connection.

A local administrator provisions the outbound profile with waterwall-manager-agent-peer configure. The command copies already-issued credentials into the Manager's private state directory; private keys are never sent through the panel API. Profiles pin one remote Manager ID, Agent ID, target role, destination host/port, TLS server name, certificate identity, and server trust mode. Profile IDs are immutable; the panel API accepts only a profile ID, never a caller-supplied host, URL, path, key or certificate.

The panel coordinator exposes:

- GET /api/agents/outbound-peers: safe metadata for the exact locally provisioned profiles.
- POST /api/core/config/deployment/prepare: prepare this Manager's selected local role and the one opposite-role remote profile.
- GET /api/core/config/deployments/{deployment_id}: non-secret status for one deployment.
- POST /api/core/config/deployments/{deployment_id}/cancel: cancel the exact local and remote candidates recorded for that deployment.

Both candidate receipts must match the deployment UUID and canonical topology digest, identify opposite roles and distinct candidate IDs, and report the same Core version. A timeout or invalid remote identity is reported as an unknown outcome, not a confirmed failure. Any known candidate is cancelled with its one-time token; an unknown remote candidate is bounded by the receiver's automatic candidate expiry. Cleanup failures are retained in an encrypted local record for retry.

Prepare never changes active config/history or starts/stops/restarts Core. There is no Commit operation in this protocol step.

See AGENT-OUTBOUND-PEERS.md and AGENT-DEPLOYMENT-PREPARE.md.

## Remaining limitations

- Enrollment/pairing and certificate delivery are not automated; approved Agent identities and their private credentials must already be provisioned securely.
- The remote Agent client certificate must be issued for the exact enrolled Agent URI identity by the receiving Manager's Agent CA. Its matching private key must stay on the initiating Manager in the private peer profile.
- For private server TLS, provision the remote Manager's server CA separately from the Agent client certificate issuer. System-trust server certificates are also supported with hostname verification.
- There is no persistent autonomous Agent daemon, automatic trust distribution, CA backup/rotation, certificate renewal, or ACME issuance workflow.
- The listener remains an explicit standalone process. No firewall rule or service unit is created automatically.
- Commit, activation, rollback across hosts and Core service actions are not part of deployment protocol v1.
