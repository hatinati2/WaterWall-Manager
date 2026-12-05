# Agent mTLS listener and coordinated two-host deployment

## Scope

The optional Agent listener systemd service accepts two separate authenticated operation families:

1. Agent protocol v1: read-only host and Manager-owned Core inspection.
2. Deployment protocol v1: role-scoped Prepare/Cancel plus owner-bound Commit, Verify, Activate, Health and Rollback.

Both families require TLS 1.3 mutual authentication. The listener verifies the TLS client certificate against an approved Agent registry identity, checks the exact Agent URI SAN, and durably rejects replayed request IDs. Every deployment operation additionally requires a separately granted, revocable permission for the exact local endpoint role (client or server). Approval of an Agent alone never authorizes deployment.

The deployment receiver delegates Prepare to the same local Manager Core lifecycle boundary used by the panel. It validates the strict topology blueprint, rebuilds both endpoint graphs, validates the pair, checks only the selected local endpoint's listener ports, runs isolated startup validation, and stages only a short-lived candidate owned by this Manager. Subsequent Commit, Verify, Activate, Health and Rollback operations must present the exact deployment UUID, candidate UUID, local role and one-time Prepare token.

The listener exposes no generic command, shell, arbitrary path, caller-selected service/PID, firewall operation or host-wide resource discovery. Commit and activation can reach only the Manager's fixed Core config paths and dedicated waterwall-manager-core.service unit through exact owner-bound candidate operations. It never imports or adopts tunnels that were not created and registered by this Manager.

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

The only allowed fields are enabled and local_role. Use enabled=false to revoke that exact role. The read endpoint returns client_role_authorized and server_role_authorized separately. A server grant cannot operate on a client candidate.

All panel routes retain the Manager's existing administrator-session and CSRF protections.

## Opt-in persistent systemd listener

The Manager installer and upgrader install the fixed `waterwall-manager-agent.service` systemd unit, but deliberately leave it **disabled and inactive**. No listener is started and no firewall rule is created automatically. The unit runs as `waterwall-manager`, uses the private Manager state directory, and applies a systemd security sandbox. It reads only the fixed mode-0600 `/var/lib/waterwall-manager/agent-listener.json` configuration.

After enrollment, certificate provisioning and the exact per-role deployment grant are complete, create the listener configuration on the receiving Manager. Prefer a private/VPN address for the bind:

    sudo -u waterwall-manager env WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
      /opt/waterwall-manager/venv/bin/waterwall-manager-agent-server \
      --write-config \
      --listen-host 10.0.0.10 \
      --listen-port 24786 \
      --ip-address 203.0.113.10

For a DNS TLS identity, use `--dns-name manager.example.test` instead of `--ip-address`. The chosen IP/DNS name must be the same identity the initiating peer profile uses as its TLS server name. The command stores no credential material and does not start the service.

After explicitly allowing only the initiating server's source IP (or the VPN peer) to reach this port in the provider/network firewall, enable and start the listener:

    sudo systemctl enable --now waterwall-manager-agent.service
    sudo systemctl is-active waterwall-manager-agent.service

It now survives SSH logout and will start on boot while enabled. To stop it and disable automatic startup:

    sudo systemctl disable --now waterwall-manager-agent.service

To change an existing private listener configuration, stop the unit first and then explicitly replace the config with `--write-config --replace-config`. Never bind to a public interface without restricting the source addresses at the network firewall.

The original foreground CLI remains available for controlled development/testing:

    WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
      waterwall-manager-agent-server \
      --listen-host 10.0.0.10 \
      --listen-port 24786 \
      --ip-address 203.0.113.10

Enrollment and certificate issue/transfer remain manual and out-of-band; see [Two-server tunnel quickstart](TWO-SERVER-QUICKSTART.md).

## Manager-initiated outbound prepare

The initiating panel is one endpoint of the two-host tunnel. It stages its own endpoint with its own Core ownership marker and contacts exactly one configured remote Manager profile for the opposite endpoint. This does not require a third Manager or a self-connection.

A local administrator provisions the outbound profile with waterwall-manager-agent-peer configure. The command copies already-issued credentials into the Manager's private state directory; private keys are never sent through the panel API. Profiles pin one remote Manager ID, Agent ID, target role, destination host/port, TLS server name, certificate identity, and server trust mode. Profile IDs are immutable; the panel API accepts only a profile ID, never a caller-supplied host, URL, path, key or certificate.

The panel coordinator exposes:

- GET /api/agents/outbound-peers: safe metadata for the exact locally provisioned profiles.
- POST /api/core/config/deployment/prepare: prepare-only path; it does not activate either endpoint.
- POST /api/core/config/deployment/deploy: complete coordinated Prepare, Commit, Verify, server-first activation, per-peer TCP health checks and compensating Rollback.
- GET /api/core/config/deployments/{deployment_id}: non-secret status for one deployment.
- POST /api/core/config/deployments/{deployment_id}/cancel: cancel exact prepared candidates before Commit.
- POST /api/core/config/deployments/{deployment_id}/rollback: retry only an incomplete exact deployment rollback.

Both candidate receipts must match the deployment UUID and canonical topology digest, identify opposite roles and distinct candidate IDs, and report the same Core version. A timeout or invalid remote identity is reported as an unknown outcome, not a confirmed failure. Any known candidate is cancelled with its one-time token; an unknown remote candidate is bounded by the receiver's automatic candidate expiry. Cleanup failures are retained in an encrypted local record for retry.

The prepare-only endpoint never changes active config/history or starts/stops/restarts Core. The deploy endpoint commits both exact candidates while stopped, verifies ownership and hashes on both peers, activates the server before the client, and probes the Manager-owned service/listener/target on both endpoints. A failure triggers reverse-order compensating rollback. If the remote peer cannot be reached, the initiating panel reports rollback_required and offers a retry for the same deployment instead of claiming distributed atomicity.

See AGENT-OUTBOUND-PEERS.md and AGENT-DEPLOYMENT-PREPARE.md.

## Remaining limitations

- Enrollment/pairing and certificate delivery are not automated; approved Agent identities and their private credentials must already be provisioned securely.
- The remote Agent client certificate must be issued for the exact enrolled Agent URI identity by the receiving Manager's Agent CA. Its matching private key must stay on the initiating Manager in the private peer profile.
- For private server TLS, provision the remote Manager's server CA separately from the Agent client certificate issuer. System-trust server certificates are also supported with hostname verification.
- The opt-in systemd listener is local to one Manager; enrollment, public certificate/CA transfer, trust distribution, CA backup/rotation and certificate renewal are still manual.
- The systemd unit is installed disabled/inactive. An administrator must create the private listener config, restrict the network path, and explicitly enable/start it; no firewall rule is changed automatically.
- Health probes confirm TCP reachability only; they do not send application payloads or prove higher-layer protocol success.
- A network partition can prevent immediate compensation on a remote peer; that state remains explicitly visible and retryable.
- Automated enrollment/trust distribution, CA backup/rotation, certificate renewal, and a long-running outbound Agent daemon remain unimplemented.
