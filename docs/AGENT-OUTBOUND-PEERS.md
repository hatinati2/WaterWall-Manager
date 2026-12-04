# Outbound Manager peer profiles

## Purpose

Outbound peer profiles let one WaterWall Manager panel initiate a two-host Prepare operation with exactly one other Manager. The initiating Manager itself prepares one endpoint locally; the profile identifies the opposite endpoint on the remote Manager.

This is an on-demand outbound TLS 1.3 mTLS client, not a long-running Agent daemon or a third coordinating server. The remote Manager continues to run its own inbound waterwall-manager-agent-server listener.

## Provision a fixed peer profile locally

Run the command as the Manager service account. It reads already-issued credentials from private local files and copies them into the Manager's private state directory. No credential material is sent to the panel API.

    WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
      waterwall-manager-agent-peer configure \
      --remote-manager-id <REMOTE_MANAGER_UUID> \
      --remote-agent-id <AGENT_UUID_REGISTERED_ON_REMOTE_MANAGER> \
      --remote-role server \
      --host 203.0.113.10 \
      --port 24786 \
      --server-name manager.example.test \
      --client-certificate-file /secure/manager-agent-client.pem \
      --client-private-key-file /secure/manager-agent-client-key.pem \
      --server-ca-file /secure/remote-manager-server-ca.pem

Use --remote-role client when the receiving Manager's endpoint role is client.

The client certificate must be an already-issued Agent identity accepted by the remote Manager's registry. Its URI SAN must be exactly urn:waterwall-manager:agent:<remote-agent-id>, its public key must match the private key, its key algorithm must be Ed25519, and it must be valid for client authentication. The matching private key stays on the initiating Manager.

--server-ca-file is the remote Manager's TLS server trust CA. This can be different from the remote Agent CA that issued the client certificate. Omit it only when the remote server presents a publicly trusted certificate; hostname verification remains enabled.

Credential source files must be absolute, service-owned, non-symlink regular files with owner-only permissions. Their parent directories must be private and service-owned. The resulting profile is stored under the Manager state directory with a 0700 directory and 0600 files. It binds the remote Manager UUID, Agent UUID, remote endpoint role, normalized host/port, TLS hostname, certificate identity and trust mode. The server CA fingerprint and exact client certificate file hash are checked again every time the profile loads.

Profile IDs are immutable. Configure a new profile ID to replace a peer identity or endpoint; do not edit the manifest by hand.

To list existing profiles:

    WATERWALL_MANAGER_STATE_DIR=/var/lib/waterwall-manager \
      waterwall-manager-agent-peer list

The list command returns safe connection metadata only. It never exposes private keys, PEM contents or credential paths.

## Coordinator API

The initiating panel exposes:

- GET /api/agents/outbound-peers
- POST /api/core/config/deployment/prepare
- GET /api/core/config/deployments/{deployment_id}
- POST /api/core/config/deployments/{deployment_id}/cancel

Prepare accepts exactly deployment_id, topology, local_role and remote_profile_id. It does not accept a URL, IP, host, port, TLS name, file path, certificate, key or shell instruction. The selected profile must be the remote Manager and its remote_role must be opposite to the initiating panel's local_role.

The initiating Manager stages its own endpoint through the existing Manager-owned local Core prepare path, then sends one Prepare request to the remote peer over mTLS. It accepts a pair only after both receipts match the same deployment UUID and canonical topology digest, identify distinct candidates with opposite roles, and report the same Core version.

The coordinator keeps one-time local and remote tokens inside a private AES-GCM encrypted record. Public API responses omit them. On partial failure it cancels only the candidates it knows, using each candidate's exact ID and token. An ambiguous timeout is reported as an unknown remote outcome, not a confirmed failure or cancellation. The receiving candidate automatically expires within its bounded TTL; known cleanup failures are retained for retry.

## Receiving Manager prerequisites

On the receiving/remote Manager:

1. The initiating Manager's Agent identity must already be enrolled and explicitly approved.
2. The remote Manager must run the optional TLS 1.3 mTLS listener on a private/VPN interface.
3. The remote Manager must grant this Agent the exact local_role the remote endpoint will use (client or server) through POST /api/agents/{agent_id}/deployment-permission.
4. The remote Agent client certificate must be issued by the remote Manager's Agent CA and its URI SAN must bind the enrolled Agent UUID.
5. The initiating Manager must hold the matching private key and the remote server TLS trust material in the local profile.

Ordinary pairing approval does not grant deployment permission. A server-role grant cannot prepare the client endpoint. The listener is not automatically launched and no firewall rule is created.

## Security and scope

Profiles are fixed-destination and owner-bound. The API can select a profile ID but cannot supply arbitrary network destinations or credential locations. The coordinator uses the existing local Core ownership/validation boundary and calls only the one configured remote Agent identity.

No unrelated tunnels, services, processes, ports, configs, files or firewall rules are enumerated or modified. No Commit, activation, Core service control, shell, arbitrary path, cross-host rollback, automatic enrollment, automatic certificate distribution, or certificate renewal is included in this phase.
