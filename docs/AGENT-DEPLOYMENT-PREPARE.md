# Two-host deployment: prepare protocol

## Scope

Deployment protocol v1 prepares one tunnel endpoint on each of exactly two Managers. The panel that initiates the deployment is one endpoint itself; it stages its own local Core candidate, then asks one explicitly configured remote Manager to stage the opposite endpoint over TLS 1.3 mTLS. No third Manager, remote self-pairing, or autonomous Agent daemon is required.

The initiating Manager and receiving Manager each rebuild and validate both graphs from the same high-level Tunnel Builder blueprint. Each stages only its own explicit role through its own Manager-owned Core lifecycle boundary. Neither side scans, discovers, adopts, imports or modifies unrelated tunnels or services on the host.

## Roles and request

The initiating panel submits one local_role, either client or server. Its selected outbound peer profile must be assigned the opposite remote_role. For example:

- Initiating panel local_role=client requires the peer profile remote_role=server.
- Initiating panel local_role=server requires the peer profile remote_role=client.

The outbound profile's stored local_role field is interpreted by the receiving Manager as its own local endpoint role. The operator-facing CLI/API calls it remote_role to avoid confusing it with the initiating panel's local_role.

The remote request is UTF-8 JSON, bounded to 32 KiB, and uses deployment_protocol_version 1. It contains a fresh request UUID, the shared deployment UUID, a 30-second validity window, the explicit remote local_role, and a strict high-level topology blueprint. Unknown fields and coercive types are rejected. Only tcp-forward and tcp-encrypted templates are accepted.

The blueprint contains endpoint IDs/labels, local listener and connector addresses/ports, and optional supported AEAD settings. Endpoint IDs must differ, client connector port must match server listener port, plain mode rejects encryption fields, and encrypted mode requires a password and supported algorithm. Parsing alone is not proof of graph validity: both Managers independently rebuild the two graphs, validate the pair, run their local port preflight for only their selected role, and run isolated startup validation against their own Manager-owned Core.

## Outbound peer profile prerequisites

The initiating panel selects exactly one existing profile ID. It cannot submit a host, URL, port, TLS hostname, certificate path, private key, or trust bundle through the panel API.

The profile is installed locally with:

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

Use --remote-role client when the receiving Manager is the client endpoint. The certificate/key pair must be an already-issued Agent client identity registered and approved by the remote Manager. Its URI SAN must identify exactly the remote registry's Agent UUID, and its Ed25519 public key must match the enrolled key. The corresponding private key remains on the initiating Manager in its owner-only profile directory.

--server-ca-file is the remote Manager's server TLS trust CA, not necessarily the CA that issued the Agent client certificate. It can be omitted for a publicly trusted server certificate; TLS hostname verification remains mandatory. The profile records the CA fingerprint and client certificate hashes so a later file substitution fails closed.

waterwall-manager-agent-peer list shows safe profile metadata only. The profile ID is immutable. The private key, certificate path and PEM contents are never returned by the panel API.

On the receiving Manager, the peer must already be enrolled and approved, the Agent mTLS listener must be explicitly running, and an administrator must grant that peer the exact remote endpoint role through POST /api/agents/{agent_id}/deployment-permission:

    {
      "enabled": true,
      "local_role": "server"
    }

This grant is managed separately from pairing approval, is revocable, and authorizes only Prepare plus token-bound Cancel for that role. A server-role permission cannot prepare the client endpoint. The listener is not automatically started and no firewall rule is changed.

## Prepare and receipt verification

The initiating panel's endpoint is staged first using the same local /api/core/config/prepare validation path and root helper that enforce local ownership, existing stopped-service policy, port checks, graph/pair validation, sandbox checks and bounded staging. The active config/history and Core service state remain unchanged.

It then sends one Prepare request to the selected remote profile. The receiving Manager runs the same local validation/staging path and replies with:

- its Manager UUID and echoed request UUID;
- the deployment UUID, fresh candidate UUID, and explicit local role;
- canonical topology SHA-256, generated config/nodes hashes and installed Core version;
- prepared/expiry timestamps and a one-time prepare token.

The initiating panel accepts a pair only when both receipts match the deployment UUID and canonical topology digest, identify opposite roles and distinct candidate IDs, and report the same Core version. A response from a different Manager UUID, wrong role, stale/expired candidate, malformed receipt, mismatched digest or incompatible Core version is rejected.

The one-time token is 32 bytes of URL-safe randomness (43 unpadded characters). The receiver stores only its token verifier. The initiating Manager retains each token only inside its owner-only AES-GCM encrypted coordinator record. Status and API responses never reveal the token.

## Failure and recovery semantics

The deployment UUID is reserved locally before any candidate is staged. Reusing the same UUID cannot trigger a second Prepare.

- If local preparation fails, the remote Manager is never contacted.
- If remote preparation succeeds but the pair is incompatible, the coordinator attempts to cancel both known candidates using their exact candidate IDs and tokens.
- If remote connection or receipt identity fails, remote outcome is marked outcome_unknown. The coordinator cancels its known local candidate; it never claims remote cancellation without a verified cancellation response.
- An unknown remote candidate is bounded by the receiver's automatic candidate expiry (up to 10 minutes from staging). The coordinator reports the unknown peer and its expiry bound.
- If a known cancellation fails, the one-time token remains encrypted locally so cleanup can be retried. Cleanup-pending state is not reported as cancelled.
- Each Manager durably records a bounded, short-lived cancellation tombstone before removing the two fixed staged files. A retry with the exact deployment UUID, candidate UUID and token returns the same cancellation receipt, even when the first reply was lost.
- A repeated Cancel for an older candidate never inspects or removes a newer staged candidate. A cleanup-incomplete tombstone can delete only the two fixed files whose hashes were captured from that Manager-owned candidate; unexpected files, changed hashes or unsafe ownership metadata fail closed.
- Status processing never treats a timeout as proof that no candidate was created. Candidate expiry is reported separately from confirmed cancellation.

The coordinator stores only the two exact peers belonging to this deployment. Cancellation loads the local candidate from this Manager's encrypted record and loads the remote profile by its exact immutable profile ID; it does not enumerate host resources or remote profiles.

## API

All endpoints remain protected by the panel's administrator session and CSRF controls:

- GET /api/agents/outbound-peers: list safe metadata for configured profiles.
- POST /api/core/config/deployment/prepare: exact JSON fields deployment_id, topology, local_role, remote_profile_id.
- GET /api/core/config/deployments/{deployment_id}: non-secret status for one deployment.
- POST /api/core/config/deployments/{deployment_id}/cancel: cancel the recorded local and remote candidates.
- POST /api/core/config/deployments/{deployment_id}/recovery-peer: explicitly bind a renewed profile to retry cleanup for the same pinned remote Manager/Agent identity and endpoint. Only remote_profile_id is accepted.

## Certificate renewal and cleanup recovery

A remote profile may be rebound only for a deployment with a known, unexpired remote candidate receipt and token. Provision a new immutable profile locally first. The replacement must preserve the captured remote Manager UUID, Agent UUID, enrolled Ed25519 public-key fingerprint, remote role, host, port and TLS hostname. This permits renewal of the certificate under the same Agent key and an operator-verified server CA rotation, without adopting a new Agent or destination.

The recovery endpoint changes only the profile ID used by a later Cancel retry. It never changes topology, candidate IDs or tokens and never authorizes Prepare, Commit or activation. Unknown remote outcomes without a known receipt cannot be rebound and remain bounded by automatic candidate expiry. Agent key replacement and endpoint changes are denied.

## Hard ownership boundary

- Each Manager stages only its own locally generated graph and its own registered Core candidate.
- Missing/invalid ownership marker, service state uncertainty, port conflict/inconclusive check, sandbox failure, peer identity mismatch, missing per-role grant or invalid receipt is a hard deny.
- No active config, history, service state, firewall rule, unrelated service, manual tunnel, process or file is changed.
- No Commit, activation, Core start/stop/restart, cross-host rollback, shell, arbitrary path or generic command is part of this phase.
