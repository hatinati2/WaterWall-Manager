# Two-host deployment: prepare protocol contract

## Scope of this step

This document and backend/waterwall_manager/agents/deployment_protocol.py define a separate, strict data contract for the first stage of a future two-host deployment. A local authenticated panel API and the root helper now implement prepare-only candidate staging for one Manager at a time. This does not add a writable Agent operation to protocol v1 or connect the Agent listener to this contract; the existing Agent v1 parser and dispatcher remain read-only. Remote prepare dispatch and the coordinator are not implemented.

The purpose of this contract is to agree on the same high-level Tunnel Builder blueprint while each Manager independently generates and validates only its own endpoint graph. The request contains no generated Core config, nodes file, path, shell command, service name, PID, firewall instruction, or arbitrary Core action.

## Prepare request

A request is UTF-8 JSON, bounded to 32 KiB, and uses deployment_protocol_version 1. It contains:
- A fresh request UUID and a deployment UUID shared by both Managers.
- A 60-second request validity window, with at most 30 seconds of future clock skew.
- Operation waterwall.config.prepare and one explicit local_role (client or server).
- A strict high-level topology blueprint: endpoint IDs/labels, local listener and connector addresses/ports, and optional supported AEAD settings.

All nested models reject unknown fields and coercive types. Only tcp-forward and tcp-encrypted templates are accepted. Endpoint IDs must differ; client connector port must match the server listener port; plain mode rejects encryption fields; encrypted mode requires a password and supported algorithm. The receiver still must run the existing topology builder and pair validator; successful parsing is not proof that the graph is valid or supported by its installed Core.

An approved mTLS peer identity and durable request replay check are prerequisites for any future network use. This parser does not perform those checks itself. A prepare request must be separately authorized for deployment writes before it can be dispatched; ordinary peer approval alone is not being treated as deployment permission by this contract.

## Prepared receipt

The local panel prepare API returns a waterwall.config.prepared receipt only after the root helper stages the candidate in a root-owned, Manager-specific location. The receipt binds the request and deployment UUIDs to a fresh candidate UUID, the explicit local role, a canonical topology SHA-256, the generated Core-wrapper and node-graph SHA-256 values, and the installed Manager-owned Core version.

The prepare_token is a 32-byte URL-safe random capability (43 unpadded characters). It must be returned once over the authenticated channel and stored only as a verifier/hash on the receiving Manager. The candidate must have a short expiry (no more than 10 minutes). A token is not a service command, config path, or general-purpose authorization credential.

The topology digest is canonical JSON over the validated high-level blueprint, including its secret settings. This allows the coordinator to verify that both hosts prepared the same blueprint without sending the password back in a receipt. The digest does not replace TLS authentication, peer authorization, per-host config hashes, or local ownership checks.

## Local prepare implementation and remaining coordination

1. The coordinator sends the same deployment UUID and topology blueprint to both explicitly configured Manager peers, choosing each peer's local role.
2. Each receiving Manager authenticates and authorizes that peer for deployment writes, validates freshness/replay, rebuilds both graphs locally, validates the pair, selects only its local graph, checks only that graph's listener ports, and runs its own isolated startup validation against its Manager-owned Core.
3. Each Manager stages one short-lived candidate bound to its own install ID, candidate UUID, role, hashes, and prepare-token verifier. It must not replace the active config, modify the previous-generation history, start/stop/restart Core, or touch any resource outside its ownership marker.
4. The coordinator accepts a prepared pair only when both receipts match the deployment UUID and topology digest, identify opposite roles, and report their own hashes and Core versions.
5. A later commit phase must require both accepted prepare receipts and a separate explicit commit authorization. Partial commit recovery must use each Manager's own hash-verified history and must never target the other host's resources.

The local staging API is implemented at POST /api/core/config/prepare, and its matching cancellation API is POST /api/core/config/prepare/cancel. The root helper holds one candidate in /var/lib/waterwall-manager-core/staged-candidate/, verifies both file hashes and its own installation identity, and stores only the prepare-token hash. A candidate expires within 30–600 seconds and is never copied into the active config paths. The current Core service must already be stopped; preparation does not stop or start it.

No coordinator, outbound connector, writable Agent listener dispatch, remote two-host prepare, commit API, or cross-host rollback is introduced here. Those are separate implementation and test steps.

## Ownership and failure rules

- Missing or invalid local Core ownership is a hard deny.
- A Manager may only stage its own generated endpoint graph; it may not enumerate, adopt, inspect for ownership, or manage unrelated tunnels on the host.
- A remote Manager may request only the approved peer's explicitly scoped endpoint role; it cannot choose paths, binaries, units, processes, ports other than those present in the blueprint, or system configuration.
- Port-check conflict or uncertainty, sandbox failure, stale request, replay, revoked/unapproved peer, absent deployment-write authorization, or ownership mismatch must stop preparation with no staged candidate.
- At most one unexpired candidate may be stored per local Manager. A corrupt staged path or hash mismatch is a hard deny, not a cleanup/adoption opportunity.
- Preparation is not activation. Core remains in its existing state and the active registered config remains unchanged.
