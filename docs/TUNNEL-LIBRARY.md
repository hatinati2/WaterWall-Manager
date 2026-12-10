# Saved Tunnel Design Library

## Current scope

The Advanced Graph Editor can save multiple independent Client/Server tunnel design drafts in the local Manager state database.

- Each draft has its own UUID, display name and selected local endpoint role (client or server).
- Each draft stores its own Client graph, Server graph, endpoint labels and explicit node-pair mappings.
- Drafts can be listed, loaded, updated and deleted independently.
- List responses include only safe metadata and node counts; they do not return graph JSON or credentials.
- The API limit is 100 drafts, 4 MiB per design, 32 MiB for the whole library, 256 nodes per endpoint graph and 256 pair mappings per design.

The state database is tunnels.sqlite3 inside the installer's private Manager state directory. The database is owner-only. Saved graphs can contain shared passwords, private keys or other tunnel credentials. Manager state backups are not encrypted; protect them as secrets.

## Draft-only safety boundary

A saved library entry is a **draft**, not an active tunnel. Saving, updating, loading or deleting a draft:

- does not call the Core registration helper;
- does not write core.json or any WaterWall node config file;
- does not connect to a peer Manager or Agent;
- does not check or reserve listener ports;
- does not start, stop or restart a Core service;
- does not alter any existing WaterWall service, tunnel, port or firewall rule.

The local_role field is design metadata to help the operator keep the local Client/Server side straight. It is not proof that this endpoint has been installed or activated on a particular host.

A saved design still needs the in-memory graph and pair compiler before it can be considered structurally valid. Runtime compatibility, end-to-end connectivity and production readiness remain separate gates. Manual Sandbox acceptance remains deferred until the product implementation and the temporary/permanent product test phases have completed.

## API

- GET /api/tunnels — list safe metadata for saved drafts.
- POST /api/tunnels — create a draft from name, local_role and a version-1 WWM-ADVANCED-GRAPH design.
- GET /api/tunnels/{tunnel_id} — retrieve one selected draft, including graph JSON.
- PUT /api/tunnels/{tunnel_id} — replace one selected draft.
- DELETE /api/tunnels/{tunnel_id} — delete one saved draft only.

All routes require the normal authenticated Manager session and CSRF protection for writes.

## Multi-Tunnel v2 integration

The draft list now includes a canonical `design_sha256` for each saved entry.
The fingerprint is computed from the normalized complete design, including its
settings, so the two Managers can compare design identity without transferring
graphs or credentials. The list still returns no graph JSON or secret values.
A fingerprint is an identity check only; it is not encryption or a digital
signature.

The v2 backend resolves each manifest locally, verifies that every selected
name and fingerprint exists exactly once, recompiles the Client/Server pair,
and stages a hash-bound multi-tunnel candidate. The two-host coordinator uses
the same manifest over authenticated mTLS and implements exact-generation
Commit, Verify, Server-first Activate, TCP Health and Rollback. The browser
workflow uses this library and the explicit v2 Prepare/Deploy/Rollback APIs.

## Remaining release gates

- Complete CI and code review for the browser integration before merging it.
- Exercise the complete workflow on dedicated staging Managers, including
  Core startup failures, unreachable TCP targets, lost responses, remote
  unavailability and retryable exact rollback.
- Add appropriate health coverage for UDP and other non-TCP node families.
- Distinguish process/service state from real application-level traffic tests.
- Do not use the new Deploy operation against production until backups,
  staging acceptance and an approved maintenance window are in place.

The v2 workflow does not use Bubblewrap, a Sandbox or a second disposable Core
process. Commit and Activate are live service operations and can interrupt
existing traffic. Saving or resolving drafts remains non-disruptive and never
starts, stops or changes a Core service.


## Managing registered Core tunnels

The Advanced Graph Editor's **Registered on this Core** section is the operational inventory for Manager-owned tunnel configurations. It is intentionally distinct from the private saved-draft library and from paired Agent profiles. The inventory includes legacy single-config tunnels when the Manager ownership marker and exact config hashes verify; unknown or independently managed configurations are not adopted.

An administrator can load the exact selected local graph for editing, update only that tunnel, or remove only that tunnel. Editing a registered tunnel exposes its graph only through the authenticated local Manager session because graphs can contain credentials. Update and removal require the Manager-owned Core service to already be stopped, create/retain an exact verified previous-generation snapshot, and leave the Core stopped. They do not stop/start Core automatically, contact the remote Manager, change firewall or ports, or touch independent services. Legacy single-config tunnels are migrated into the multi-tunnel representation only when the administrator explicitly updates them; their previous generation remains available for rollback.
