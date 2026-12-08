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

## Next implementation stage

This library is the first slice of multi-tunnel management, not the complete feature. The active Core lifecycle still registers one Manager-owned configuration generation. A later stage must safely manage multiple independent node-config files for one Manager-owned Core instance, including:

1. a hash-bound, ownership-verified manifest for every tunnel file;
2. a core.json configs[] list that references only the exact Manager-owned files;
3. listener conflict checks across every saved/registered tunnel;
4. atomic add, update and remove operations while preserving all other tunnels;
5. whole-generation backup and rollback, including installer upgrade and uninstall behavior;
6. two-host Prepare/Commit/Verify/Activate/Health/Rollback behavior that changes only the selected tunnel and preserves unrelated tunnels on both hosts.

WaterWall's configuration model explicitly separates core.json from node config files and allows core.json to list config files. See the official configuration model: https://radkesvat.github.io/WaterWall-Docs/docs/intro. This design informs the next implementation stage; it is not evidence that the Manager's multi-file lifecycle is already implemented.
