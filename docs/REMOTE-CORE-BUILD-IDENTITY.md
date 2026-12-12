# Remote Core Build Identity and Node-Support Gate

## Purpose

This stage adds a read-only comparison of the exact Manager-owned WaterWall Core executable on the current Manager and one explicitly configured, approved outbound peer.

It is a build-identity preflight, not a runtime support test and not a deployment authorization by itself.

## Read-only probe

The endpoint:

`POST /api/agents/outbound-peers/{profile_id}/runtime-probe`

uses the selected, fixed outbound peer profile and the existing typed `waterwall.runtime.probe` Agent operation over the approved TLS 1.3 mTLS channel.

The receiver binds its response to its own stable Manager identity. The caller requires the response Manager ID to match the `remote_manager_id` already pinned in that exact peer profile, and checks the protocol version, request ID, operation name and exact response fields.

The underlying probe is bounded to the existing documented version query and SHA-256 calculation for the exact Core binary registered as owned by each Manager. It does not accept a path, command, argument list, shell fragment or caller-selected process. The API response removes executable paths, raw stdout/stderr and other local diagnostic details.

The response contains only:

- WaterWall Core version reported by each Manager-owned binary.
- Per-host executable SHA-256.
- Per-host platform identity (`system`, `machine`, and `python_platform`).
- The fixed peer profile/Manager/Agent IDs and the comparison status.

If either Core cannot be safely identified or probed, the result is `not_comparable`; the UI must not proceed to Prepare.

## Version and binary hash semantics

For the two-host pair, the declared WaterWall version strings must match exactly before the coordinator accepts the pair as prepared.

The executable SHA-256 and platform identity are retained separately for each host. They are **not required to match across peers**: official binaries for the same WaterWall version can legitimately differ across architectures or build targets. A different hash is shown as per-host evidence, not automatically treated as an unsupported pair.

This check identifies the installed executable as observed by the Manager. It does not independently authenticate upstream provenance, reproduce a build, prove that a binary is unmodified relative to an external trusted release, or infer support for a node.

## Node-level support remains unknown

A matching version, binary hash, or platform does not prove that the selected WaterWall nodes, settings, graph layers, protocols, or endpoint pair are supported by the installed Core.

The current source-derived inventory and static graph/pair validators are not a substitute for installed-Core runtime acceptance. The existing TCP listener/connector health path is also not a node-support test and does not send an application payload.

No approved non-sandbox node-support evidence provider is currently implemented. RED LINE C remains unchanged: this stage does not invoke, expand or add Bubblewrap, namespaces, sandbox runtime validation, or a disposable Core process.

As a result, a prepared two-Manager deployment records:

- `node_support_validation_required = true`
- `node_support_validation_performed = false`
- `node_support_status = "unknown"`

These fields are deliberately fail-closed. No API in this stage can turn them into `supported` based only on the version or fingerprint check.

## Multi-tunnel lifecycle consequence

- The operator must run the read-only version preflight against the exact selected peer before Prepare. The preflight is scoped to the selected profile and is considered fresh for at most two minutes in the UI.
- Matching versions permit the two Managers to stage non-active candidate generations. Staging does not replace active Core configuration or start/stop a service.
- Version mismatch or an unavailable/unsafe fingerprint blocks Prepare.
- Commit and Activate are blocked by the local two-host coordinator until independent node-level support evidence exists for both Managers.
- The v2 authenticated Agent dispatcher on each receiving Manager rejects direct `waterwall.multi_tunnel.commit` and `waterwall.multi_tunnel.activate` requests. The current v2 request has no independently approved node-support proof and no evidence provider exists, so those direct operations remain disabled until a future proof path and receiver-side verification are implemented. A caller cannot bypass the coordinator through the peer protocol.
- Verify/Health inspection, exact prepared-candidate cancellation, and exact-generation rollback remain separate bounded operations. Rollback and cancellation are intentionally not blocked by the node-support gate so recovery remains available.

This is an intentional release gate. It means live multi-tunnel cutover is currently unavailable for newly prepared deployments until an independently approved support-evidence mechanism exists. Do not mark the deployment Active, claim a tunnel works, or treat a green CI run as acceptance.

## Frozen boundaries

- No live VPS, WaterWall service, active Core config, port, firewall, route, sysctl, package or unrelated resource was changed while implementing this code.
- The probe is restricted to the exact Manager-owned Core. Existing external WaterWall services/configurations are outside the Manager's authority.
- No arbitrary command execution or caller-selected path was introduced.
- Agent traffic uses the existing approved mTLS peer identity and role permission.
- The HTTP-only panel requirement is unchanged. This API feature does not alter panel HTTP/HTTPS behavior.
- RED LINE C remains unchanged; no sandbox or namespace-based runtime validation was implemented or run.
- CI verifies repository code/tests only. It does not prove installed-Core acceptance, service startup, application connectivity, throughput, staging or production readiness.
