# Non-negotiable project principles

These principles define the boundary of WaterWall Manager. They are not implementation suggestions. A feature, PR, UI control, generated config or documentation change must not contradict them unless the project owner explicitly changes the requirements.

## 1. Official WaterWall is the authority

WaterWall Manager manages the official WaterWall networking core; it does not define a second or extended WaterWall.

Authoritative sources:

1. Runtime implementation and build capabilities: [radkesvat/WaterWall](https://github.com/radkesvat/WaterWall).
2. Public configuration contract, node settings, defaults, examples and supported placement: [WaterWall-Docs](https://github.com/radkesvat/WaterWall-Docs), published at [WaterWall documentation](https://radkesvat.github.io/WaterWall-Docs/).

For this checked-in baseline, source snapshots are pinned as follows:

| Source | Snapshot | Version / reference |
|---|---|---|
| WaterWall core | `560377f5f07d4617e86f84649c04755edcd9f031` | CMake project version 1.6.1 |
| WaterWall-Docs | `1ce8d08171ffc73bb22db2988fb151a757b80e53` | All Nodes documentation version 157 |
| WaterWall-Docs Core Settings | same docs commit | Core Settings documentation version 165 |

The per-node reference page carries its own documentation version. Do not assume that the All Nodes version is the settings version for every individual node.

When official source and documentation appear to disagree, stop and record the discrepancy. Do not fill the gap with a guess, an assumption, or an invented Manager-specific behavior. Update the pinned source snapshots only as part of an explicit upstream-parity review.

## 2. Exact WaterWall feature parity — no more, no less

- The node catalog must match the official **Public Configurable Nodes** inventory at the pinned documentation commit.
- Do not add unofficial node types, protocol names, settings, defaults, enum values, limits, or pair semantics.
- Do not omit documented public nodes or silently discard existing documented configurations.
- A deprecated node stays identifiable for import, display and compatibility handling, but must be visibly marked deprecated and must not be recommended for new configurations. Deprecation is not permission to invent a replacement mapping; follow the official migration note.
- Developer scaffolds are not end-user nodes. Internal support-node behavior must follow the official reference and must not be presented as a user-created protocol feature.
- The `core.json` editor must follow the official Core Settings reference. It must not add undocumented settings or silently remove fields that the official runtime accepts.
- A visual control is allowed only when it maps to an official documented WaterWall setting or to an explicitly approved Manager-only operation. No hidden defaults or silent transformations may change the meaning of the user's WaterWall JSON.

For the pinned All Nodes reference, the public configurable inventory contains 96 entries. `UdpStatelessSocket` is one of those entries but is explicitly deprecated; it is retained for existing configurations, not promoted as a new choice. `WireGuardDevice` is not in that current public inventory and remains a legacy/unlisted reference only.

## 3. Schema and runtime truth must not be overstated

Each node's exact settings contract comes from that node's official reference page. A schema is complete only when its required/optional fields, types, defaults, constraints, conditional rules and documented semantics have been extracted and tested against that page.

- A catalog entry without an extracted schema must be labelled as such; it must not be presented as fully form-configurable.
- Expert JSON import/export must preserve user-supplied configuration, including fields the Manager does not yet understand.
- Local schema validation is not proof that the installed binary supports a node.
- Runtime capability is specific to the exact WaterWall binary, platform and build options. Report only what was actually checked.
- A successful startup probe is not a peer-connectivity or production-readiness test.

At this snapshot, 53 of the 96 catalog entries have extracted schemas. The remaining coverage is an open parity task, not a completed feature.

## 4. Panel access is HTTP-only and single-admin

The panel access model is fixed by the project owner and must remain exactly within this boundary:

- The panel is served over **HTTP** at `http://SERVER_IP:PORT/RANDOM_PATH`.
- Default panel port is 18765 and remains configurable.
- The installer generates a cryptographically random secret path of at least 256 bits.
- Exactly one administrator username/password is provisioned per installation.
- No public registration, second administrator, reseller/multi-tenant role, or TOTP step is part of this login flow.
- Do not silently add HTTPS, automatic HTTPS redirects, a TLS certificate requirement, HSTS, or an HTTPS-only reverse-proxy dependency for the panel.
- Keep the HTTP limitation visible: HTTP does not encrypt passwords, cookies or panel traffic in transit.
- Preserve the existing session, CSRF and login-rate-limit protections without changing the required HTTP transport.

TLS or mutual TLS used by a separate Manager-to-Agent channel is not panel HTTPS and must never be used to replace or alter this panel access contract.

## 5. Keep Manager-only operations separate from WaterWall

Installation, the web interface, local host inspection, service management, backup/rollback and any approved Agent coordination are Manager responsibilities. They are not WaterWall nodes or core features.

Manager-only code may orchestrate the official core, but must not:

- change WaterWall's JSON contract;
- claim an official WaterWall capability that the pinned source/docs do not define;
- add a private protocol/node and present it as native WaterWall;
- alter the required panel HTTP login model; or
- take ownership of unrelated services, ports, configs or runtime state.

Every Manager-only feature must be labelled and documented as such. It must not be mixed into the WaterWall node catalog.

### Exclusive tunnel ownership — non-negotiable

A Manager instance may identify and manage only the tunnels and Core resources
created and registered by that same Manager instance. This applies equally to
Managers installed in Iran or outside Iran.

- Never discover or adopt an existing WaterWall binary, process, systemd unit,
  config file, listener port, firewall rule or tunnel as a Manager-owned
  resource.
- Never expose unmanaged WaterWall instances in the Manager-owned runtime or
  tunnel inventory APIs. Host-wide service listing is not a substitute for an
  ownership record.
- Each Manager-owned Core has dedicated paths, one fixed systemd unit and a
  root-only ownership marker. If a reserved path is occupied without a valid
  marker, fail closed and leave it untouched.
- A tunnel configuration may be started or changed only after that Manager
  has generated it and registered its exact content hash.
- Pairing two Managers does not transfer ownership of the other host's local
  resources. Each side manages only its own panel-created endpoint.

This rule is a project-owner requirement and cannot be relaxed by a UI option,
automatic discovery, an Agent request, an installer, or a later refactor.

## 6. Required review checklist for WaterWall-facing changes

Before merging a WaterWall-facing change, verify:

1. The exact upstream source and documentation page(s), with their commit/version recorded.
2. The node name, fields, defaults, constraints, placement and paired-node behavior are official.
3. The feature is not deprecated, or its deprecated status and existing-config behavior are explicit.
4. Unknown JSON remains lossless where the Manager cannot validate a field.
5. The installed-binary/runtime claim is no broader than the test evidence.
6. The panel remains HTTP-only and single-admin.
7. No unrelated WaterWall behavior, service, port or configuration was changed.

If any item cannot be verified, keep the feature marked incomplete instead of claiming parity.
