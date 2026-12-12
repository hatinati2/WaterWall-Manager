# Safe WaterWall runtime discovery

> **Ownership boundary:** Public runtime APIs are scoped to this Manager's
> root-verified Core ownership marker. They do not inspect conventional
> executable paths, enumerate systemd units, or adopt existing WaterWall
> services/configs. The only eligible binary is
> /opt/waterwall-manager-core/current/Waterwall and the only eligible unit is
> waterwall-manager-core.service. See [Core lifecycle](CORE-LIFECYCLE.md).


This phase discovers a **local** WaterWall executable and reads its version using
only the documented `--version` CLI option. It does not connect to another
host. Each installed Manager instance probes only the WaterWall binary on that
same host; remote inventory belongs to the future authenticated Agent layer.

## Binary selection

The public Manager runtime probe does not accept a WATERWALL_BINARY override
and does not probe conventional install locations. It first asks the
root-owned lifecycle helper to verify this Manager's private ownership record,
then probes only /opt/waterwall-manager-core/current/Waterwall. If no valid
Manager-owned Core is installed, the result is not-found and no other binary
is considered.

The executable is resolved, required to be a regular ELF executable, and
checked for ownership and writable bits. The probe invokes only the canonical
absolute path with --version, using a short timeout, a minimal environment,
no shell and no stdin.

## Verified CLI surface

The current official WaterWall CLI documents version aliases including
`--version` and config-input forms including `--config:PATH`, `-config:PATH`
and `-c:PATH`. Config input selects a `core.json` source; it is not a
validation-only option.

The official startup path parses `core.json`, constructs runtime state,
loads and builds configured node graphs, starts the node manager, and starts the
socket manager. On supported Linux setups it may also attempt live TCP/BBR and
splice-related system tuning. Therefore, launching a generated config simply to
"see whether it parses" is not a safe general-purpose validation method for an
already-running host.

No `--validate` or dry-run CLI mode is assumed by this implementation.
The version probe itself never runs a user config and does not provide a
validation-only result.

The historical `POST /api/runtime/validate-pair` route is disabled and returns
HTTP 410. It does not launch WaterWall, Bubblewrap, a namespace, or a disposable
Core process. The former implementation and procedure are preserved only in
the [deferred archive](../archive/deferred-runtime-validation/README.md).

## API

POST /api/runtime/probe has no caller-supplied path or command fields. It uses
only the ownership-verified Manager Core path. GET /api/runtime/services
returns only the fixed Manager-owned unit and never calls list-units or
list-unit-files. Config inspection, service metrics and listener-port
observation are similarly restricted to that one owned unit.

The version and build-identity probe is available only below the
installer-generated secret panel path and is protected by the single-admin
session middleware plus CSRF protection. It is read-only and targets only this
Manager's ownership-verified Core binary.

The root lifecycle helper now reports the installed build identity separately
from its node-capability status. It binds the exact version, architecture,
official asset name, published archive SHA-256 and verified installed-binary
SHA-256 to an audited capability profile. Until a matching source/build profile
exists, node support remains `unknown`; Start, Restart and new activation fail
closed before systemd is called. An already-running Core is not stopped or
modified by a status probe or this gate.

## Not implemented yet

- Audited exact-build node-capability profiles for each supported official
  release artifact and architecture.
- Exhaustive per-node and cipher capability inventory for custom builds.
- End-to-end traffic and application-level operational acceptance on separate
  non-production hosts; this is a later release gate, not a sandbox procedure.
- Remote build identity/capability reporting through authenticated Agents.

A successful version probe confirms only that the selected executable responded
to `--version`. A successful binary fingerprint verifies the bytes against
this Manager's ownership record. Neither alone proves that any particular
config, node, encryption algorithm or runtime setting is supported.
