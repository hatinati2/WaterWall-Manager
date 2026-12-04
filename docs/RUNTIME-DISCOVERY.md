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
validation-only result. Separately, the Manager implements `POST
/api/runtime/validate-pair`, which runs two supplied endpoint graphs in disposable,
networkless bubblewrap namespaces. That check is a bounded startup-window test,
not a WaterWall CLI dry-run and not an end-to-end connectivity test. See
[Isolated runtime validation](ISOLATED-RUNTIME-VALIDATION.md).

## API

POST /api/runtime/probe has no caller-supplied path or command fields. It uses
only the ownership-verified Manager Core path. GET /api/runtime/services
returns only the fixed Manager-owned unit and never calls list-units or
list-unit-files. Config inspection, service metrics and listener-port
observation are similarly restricted to that one owned unit.

The endpoint is available only below the installer-generated secret panel path
and is protected by the single-admin session middleware. Because it uses POST,
it also requires the session's CSRF token in x-csrf-token. The same protection
applies to /api/runtime/validate-pair and all lifecycle POST endpoints.

The isolated pair validator returns on-demand, version-bound evidence for the
sanitized node type labels present in each submitted graph. An endpoint is
marked as observed only when its combined graph reaches the startup marker and
passes the observation window. This is not a per-node isolation test and does
not infer support for node types absent from the submitted graphs.

## Not implemented yet

- Exhaustive per-node and cipher capability inventory for custom builds.
- Detection of the current service unit and its actual `ExecStart`/working directory.
- Config-root generation/registration for Manager-owned tunnel deployment.
- A staging acceptance run against the exact installed WaterWall binary and kernel namespace configuration.
- Remote probing through authenticated Agents.

A successful version probe confirms only that the selected executable responded
to `--version`. It does **not** prove that any particular config,
node, encryption algorithm or runtime setting is supported.
