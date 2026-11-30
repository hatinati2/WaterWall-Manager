# Safe WaterWall runtime discovery

This phase discovers a **local** WaterWall executable and reads its version using
only the documented `--version` CLI option. It does not connect to another
host. Each installed Manager instance probes only the WaterWall binary on that
same host; remote inventory belongs to the future authenticated Agent layer.

## Binary selection

Set `WATERWALL_BINARY` in the Manager service environment to an absolute executable
path when WaterWall is installed outside the conventional locations. Otherwise,
the probe checks a small, fixed list under `/usr/local/bin`, `/usr/bin` and `/opt/waterwall`.
It does not scan the disk and does not search the ambient `PATH`.

Before execution, the probe resolves symlinks, requires a regular executable
file, rejects group/world-writable binaries, and accepts only root-owned or
Manager-service-account-owned binaries. It invokes the canonical absolute path
with exactly one argument, `--version`, using a short timeout,
a minimal environment, no shell and no stdin.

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
The probe marks config validation-only support as unavailable in the documented
CLI, and node/settings compatibility as unknown until a proper isolated runtime
validation exists. It never runs a user config.

## API

`POST /api/runtime/probe` has no caller-supplied path or command fields. It uses only
the environment setting and the fixed candidate list. The response includes
platform information, canonical binary path and file metadata, raw version-probe
result, and explicit capability states.

The endpoint is a development-stage local-host feature. The panel still lacks
its single-admin authentication and should not be exposed publicly until that
work is complete.

## Not implemented yet

- Exact node/cipher capability inventory for custom builds.
- Detection of the current service unit and its actual `ExecStart`/working directory.
- Config-root ownership and safe staging.
- Validation-only support from WaterWall itself or a separately isolated disposable
  process/container/network namespace.
- Remote probing through authenticated Agents.

A successful version probe confirms only that the selected executable responded
to `--version`. It does **not** prove that any particular config,
node, encryption algorithm or runtime setting is supported.
