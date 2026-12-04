# WaterWall Core installation and lifecycle

## Scope and ownership

This feature installs and controls the official WaterWall Core only when requested from the authenticated **Core Runtime** page. It does not import, adopt, discover or modify any WaterWall service or tunnel that existed before this Manager or was created by another tool/panel.

The only managed service is:

- Systemd unit: \`waterwall-manager-core.service\`
- Binary root: \`/opt/waterwall-manager-core\`
- Versioned releases: \`/opt/waterwall-manager-core/releases/<tag>/Waterwall\`
- Current binary link: \`/opt/waterwall-manager-core/current\`
- Config root: \`/etc/waterwall-manager-core\`
- Main config: \`/etc/waterwall-manager-core/core.json\`
- Log root: \`/var/log/waterwall-manager-core\`
- Service identity: dedicated, non-login \`waterwall-core\` user/group

This namespace is separate from the Manager application and from every other WaterWall installation. A reserved unit name, unexpected file, symlink, unit override or drop-in causes a fail-closed refusal; the Manager does not replace it.

## Official release selection and verification

The Core Runtime page reads the current stable releases directly from the official [radkesvat/WaterWall Releases](https://github.com/radkesvat/WaterWall/releases) API. It supports explicit stable release tags and a **Latest stable** choice, and selects only a Linux asset matching the host architecture:

- Linux \`amd64\`: official x64 Clang asset (or an explicitly listed official x64 fallback).
- Linux \`arm64\`: official ARM64 GCC asset (or an explicitly listed official ARM64 fallback).

For each selected release, the Manager requires GitHub's published \`sha256:<hex>\` asset digest, a GitHub release URL under the official repository/tag, and a bounded asset size. It downloads over HTTPS, restricts redirects to GitHub's release-asset hosts, verifies the downloaded size and SHA-256, then inspects the ZIP before extraction. Only one regular file named \`Waterwall\` is accepted. The binary must be little-endian ELF64 and have the expected machine ID (amd64/x86-64 or arm64/AArch64). Finally, its documented \`--version\` output must match the selected release tag.

Downloads are installed as root-owned, non-group/world-writable version directories and the current symlink is switched atomically. The installation manifest records the release, architecture, asset and verified archive digest. There is no arbitrary download URL, caller-supplied checksum, command or installation path.

## Service account and systemd unit

The Core service runs as the dedicated non-login \`waterwall-core\` account, not as the web Manager account and not as root. The unit uses a fixed working directory and config path, a bounded capability set for networking features, systemd filesystem/kernel restrictions, a fixed journal destination, and no caller-supplied \`ExecStart\`.

The service unit is created only after the official binary has been verified. Installing the Core does not enable or start the service, create a tunnel configuration, bind a port, change a firewall, or affect another WaterWall service.

The UI exposes **Start**, **Stop** and **Restart** actions for that one unit only. Start and Restart are rejected until all of the following hold:
- The installed release manifest and current binary path are verified.
- The systemd unit file, fragment path, service identity, working directory and config path match the Manager-generated contract.
- No unit drop-in/override is present.
- A valid Manager-owned \`core.json\` exists and references at least one regular JSON node config below the fixed config root.

The Manager does not generate an empty/example config just to make Start available. Until a future Manager-owned tunnel deployment feature writes a configuration, the service is installed but Start/Restart remains disabled. Stop is available only while the Manager-owned unit is active.

The service may use network ports specified by a configuration created later through this Manager. No port is opened in UFW or a provider firewall automatically; configured listener ports must be reviewed before deployment.

## Privileged control channel

The web process stays unprivileged and retains \`NoNewPrivileges=true\`. It does not invoke \`sudo\` and does not receive a general root command interface.

A root-owned systemd socket-activated helper listens only on the local Unix socket \`/run/waterwall-manager-core.sock\`, mode 0660, owned by root and the \`waterwall-manager\` group. The helper verifies the client UID with kernel \`SO_PEERCRED\`. Its bounded length-prefixed JSON protocol accepts only:
- Core status;
- bounded journal log retrieval;
- official release installation by tag or \`latest\`;
- Start, Stop or Restart of the fixed Core unit.

Duplicate JSON keys, unknown fields, oversized messages and unsupported operations are rejected. The caller cannot supply a unit name, executable path, filesystem path, command, URL, environment variable or raw systemd property. The helper is installed/refreshed by Manager install/upgrade. Manager uninstall removes only this control socket and helper service; it deliberately leaves the separate Core service, binary versions, config/log directories and \`waterwall-core\` account intact.

## Status and logs

Core Runtime refreshes systemd status and the latest bounded journal lines every five seconds, with a manual refresh action. Status includes installed release and architecture, current-binary verification, active/sub-state, boot enablement and config readiness.

Only \`journalctl -u waterwall-manager-core.service\` is queried. Output is bounded and common credential assignments, JSON credential fields, UUIDs, private-key labels and Bearer tokens are redacted before being returned. Log redaction is defense in depth; logs must still be treated as potentially sensitive.

## Installation behavior

The one-line Manager installer installs the narrow local control socket but does not download the WaterWall binary. Core installation remains optional and is explicitly initiated from Core Runtime. The standard Manager installer/upgrade never stops, replaces or restarts an unrelated WaterWall unit.

See [Installation](INSTALLATION.md), [Uninstall](UNINSTALL.md), [Security](SECURITY.md), and the [non-negotiable project principles](PROJECT-PRINCIPLES.md).
