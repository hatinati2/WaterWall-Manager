# Manager-owned WaterWall Core lifecycle

This feature manages one isolated WaterWall Core installation created by the
local WaterWall Manager. It does not discover, import, adopt, or control
pre-existing WaterWall installations.

## Ownership boundary

Every Manager instance has its own local ownership record and reserved paths.
The Core lifecycle helper accepts commands only for the fixed
**waterwall-manager-core.service** unit and the following Manager-owned paths:

| Resource | Path |
|---|---|
| Versioned binaries | /opt/waterwall-manager-core/versions/<release>/Waterwall |
| Current binary pointer | /opt/waterwall-manager-core/current/Waterwall |
| Core settings directory | /etc/waterwall-manager-core/ |
| Generated Core wrapper | /etc/waterwall-manager-core/core.json |
| Selected endpoint graph | /var/lib/waterwall-manager-core/runtime/nodes.json |
| Runtime working directory | /var/lib/waterwall-manager-core/runtime/ |
| Service logs | systemd journal for waterwall-manager-core.service |
| Root ownership record | /var/lib/waterwall-manager-core/ownership.json |
| Dedicated systemd unit | /etc/systemd/system/waterwall-manager-core.service |
| Restricted root helper | /usr/local/libexec/waterwall-manager-core |
| Helper integrity stamp | /usr/local/libexec/waterwall-manager-core.sha256 |

The ownership record is root-only. Status, logs and service commands fail
closed if the record, binary pointer or unit file does not match the Manager's
installation contract. An occupied reserved path without a valid ownership
record is a conflict, not an installation to adopt.

In particular, an existing installation such as /opt/waterwall-core,
 /opt/waterwall-udp7589, waterwall-udp7589.service, or
waterwall-webmux.service is outside the Manager's scope. It is not listed by
the public runtime-discovery API and it is never stopped, changed, or imported.

A Manager installed in Iran manages only its own Core installation on that
host. A Manager installed on another host has a separate ownership record and
separate Core instance. Pairing two Managers does not grant either one
ownership of the other's local resources.

## Official release selection and integrity

The Core page accepts latest or an exact semantic release tag such as v1.6.2.
The privileged helper queries the official radkesvat/WaterWall GitHub Releases
API and selects only these Linux assets:

| Host architecture | Official asset |
|---|---|
| amd64 | Generic x64 ZIP (Clang preferred, GCC fallback) |
| arm64 | Generic arm64/aarch64 ZIP published in that release (Clang preferred, GCC fallback) |

The installation fails closed if the release is a draft/prerelease, the
architecture asset is missing, the published SHA-256 digest is absent, or the
asset URL does not match the official GitHub release URL. The helper also
checks the download size, ZIP CRC, exact archive contents, ELF64 architecture,
and the executable's --version output before installing it.

Versions are kept side by side. The current symlink is changed atomically
only after the selected binary has passed validation. Installing/updating the
binary does not restart an already running service automatically; the UI
reports when a restart is required.

## Installation and service behavior

The one-line Manager installer and upgrade script provision the root-owned
helper and a narrowly scoped sudoers entry for the waterwall-manager service
account. They do not download WaterWall Core automatically.

The administrator explicitly opens WaterWall Core in the panel and selects
latest or a pinned version. The first install creates the dedicated paths,
the private ownership marker and waterwall-manager-core.service. It enables
the unit for boot, but it does not start it. The unit has a
ConditionPathExists guard and an ExecStartPre ownership/hash check. Even if a
file is placed at the config path outside the panel, systemd startup fails
unless its exact content hash is registered in the Manager ownership record.

Start and Restart are rejected until a Core configuration has been generated
by this Manager and its exact SHA-256 is registered in the ownership record.
This lifecycle step intentionally does not import an existing config or
create a sample tunnel. The tunnel deployment/configuration step must register
the Manager-generated config before Start becomes available. Stop applies only
to the dedicated Manager-owned unit.

The Core service currently runs as root. WaterWall protocols may require raw
sockets, TUN devices, network capabilities, or host networking changes.
Service startup is therefore an explicit administrator action and is blocked
until a Manager-owned configuration is registered. Installation itself does
not open firewall ports, change UFW, change sysctls, or start Core.

## Manager-generated endpoint config registration

The Tunnel Builder submits its saved high-level topology blueprint, not an
uploaded or imported Core config. The backend regenerates both endpoint graphs
using the Manager topology builder, validates the graph and pair contracts,
and runs both graphs against this Manager's ownership-verified Core binary in
fresh networkless bubblewrap sandboxes. Registration is refused unless both
graphs pass the isolated startup window for that exact installed build.

The administrator explicitly selects whether this host represents the
client-role or server-role endpoint. Only that selected graph is staged as
`runtime/nodes.json`; the root helper creates the fixed `core.json` wrapper
that references it. The root ownership record stores a config UUID, role,
fixed provenance label, registration time, and SHA-256 hashes for both files.
The helper writes only the reserved Manager-owned paths. An occupied config
path without a matching ownership record is a conflict, not a file to import
or overwrite.

Registration is refused while the Manager-owned Core service is active.
Writes are atomic and prior file contents and ownership metadata are restored
if registration fails. Registration does not start or restart Core, open
firewall ports, change network settings, deploy to another server, or inspect
or adopt another WaterWall installation. Repeat the operation separately on
each host using that host's own Manager and select that host's endpoint role.

Start/Restart become available only after both registered files and their
ownership hashes verify. Starting the service remains a separate explicit
administrator action. Targeted listener-port conflict checks and coordinated
cross-host deployment remain separate steps.

## Panel/API surface

- GET /api/core/status — ownership-verified install and fixed-unit state.
- GET /api/core/logs?lines=100 — up to 200 lines from the dedicated unit
  journal. Common credential fields are redacted before output.
- POST /api/core/install — install/update the official release using
  {"version":"latest"} or a pinned version.
- POST /api/core/config/register — regenerate and validate a topology blueprint,
  then register only its explicitly selected local endpoint role.
- POST /api/core/service/start, /stop, /restart — allowlisted actions on
  the dedicated unit only.

All routes are behind the normal single-admin session and CSRF protections.
The root helper accepts only the fixed actions and validates all arguments;
the backend never invokes a shell or accepts arbitrary paths, commands, unit
names, URLs, or firewall operations.

## Upgrade and uninstall

Manager upgrades refresh the root helper and validate the sudoers entry.
Manager uninstall removes the Manager web application, its service and the
restricted sudoers permission. If a Manager-owned Core was installed, its
binary, dedicated systemd unit, config directory and running state are
preserved. The root helper and its integrity stamp are also retained when the
Core runtime exists, because the unit uses the helper as its boot-time config
ownership guard. Without the panel there is no sudoers access for the Manager
account; the Core may continue running and must be managed manually or by a
reinstalled Manager. If no Manager-owned Core runtime exists, uninstall also
removes the unused helper and stamp. Unrelated WaterWall installations are
never affected.

## Remaining limitations

This step registers one Manager-generated endpoint graph on the local host
after isolated startup validation. It does not yet perform targeted listener
port-conflict preflight, prove end-to-end peer connectivity, configure the peer
Manager, or coordinate a cross-host deployment. Core remains stopped after
registration. Do not treat isolated startup success as production
connectivity; check the selected local listener ports before explicitly
starting the service. No port scanning or changes to unmanaged listeners are
part of this feature.
