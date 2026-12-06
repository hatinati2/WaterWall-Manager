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
| Current binary pointer | /opt/waterwall-manager-core/current (symlink directly to the versioned executable) |
| Core settings directory | /etc/waterwall-manager-core/ |
| Generated Core wrapper | /etc/waterwall-manager-core/core.json |
| Selected endpoint graph | /var/lib/waterwall-manager-core/runtime/nodes.json |
| Previous config generation | /var/lib/waterwall-manager-core/config-history/ |
| Prepared local candidate | /var/lib/waterwall-manager-core/staged-candidate/ |
| Runtime working directory | /var/lib/waterwall-manager-core/runtime/ |
| Service logs | systemd journal for waterwall-manager-core.service |
| Root ownership record | /var/lib/waterwall-manager-core/ownership.json |
| Dedicated systemd unit | /etc/systemd/system/waterwall-manager-core.service |
| Restricted root helper | /usr/local/libexec/waterwall-manager-core |
| Helper integrity stamp | /usr/local/libexec/waterwall-manager-core.sha256 |
| Privileged bridge | /usr/local/libexec/waterwall-manager-core-bridge |
| Bridge integrity stamp | /usr/local/libexec/waterwall-manager-core-bridge.sha256 |
| Local helper socket | /run/waterwall-manager-core-helper.sock |
| Socket unit | /etc/systemd/system/waterwall-manager-core-helper.socket |
| Per-request root service | /etc/systemd/system/waterwall-manager-core-helper@.service |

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

The installer and upgrader use the latest stable official release automatically
when this Manager has no valid Core ownership record. The simple Core page uses
the same latest stable release for a manual retry. The privileged helper queries
the official radkesvat/WaterWall GitHub Releases API and selects only these Linux assets:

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
helper behind a systemd-activated local Unix socket. The socket is accessible
only to the dedicated `waterwall-manager` account; each request verifies the
peer UID, checks the helper integrity stamp, and accepts only fixed Core
lifecycle commands. A separate short-lived root service executes the helper
with its own filesystem sandbox. The panel itself remains unprivileged and does
not receive a sudoers rule. The installer then installs the latest official
Core only when this Manager has no valid Core ownership record. If download or
integrity verification fails, the Manager panel still completes its own setup
and prints a warning; the administrator can retry with the single Install Core
button. An already-installed Manager-owned Core version and service state are
left unchanged during a panel upgrade. An unmanaged or ambiguous reserved path
is never adopted or overwritten.

Core installation creates the dedicated paths, private ownership marker and
waterwall-manager-core.service. It enables the unit for boot, but does not start
it. The unit has a ConditionPathExists guard and an ExecStartPre ownership/hash
check. Even if a file is placed at the config path outside the panel, systemd
startup fails unless its exact content hash is registered in the Manager
ownership record.

Start and Restart are rejected until a Core configuration has been generated
by this Manager and its exact SHA-256 is registered in the ownership record.
This lifecycle step intentionally does not import an existing config or
create a sample tunnel. The tunnel deployment/configuration step must register
the Manager-generated config before Start becomes available. Stop applies only
to the dedicated Manager-owned unit.

The Core service currently runs as root. WaterWall protocols may require raw
sockets, TUN devices, network capabilities, or host networking changes.
Service startup is therefore an explicit administrator action and is blocked
until a Manager-owned configuration is registered. Automatic Core installation
does not create a tunnel, open firewall ports, change UFW, change sysctls, or
start Core. The panel shows only the install state and the next required step;
service logs are loaded on demand and do not block installation/status display.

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
that references it. The privileged helper independently restricts registration
to the exact node order, links and settings generated by the current TCP-forward
or TCP-encrypted Tunnel Builder templates; arbitrary node graphs, extra fields,
manual imports and custom config paths are rejected. The root ownership record
stores a config UUID, role, fixed provenance label, registration time, and
SHA-256 hashes for both files. The helper writes only the reserved
Manager-owned paths. An occupied config path without a matching ownership
record is a conflict, not a file to import or overwrite.

Registration is refused while the Manager-owned Core service is active.
Before registration, the helper reads only the Linux TCP listener tables
(`/proc/net/tcp` and `/proc/net/tcp6`) and compares the selected graph's
literal `TcpListener` bind addresses and ports. It returns only matching
port/address conflicts; it does not enumerate process IDs, command lines,
systemd units, services, or unrelated port inventory. Hostname bind addresses
and unreadable socket tables produce an inconclusive result and block
registration. IPv6 wildcard binds are treated conservatively because procfs
does not reliably expose every socket's IPv4-mapped dual-stack setting.

The helper repeats the conflict check before writing, and the systemd
`ExecStartPre` guard repeats it immediately before Core starts. This narrows
the race between preflight and bind; a successful read-only check is not a
permanent reservation of a port. The Core process remains the final authority
when it attempts to bind.

When a new config is registered over a prior Manager-owned config, the helper
keeps one immediately previous generation under the root-only config-history
directory. Both wrapper and node graph are stored with separate SHA-256
hashes and the ownership marker stores their config UUID, role and provenance.
Unowned or hash-mismatched history is treated as a conflict and is never
reused. The rollback action is allowed only while this Manager's Core service
is stopped, both current and previous generations verify, and the previous
generation's listener ports pass the same targeted check. Rollback swaps the
two generations, so the former current config becomes the new rollback point.
Only one previous generation is retained.

Writes are atomic and prior file contents and ownership metadata are restored
if registration or rollback fails. Neither operation starts or restarts Core,
opens firewall ports, changes network settings, deploys to another server, or
inspects or adopts another WaterWall installation. Repeat registration
separately on each host using that host's own Manager and select that host's
endpoint role.

## Prepared local deployment candidate

The authenticated panel also exposes a separate prepare-only operation. It
accepts one deployment UUID, an explicit local endpoint role, a strict
high-level Tunnel Builder blueprint and an optional candidate lifetime. The
backend regenerates both graphs, validates their pair, checks only the selected
local graph's listener ports and runs both graphs through the isolated
networkless startup validator against this Manager's installed Core build.

The root helper repeats the selected graph's provenance and listener checks,
requires the Manager-owned Core service to already be stopped, then stores
exactly two fixed files under the Manager-owned
/var/lib/waterwall-manager-core/staged-candidate/ directory. The directory is
root-owned mode 0700; the generated Core wrapper and node graph are root-owned
mode 0600. The root ownership marker binds the candidate UUID and shared
deployment UUID to this Manager's installation ID, installed Core version,
local role, canonical topology digest, both file hashes, node count, creation
time, expiry and a SHA-256 verifier for a random 32-byte one-time prepare
token. The plaintext token is returned only once by the prepare API; it is
never stored in the ownership marker or candidate files.

Only one unexpired candidate may exist for a Manager. The default lifetime is
300 seconds and the allowed range is 30 to 600 seconds. Status reports only
sanitised candidate metadata and never returns the token or its verifier.
Cancellation requires the exact candidate UUID and the one-time token.
An expired candidate can be automatically removed during a later prepare only
after its ownership record, fixed file set, file modes, wrapper, graph shape
and hashes all verify. A corrupt or unowned staging path blocks reuse; it is
not recursively deleted or adopted.

Preparing never writes /etc/waterwall-manager-core/core.json or
runtime/nodes.json, never modifies config-history, never starts/stops/restarts
the Core service, and never changes firewall or unrelated host resources.
While a candidate exists, active config registration, rollback and Core
binary update are blocked until the candidate is cancelled or expires. The
existing Core service must already be stopped before prepare can proceed;
the helper will not stop it on the administrator's behalf.

This is a local panel operation behind the existing administrator session and
CSRF protections. The Agent v1 dispatcher remains read-only and does not
dispatch prepare requests. Outbound Agent coordination, remote prepare
dispatch, two-host receipt comparison, commit, verify and partial-failure
rollback are still separate implementation steps.

Start/Restart become available only after both registered files and their
ownership hashes verify. Starting the service remains a separate explicit
administrator action. Coordinated cross-host deployment remains a separate
step.

## Panel/API surface

- GET /api/core/status — ownership-verified install and fixed-unit state.
- GET /api/core/logs?lines=100 — up to 200 lines from the dedicated unit
  journal. Common credential fields are redacted before output.
- POST /api/core/install — install/update the official release using
  {"version":"latest"} or a pinned version.
- POST /api/core/config/register — regenerate, port-check and validate a topology
  blueprint, then register only its explicitly selected local endpoint role.
- POST /api/core/config/prepare — validate both graphs and stage one short-lived,
  hash-bound candidate for this Manager's selected local role without changing
  the active configuration or Core service state.
- POST /api/core/config/prepare/cancel — discard only the matching staged
  candidate after checking its UUID and one-time prepare token.
- POST /api/core/config/rollback — restore the immediately previous
  hash-verified config generation for this Manager only.
- POST /api/core/service/start, /stop, /restart — allowlisted actions on
  the dedicated unit only.

All routes are behind the normal single-admin session and CSRF protections.
The root helper accepts only the fixed actions and validates all arguments;
the backend never invokes a shell or accepts arbitrary paths, commands, unit
names, URLs, or firewall operations.

## Upgrade and uninstall

Manager upgrades refresh the root helper and bridge, then enable the local
helper socket. Manager uninstall disables that socket and removes the panel
application. When the Core runtime is preserved, the root helper and bridge
assets remain installed but the socket stays disabled until Manager is
reinstalled. Full removal also removes the helper bridge after the verified
Core runtime has been removed. If a Manager-owned Core was installed, its
binary, dedicated systemd unit, config directory and running state are
preserved. The root helper and its integrity stamp are also retained when the
Core runtime exists, because the unit uses the helper as its boot-time config
ownership guard. Without the panel the helper socket is disabled, so the Core may continue
running and must be managed manually or by a reinstalled Manager. If no Manager-owned Core runtime exists, uninstall also
removes the unused helper and stamp. Unrelated WaterWall installations are
never affected.

## Remaining limitations

The local registration flow performs targeted TCP listener conflict checks
and retains one previous hash-verified config generation with a stopped-service
rollback action. The local prepare-only API now stores one short-lived,
owner-bound candidate without touching the active config or service. It still
does not prove end-to-end peer connectivity, configure the peer Manager,
coordinate a cross-host deployment, or reserve a port permanently after the
read-only preflight. Core remains
stopped after registration and rollback. No process/service discovery or
changes to unmanaged listeners are part of this feature.
