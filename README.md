# WaterWall Manager

A per-server, self-hosted management panel for the [WaterWall networking core](https://github.com/radkesvat/WaterWall).

> **Status: active development with a two-host deployment path.** The read-only reference catalog, documented `core.json` validator, Node Catalog workbench, full graph/pair validation, generic two-endpoint compiler and TCP topology builder are implemented. The 96 per-node schemas are documentation-extracted (not runtime-verified) from the official public-node inventory; runtime support remains a separate installed-build gate. The single-admin HTTP panel, Ubuntu installer, restricted local Core helper, backup/upgrade/uninstall flows and Manager-owned Core lifecycle are implemented. Agent identities use Ed25519. The default **Servers** onboarding flow uses a one-time `WWM1.` invitation code and the dedicated `Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s` PSK exchange (HKDF-SHA256) over direct TCP, with automatic WebSocket fallback, to enroll the peer's public identity and exchange public trust material. Normal post-pairing Agent operations use TLS 1.3 mTLS with exact identity binding and replay protection; the Manager private Ed25519 keys remain on their respective hosts. Only the exact one-time bootstrap operation can run without an Agent client certificate; normal Agent operations still require TLS 1.3 mTLS, exact identity binding and replay protection. The older manual pairing workflow remains available under Advanced recovery. The optional Agent listener systemd unit is installed disabled/inactive and is enabled only by an explicit invitation action; no firewall rule is opened automatically. The two-host Prepare/Commit/Verify/server-first Activate/Health/Rollback workflow remains a separate, explicit Core deployment path. Automated certificate renewal/CA rotation and application-level proxy health tests remain future work; any separate live-host acceptance is deferred to final project review and is not an installation or merge prerequisite. Manager-owned Core stays stopped until a valid configuration created by that Manager is registered and explicitly deployed. Existing WaterWall resources are never adopted or managed. See [the roadmap](docs/ROADMAP.md).

## Product goals

- One local panel and Agent on every server that runs WaterWall.
- Exactly one administrator account per installation. No public registration, reseller accounts, or multi-tenant roles.
- HTTP panel access on the explicitly requested port, reachable through both public and VPN interfaces. The panel URL includes a cryptographically random secret path.
- Visual chain builder plus an expert JSON editor.
- Version-aware catalog of WaterWall nodes and settings, validated against the installed WaterWall binary before deployment.
- Safe multi-server deployment: generate both sides, validate, back up, apply atomically, restart, health-check, and roll back on failure.
- Monitoring, logs, backups, audit history, and per-tunnel lifecycle management.

## Documentation

- [Product scope and capability requirements](docs/PRODUCT-SCOPE.md)
- [Master project handoff and operating brief](docs/MASTER-PROJECT-HANDOFF.md)
- [Structured product test matrix and evidence gaps](docs/PRODUCT-TEST-MATRIX.md)
- [Safe WaterWall runtime discovery](docs/RUNTIME-DISCOVERY.md)
- [Manager-owned Core installation and service lifecycle](docs/CORE-LIFECYCLE.md)
- [Archived / disabled historical runtime validation](docs/ISOLATED-RUNTIME-VALIDATION.md)
- [Staging runtime acceptance](docs/STAGING-RUNTIME-ACCEPTANCE.md)
- [Architecture and safe deployment](docs/ARCHITECTURE.md)
- [Security model and HTTP warning](docs/SECURITY.md)
- [Ubuntu one-line installation](docs/INSTALLATION.md)
- [Panel access recovery (username, URL and password reset)](docs/ACCESS-RECOVERY.md)
- [WaterWall core.json settings](docs/CORE-SETTINGS.md)
- [WaterWall node catalog](docs/NODE-CATALOG.md)
- [Two-endpoint pair validation](docs/DUAL-ENDPOINT-VALIDATION.md)
- [Source-pinned graph connection types and bridge guidance](docs/GRAPH-CONNECTION-TYPES.md)
- [Generic pair config compiler](docs/PAIR-CONFIG-COMPILER.md)
- [Development roadmap](docs/ROADMAP.md)
- [Saved Tunnel Design Library and multi-tunnel roadmap](docs/TUNNEL-LIBRARY.md)
- [Agent protocol and TLS listener](docs/AGENT-LISTENER.md)
- [Manager/Agent TLS certificate choices and WaterWall tunnel compatibility](docs/AGENT-TLS-CERTIFICATES.md)
- [Manager-only state backup, verification and restore](docs/BACKUP-RESTORE.md)
- [Safe Manager application upgrade](docs/UPGRADE.md)
- [Safe Manager uninstall](docs/UNINSTALL.md)
- [Agent pairing and identity](docs/AGENT-PAIRING.md)
- [Two-server tunnel quickstart (Persian)](docs/TWO-SERVER-QUICKSTART.md)
- [Peer pairing and TCP service forwarding walkthrough (Persian)](docs/PEER-AND-TCP-SERVICE-FORWARDING.md)
- [Guided WireGuard packet tunnel template](docs/WIREGUARD-TUNNEL-TEMPLATE.md)
- [Guided WireGuard account-backed connection mode](docs/WIREGUARD-CONNECTION-MODE-TEMPLATE.md)
- [Browser-only WireGuard Client handoff](docs/WIREGUARD-CLIENT-TRANSFER.md)
- [Short-lived Client endpoint transfer codes](docs/SHORT-LIVED-CLIENT-ENDPOINT-CODES.md)
- [Guided Client endpoint transfer in paired templates](docs/GUIDED-TEMPLATE-ENDPOINT-TRANSFER.md)
- [Guided TUN / RawSocket packet gateway and Router](docs/PACKET-ADAPTER-ROUTER-TEMPLATE.md)


## Peer pairing and TCP service forwarding (Persian)

برای راه‌اندازی دو سرور، ابتدا در صفحهٔ **Servers** روی Manager آلمان یک کد یک‌بارمصرف با نقش **Server** بسازید؛ سپس آن را در Manager ایران با **Connect securely** وارد کنید. پس از Pairing، روی Manager آلمان مجوز **Server endpoint** را برای Agent ایران فعال کنید.

سپس از **Tunnel Builder → TCP service forwarding** طرح Client/Server را بسازید. برای استقرار Peer-based، همان فایل طراحی را روی هر دو Manager بارگذاری و با نام یکسان به‌صورت Draft ذخیره کنید؛ روی ایران نقش **CLIENT** و روی آلمان نقش **SERVER** را انتخاب کنید. از بخش **Multi-Tunnel Deployment** ابتدا **Validate local selection** و **Prepare both endpoints** را اجرا کنید و فقط پس از آماده‌شدن هر دو سمت، در زمان نگهداری مناسب **Confirm live Deploy** را بزنید.

**توجه:** کد Peer با پیشوند `WWM1.` فقط دو Manager را جفت می‌کند؛ کد Quick TCP tunnel با پیشوند `WWM1:` یک انتقال جداگانه است و برای تونل تک‌مسیره به Pairing نیاز ندارد. راهنمای کامل، پورت‌ها، مقادیر نمونه و روش سریع در [راهنمای فارسی Peer و TCP Service Forwarding](docs/PEER-AND-TCP-SERVICE-FORWARDING.md) آمده است.

## Repository layout

- `backend/` — FastAPI control plane and local host manager.
- `frontend/` — React + TypeScript web interface.
- `catalog/` — documented WaterWall node inventory and reference-extracted node schemas.
- `docs/` — product scope, architecture, security and implementation roadmap.


## Ubuntu installation

Install on Ubuntu 24.04 or newer using an interactive terminal:

```
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh | sudo bash
```

The installer asks for a TCP port, one admin username and one password (hidden input + confirmation), then generates the random URL path. The panel login remains HTTP-only and single-admin; no TOTP or HTTPS step is added. The panel is HTTP-only and is served at \`http://SERVER_IP:PORT/RANDOM_PATH\`. Read [Installation](docs/INSTALLATION.md) and [Security](docs/SECURITY.md) before exposing it.

This installs the Manager panel and its disabled/inactive optional Agent listener unit; it does not start the Agent listener, open an Agent port, install WaterWall Core, alter existing WaterWall tunnels, modify firewall rules, or take over ports 80/443. The one-time-pairing workflow is included in the main branch; the standard installation command above installs it.

## Access recovery, upgrade and uninstall testing

On an existing server, fetch and run the current upgrader from `main`. This is important for older installations whose local upgrade script may not contain the latest permission and rollback fixes:

```bash
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/upgrade.sh | sudo bash
```

Show the saved panel URL and administrator username (the password is never stored in reversible form):

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh show
```

Set a new password if it was forgotten:

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh reset-password
```

The password reset prompts securely, preserves the panel URL and username, and invalidates existing login sessions. It cannot reveal the old password.

### Uninstall modes

The uninstaller has three explicit modes. Running it without `--apply` is read-only:

- **`--keep-state`** removes the panel application and service but preserves Manager settings, state, account/group and any Manager-owned Core runtime.
- **`--remove-state`** also removes active Manager settings/state and the dedicated account/group, but preserves Manager-owned Core.
- **`--remove-all`** removes the panel, active Manager data/account, and the Core runtime installed by this Manager on this same host after its ownership marker, binary/config hashes, directory contents and fixed systemd unit have all been verified.

**Full removal stops the Manager-owned Core service, so tunnels currently running in that Core instance will stop.** It does not remove a separate manually installed WaterWall service, any third-party/old tunnel, or anything on another VPS. If ownership cannot be proven, the Core resources are left untouched and the uninstall stops instead of guessing.

### Interactive uninstall

Run the current uninstaller with `--interactive` for a terminal menu. On an
older installation, download the latest script first so the menu is available;
the temporary file keeps the terminal attached for the interactive prompts:

```bash
run_manager_uninstall() {
  local tmp_script status
  tmp_script="$(mktemp)" || return
  curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/uninstall.sh -o "$tmp_script" || {
    status=$?
    rm -f "$tmp_script"
    return "$status"
  }
  sudo bash "$tmp_script" --interactive
  status=$?
  rm -f "$tmp_script"
  return "$status"
}
run_manager_uninstall
```

The default is full removal with verified Manager/Core backups. The menu also
offers full removal without creating a new backup, panel-only removal while
preserving Manager data and Core, or cancellation. Every removal choice
requires a separate typed confirmation. Running the script without arguments
remains a read-only dry run; automation continues to use explicit flags.

#### Refresh an older Core helper before uninstall

Downloading a new `uninstall.sh` does not replace the separately installed root Core helper. If an older helper rejects known date-rotated Core logs, refresh only that helper before retrying Uninstall. This path updates the helper executable and its SHA-256 ownership stamp only; it does not stop or start Core, change Core configuration, touch tunnel state, or modify systemd units/sockets:

```bash
refresh_manager_core_helper() {
  local tmp_dir status
  tmp_dir="$(mktemp -d)" || return
  mkdir -p "$tmp_dir/scripts/lib" "$tmp_dir/scripts/libexec" || {
    status=$?
    rm -rf "$tmp_dir"
    return "$status"
  }
  curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/lib/install-core-helper.sh -o "$tmp_dir/scripts/lib/install-core-helper.sh" || {
    status=$?
    rm -rf "$tmp_dir"
    return "$status"
  }
  curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/libexec/waterwall-manager-core -o "$tmp_dir/scripts/libexec/waterwall-manager-core" || {
    status=$?
    rm -rf "$tmp_dir"
    return "$status"
  }
  if sudo bash "$tmp_dir/scripts/lib/install-core-helper.sh" --helper-only; then
    status=0
  else
    status=$?
  fi
  rm -rf "$tmp_dir"
  return "$status"
}
refresh_manager_core_helper
```

If the helper refresh succeeds, run the interactive Uninstall command again. If it still refuses ownership verification, stop and inspect the new exact error; do not delete files manually.

#### What full uninstall removes

Choosing either full-removal option performs the removal in one run on the
current VPS; a second cleanup command is not normally required. On success it
removes the Manager application and Python environment
(`/opt/waterwall-manager`), panel settings and active state
(`/etc/waterwall-manager` and `/var/lib/waterwall-manager`), the private
panel backup store (`/var/lib/waterwall-manager-backups`), the dedicated
`waterwall-manager` account/group, the Manager panel service, and the
optional Manager-owned Agent listener service. It also removes the
Manager-specific Core helper/bridge, integrity stamps, helper units and
sudoers permission. If—and only if—the ownership record, hashes, fixed
systemd unit and expected directory contents verify, it removes the
Manager-owned Core service, binaries, configuration, state and logs.

The operation is local to the VPS where it runs. It does not remove a separate
manually installed or third-party WaterWall service, resources on another VPS,
shared operating-system packages, unrelated systemd services, or firewall
rules. If Manager ownership of a Core resource cannot be proven, that resource
is deliberately left untouched and the uninstall stops rather than guessing.
Review any reported refusal or rollback warning; do not use manual deletion
commands to bypass the ownership checks.

#### Backup files and retained items

The backup choice is separate from removal of the active installation.
**Full removal with backup** creates verified recovery archive(s) under
`/var/backups/waterwall-manager`; those archives intentionally remain after
uninstall and are not encrypted. **Full removal without backup** creates no
new archives, but any archives already in that directory are intentionally
left untouched. Thus the no-backup choice removes the live Manager
installation, but does not erase historical recovery archives. The existing
backup-purge flags are documented in [Safe Manager uninstall](docs/UNINSTALL.md).

### Uninstall test coverage

The destructive acceptance suite runs on a disposable GitHub-hosted Ubuntu runner. It checks full-removal orchestration, Core ownership-preflight failures, rollback behavior, backup retention/purge and sentinels for unrelated resources. Core helper unit tests also cover the helper's uninstall/rollback paths. Any additional live-host acceptance is deferred to final project review and is not required to merge or install the current Manager release.

**Should a live uninstall acceptance run be chosen later, use a disposable Ubuntu VPS or a restorable provider snapshot. Never run the apply command on a production host just to test uninstall.**

First preview the full removal. It does not stop or change services or delete files:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-all
```

Review the output. If the preview succeeds and you intend to delete the Manager panel, its active data, and the Manager-owned Core/tunnels on this host, run:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-all --confirm-manager-only --confirm-remove-all
```

The uninstaller creates and verifies a private Manager backup and a separate Core backup. Both are retained under `/var/backups/waterwall-manager` by default. These archives are **not encrypted** and may contain private keys, credentials and tunnel configs.

For a disposable test VPS where no Manager or Manager-owned Core recovery
archive is wanted, skip creating both archives with an additional explicit
confirmation:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh \
  --apply --remove-all --confirm-manager-only --confirm-remove-all \
  --no-backup --confirm-no-backup
```

This leaves any pre-existing archive files untouched and creates no new
uninstall archives. Temporary rollback staging still protects the uninstall
operation itself, but there is no post-removal recovery archive.

For permanent removal of previously existing archives, use the separate
`--purge-backups --confirm-purge-backups` flags. That option deletes only
root-owned private Manager archive files after a tar integrity check. Once
purged, they cannot be used for recovery.

The uninstaller intentionally leaves shared operating-system packages, UFW/cloud firewall rules, unrelated services, binaries, configs, listeners, ports and files untouched. Older firewall rules have no durable ownership record and may be shared. Read [Safe Manager uninstall](docs/UNINSTALL.md) and [Core lifecycle](docs/CORE-LIFECYCLE.md) for all paths and boundaries.

See [Access recovery](docs/ACCESS-RECOVERY.md), [Safe Manager uninstall](docs/UNINSTALL.md) and [Safe Manager application upgrade](docs/UPGRADE.md) before running these commands.

## Check the installed panel

Run these commands on the server to verify the Manager API and identify the source revision currently installed.

Check the local API health endpoint. The command reads the configured port and base path from `manager.env`; it does not print the secret path:

```bash
sudo bash -c 'source /etc/waterwall-manager/manager.env; curl --max-time 5 -sS -w "\nHTTP %{http_code}\n" "http://127.0.0.1:${WATERWALL_MANAGER_PORT}${WATERWALL_MANAGER_BASE_PATH}/api/health"'
```

A healthy response includes `"status":"ok"` and `HTTP 200`.

Show the Git revision checked out in the installed source directory:

```bash
sudo git -C /opt/waterwall-manager/source log -1 --format='%H %s'
```

The revision identifies the source checkout; it does not by itself prove that the running service is healthy. Use the health check above as a separate runtime check.

## Local development

Backend:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
uvicorn waterwall_manager.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

Open the Vite URL printed in the terminal. The development server proxies `/api` to FastAPI on localhost:8000.

### Read-only catalog API

- `GET /api/health` — API liveness.
- `GET /api/catalog/summary` — catalog source/version and family counts.
- `GET /api/catalog/nodes?page_size=100` — documented node inventory; supports `q`, `family`, `page`, and `page_size`.
- `GET /api/catalog/nodes/{node_type}` — one node reference.
- `GET /api/catalog/legacy` — historical/unlisted node names, kept separate from the current inventory.
- `GET /api/catalog/core-settings` — process-wide `core.json` settings reference.
- `POST /api/validate/core` — non-mutating validation of documented `core.json` constraints; unknown keys are preserved as warnings.
- `GET /api/catalog/schemas` and `GET /api/catalog/schemas/{node_type}` — list or retrieve extracted, versioned per-node JSON Schemas.
- `POST /api/validate/node/{node_type}` — validate one node object against its reference schema plus cross-field semantics.
- `POST /api/validate/config` — validate a full WaterWall config file: duplicate names, `next` references, Router/PacketSplitStream branch targets, source-registered Bridge pairs and fallback/destination branches, documented chain heads/ends, disconnected nodes, cycles, and source-pinned L3/L4/stream/datagram compatibility, including 19 settings-dependent node contracts. Incompatible links include candidate WaterWall bridge nodes and required adapter settings; named branch relations are checked against resolved side layers, while unknown internal/provider-dependent branches remain explicit warnings.
  The validator also accounts for settings that cause WaterWall to insert internal layer adapters, including `WireGuardServer` connection mode.
- `POST /api/validate/pair` — validate two generic endpoint config graphs and compare explicitly mapped Encryption, Mux, Header and other currently catalogued client/server node pairs.
- `POST /api/compile/pair` — validate, normalize and return two in-memory JSON config artifacts for arbitrary user-named endpoints. It never writes files or deploys.
- `POST /api/runtime/probe` — authenticated, CSRF-protected `--version` probe of only the ownership-verified Manager Core binary; unmanaged binaries are not probed.
- `GET /api/core/status` and `GET /api/core/logs` — bounded status and redacted journal output for the fixed Manager-owned Core unit.
- `POST /api/core/capabilities/report` — read-only capability report for 1–256 WaterWall node type names against this Manager's exact owned Core artifact. The payload contains node names only, never graph settings or credentials. Reports compile-time inclusion only; it does not start Core or validate traffic.
- `POST /api/core/install` — install/update an official release selected by `latest` or an exact version; verifies GitHub SHA-256 and ELF architecture.
- `POST /api/core/service/{action}` — allowlisted Start/Stop/Restart for `waterwall-manager-core.service`; Start/Restart require a registered Manager-generated config.
- `POST /api/runtime/validate-pair` — retired compatibility route; always returns HTTP 410 and does not launch a Core process, Bubblewrap, a namespace or a sandbox. The former implementation is archived.

The WaterWall Core page manages only the Core binary, service unit, and configuration ownership record created by this Manager. Existing WaterWall services, tunnels, configs, listeners and firewall rules are outside its scope and are not adopted or altered. See [Core lifecycle](docs/CORE-LIFECYCLE.md).

The Tunnel Builder page contains a full `nodes[]` config editor, per-edge layer compatibility diagnostics with bridge recommendations, graph/pair validation, and a generic two-endpoint compiler with JSON downloads. `client` and `server` are protocol roles, not geographic locations. The compiler accepts two supplied graphs, makes documented Encryption defaults explicit, and returns both files in memory; it does not write to hosts, deploy, or restart services. Separately, the high-level TCP topology builder can generate a two-endpoint blueprint, and the explicit two-Manager deployment workflow can stage, commit, verify, activate and health-check only the selected Managers' own Core candidates, with compensating rollback on failure. See the [two-server quickstart](docs/TWO-SERVER-QUICKSTART.md).

The 96 extracted node schemas cover TCP/UDP transport, Encryption, Mux, Header, SOCKS5, VLESS, VMess, Trojan, HTTP/TLS, Reality, QUIC, KCP, WireGuard, TUN, routing, packet bridges, HTTP proxy, synthetic Tester/SpeedTest, ICMPv4 Ping, KeepAlive and diagnostic nodes. The Node Catalog includes a schema workbench: inspect documented options, edit an example JSON object, and run non-mutating validation. These schemas are documentation-derived and do not by themselves prove support in an installed binary. The Manager currently carries exact source-audited compile-time profiles for all five v1.6.3 Linux release artifacts its selector can choose: `Waterwall-linux-clang-x64.zip`, `Waterwall-linux-gcc-x64.zip`, `Waterwall-linux-gcc-x64-old-cpu.zip`, `Waterwall-linux-gcc-arm64.zip`, and `Waterwall-linux-gcc-arm64-old-cpu.zip`. Each profile is bound to that exact official archive SHA-256 and this Manager's verified owned binary. Other releases, assets, archive digests and build recipes remain unknown until independently audited. Unknown or unsupported node evidence fails closed before Start/Restart or activation. The capability report contains node type names only; it never submits graph settings, private keys or credentials to the privileged helper. End-to-end traffic and application health remain separate non-production operational acceptance gates. Runtime sandbox/isolated validation is frozen under RED LINE D and archived; it is not installed, invoked, or required for feature development, upgrades, staging, or deployment.

These endpoints expose reference metadata, non-mutating graph/pair validation, compile-time capability evidence and compiler results. Compiled artifacts contain the supplied credentials and must be kept private. The source-audited profiles prove compile-time node inclusion only; they do not prove schema/setting acceptance by the executable, service startup, handshake, connectivity, application health or production readiness.

## Security warning

HTTP is an explicit product requirement and is not silently replaced with HTTPS. Plain HTTP does **not** encrypt credentials, cookies, or configuration in transit. A secret URL path is not encryption. Before public exposure, use the installer-created admin username/password, rate limiting, firewall/IP restrictions where practical, and prefer a trusted VPN for routine access. The current scaffold is for development only and must not be exposed to the public internet.

See [Security](docs/SECURITY.md) before deployment.
