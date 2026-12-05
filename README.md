# WaterWall Manager

A per-server, self-hosted management panel for the [WaterWall networking core](https://github.com/radkesvat/WaterWall).

> **Status: foundation / active development.** The read-only reference-catalog API, documented `core.json` validator, Node Catalog workbench, single-node/full-graph/pair validators, and generic two-endpoint config compiler are implemented. Ninety-six per-node schemas are documentation-extracted (not runtime-verified) from a 96-entry official public-node inventory; the deprecated UDP shared-socket node is retained only for compatibility. The single-admin HTTP login, random panel path, persistent failed-login throttling, privacy-preserving login audit view, Ubuntu one-line installer, and dedicated HTTP systemd service are implemented in code. The installer still needs a controlled live-host acceptance test. Agent identity, administrator pairing APIs, the peer-management page, TLS 1.3 mutual-authentication contexts, short-lived CA-signed Agent client-certificate issuance for approved peers, strict Ed25519/SAN identity binding and durable request replay checks are implemented as library primitives. A first-use Manager CA provisioning/store primitive now creates and privately persists a self-signed Ed25519 root for Agent certificates, and a Manager server-certificate provisioning primitive stores a CA-signed identity for explicit operator-supplied DNS/IP names. The Manager can assemble a TLS 1.3 mTLS server context with either its private self-signed CA or an imported externally issued domain certificate; its CA trust and Agent identity checks remain separate. The CA and server-identity features remain local library primitives. An optional inbound TLS 1.3 Agent listener is available as an explicit standalone command; it is not started by installation or upgrade. CA backup/rotation, server-certificate renewal, trust distribution to Agents, remote enrollment, an outbound Agent connector and the Agent daemon are not implemented. These Manager/Agent certificates do not alter WaterWall tunnel node configuration. Full protocol-specific pair checks, exact per-node capability inventory and remote deployment remain outstanding. Isolated startup-window runtime validation is implemented, but still requires acceptance on a disposable staging host. Official WaterWall Core installation for amd64/arm64 is automatically attempted during a fresh Manager install and when upgrading an installation that has no Manager-owned Core. The panel provides a simple retry action, status and service controls. Core is enabled for boot but remains stopped until a tunnel config created by this Manager is registered; installing Core does not create or deploy a tunnel. Existing WaterWall resources are never adopted or managed. See [the roadmap](docs/ROADMAP.md).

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
- [Safe WaterWall runtime discovery](docs/RUNTIME-DISCOVERY.md)
- [Manager-owned Core installation and service lifecycle](docs/CORE-LIFECYCLE.md)
- [Isolated runtime validation](docs/ISOLATED-RUNTIME-VALIDATION.md)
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
- [Agent protocol v1 (TLS/replay primitives; no listener or Agent daemon)](docs/AGENT-PROTOCOL.md)
- [Manager/Agent TLS certificate choices and WaterWall tunnel compatibility](docs/AGENT-TLS-CERTIFICATES.md)
- [Manager-only state backup, verification and restore](docs/BACKUP-RESTORE.md)
- [Safe Manager application upgrade](docs/UPGRADE.md)
- [Safe Manager uninstall](docs/UNINSTALL.md)
- [Agent pairing and identity (admin API + UI; no remote listener)](docs/AGENT-PAIRING.md)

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

This installs the Manager panel service only; it does not install or alter WaterWall, existing tunnels, or ports 80/443. A live VPS acceptance test is still outstanding.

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

### Test the uninstaller

The uninstaller's destructive acceptance tests run in CI on a disposable GitHub-hosted Ubuntu runner. They cover dry-run behavior, both state-retention modes, backup failures, rollback, Manager-owned Core preservation and protection of unrelated resources. This verifies the scripted scenarios; it does not replace acceptance on a separate disposable VPS.

**Use a disposable Ubuntu VPS or a restorable provider snapshot for the real uninstall test. Do not run an apply command on a production Manager host just to test it.** Even though the uninstaller does not alter WaterWall tunnels, a successful uninstall stops and removes the Manager panel service.

First, preview the default application-only removal. This is read-only:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run
```

You can also preview the more destructive state-removal mode without making changes:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --dry-run --remove-state
```

For the first real test, use **keep-state**. It removes the Manager application and its systemd unit, but preserves the Manager settings, state, service account and group. It also creates and verifies a private pre-uninstall backup:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --apply --keep-state --confirm-manager-only
```

After a successful run, verify the expected Manager-only result:

```bash
sudo test ! -e /opt/waterwall-manager && echo "Manager application removed"
sudo test ! -e /etc/systemd/system/waterwall-manager.service && echo "Manager unit removed"
sudo test -d /etc/waterwall-manager && echo "Manager settings preserved"
sudo test -d /var/lib/waterwall-manager && echo "Manager state preserved"
sudo ls -lh /var/backups/waterwall-manager/
```

To test the reinstall path after the keep-state test, run the official installer on that disposable host:

```bash
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh | sudo bash
```

The installer reuses the existing dedicated Manager account and preserved state only when their ownership and identity checks pass. It prompts for panel setup again and writes new panel settings.

**Only on a disposable VPS**, you can additionally test the full state-removal mode. It removes the active Manager settings/state and the dedicated account/group, but deliberately retains the verified pre-uninstall archive:

```bash
sudo bash /opt/waterwall-manager/source/scripts/uninstall.sh --apply --remove-state --confirm-manager-only --confirm-remove-state
```

The backup directory is root-owned and mode `0700`, but its archives are **not encrypted** and can contain secrets and private keys. Do not upload them to tickets or public storage. Existing archives are never deleted by the uninstaller.

The uninstaller does not stop, restart, reconfigure or inspect unrelated WaterWall services, binaries, tunnel configs, ports or firewall rules. A Manager-owned Core runtime is preserved. See [Safe Manager uninstall](docs/UNINSTALL.md) and [Core lifecycle](docs/CORE-LIFECYCLE.md) for the exact scope.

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
- `POST /api/core/install` — install/update an official release selected by `latest` or an exact version; verifies GitHub SHA-256 and ELF architecture.
- `POST /api/core/service/{action}` — allowlisted Start/Stop/Restart for `waterwall-manager-core.service`; Start/Restart require a registered Manager-generated config.
- `POST /api/runtime/validate-pair` — authenticated, CSRF-protected startup check for two supplied graphs in separate bubblewrap network namespaces; it does not deploy or test external connectivity.

The WaterWall Core page manages only the Core binary, service unit, and configuration ownership record created by this Manager. Existing WaterWall services, tunnels, configs, listeners and firewall rules are outside its scope and are not adopted or altered. See [Core lifecycle](docs/CORE-LIFECYCLE.md).

The Tunnel Builder page contains a full `nodes[]` config editor, per-edge layer compatibility diagnostics with bridge recommendations, graph/pair validation, and a generic two-endpoint compiler with JSON downloads. `client` and `server` are protocol roles, not geographic locations. The compiler accepts two supplied graphs, makes documented Encryption defaults explicit, and returns both files in memory; it does not write to hosts, deploy, or restart services.

The 96 extracted node schemas cover TCP/UDP transport, Encryption, Mux, Header, SOCKS5, VLESS, VMess, Trojan, HTTP/TLS, Reality, QUIC, KCP, WireGuard, TUN, routing, packet bridges, HTTP proxy, synthetic Tester/SpeedTest, ICMPv4 Ping, KeepAlive and diagnostic nodes. The Node Catalog includes a schema workbench: inspect documented options, edit an example JSON object, and run non-mutating validation. These schemas are documentation-derived and still require validation against the exact installed WaterWall binary. An isolated startup-window check validates only the node types present in the submitted endpoint graphs; it does not mark the entire 96-entry catalog runtime-verified.

These endpoints expose reference metadata and non-mutating validation/compiler results. Compiled artifacts contain the supplied credentials and must be kept private. They do not imply that a custom or installed WaterWall binary supports every catalog item. Runtime capability detection and per-node settings-schema validation remain deployment gates.

## Security warning

HTTP is an explicit product requirement and is not silently replaced with HTTPS. Plain HTTP does **not** encrypt credentials, cookies, or configuration in transit. A secret URL path is not encryption. Before public exposure, use the installer-created admin username/password, rate limiting, firewall/IP restrictions where practical, and prefer a trusted VPN for routine access. The current scaffold is for development only and must not be exposed to the public internet.

See [Security](docs/SECURITY.md) before deployment.
