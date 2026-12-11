# Ubuntu installation

## Supported platform

- Ubuntu 24.04 LTS or newer.
- Root access and an interactive terminal.
- Public access to GitHub, Ubuntu package repositories and npm/Python package indexes.
- The installer requires Python 3.11+, Node.js 18+, npm, systemd and bubblewrap. It installs missing system prerequisites, but reuses an existing working Node.js/npm runtime without upgrading or replacing it. This is intentional on hosts that already run Hiddify or another panel using NodeSource. NodeSource's `nodejs` package already provides npm and conflicts with Ubuntu's separate `npm` package; the installer never requests both in the same apt transaction.

## One-line installation

After the installer change is merged into \`main\`, run:

```
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh | sudo bash
```

The installer reads sensitive answers directly from the controlling terminal, not from the curl pipe. For a staging branch, the same installer accepts `WATERWALL_MANAGER_INSTALL_BRANCH`; it validates the Git branch name before cloning.

During setup it asks for:
1. An unused TCP port from 1024 through 65535.
2. One administrator username.
3. One administrator password, entered twice with terminal echo disabled.

It generates the secret URL path and session signing key automatically. The password itself is never written to disk; only its scrypt hash is stored.

## Result

The panel is served over HTTP on all IPv4 interfaces, on the selected port and generated path:

\`http://SERVER_IP:PORT/RANDOM_PATH\`

The installer prints the address template and admin username at the end. Replace \`SERVER_IP\` with the server's public or VPN-reachable address. The password itself is not printed or stored in reversible form.

For the current one-time-pairing acceptance branch, use this command on each staging host instead of the `main` command above:

```bash
curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/feature/one-time-agent-pairing/scripts/install.sh \
  | sudo env WATERWALL_MANAGER_INSTALL_BRANCH=feature/one-time-agent-pairing bash
```

The installer:
- Creates a dedicated unprivileged \`waterwall-manager\` Linux account.
- Installs the application under \`/opt/waterwall-manager\`.
- Stores panel settings in \`/etc/waterwall-manager/manager.env\`, owned by root and readable only by the Manager service group.
- Installs and starts only \`waterwall-manager.service\`.
- Installs the optional `waterwall-manager-agent.service` unit in a disabled/inactive state. It is not started until an administrator configures the private listener settings and explicitly enables it; no Agent firewall port is opened.
- Checks the health endpoint locally before declaring success.
- Does not install WaterWall Core automatically; Core installation remains a separate explicit administrator action in the panel.
- Does not add, remove, enable, or otherwise modify any UFW, host-firewall, or provider-firewall rule. The selected panel port must already be reachable through a trusted network path.

## What it does not change

The installer does not stop, restart, replace or reconfigure existing WaterWall services; it does not install or start WaterWall Core, edit WaterWall config files or existing tunnels, change firewall rules, or take over TCP ports 80 or 443. Configure network access separately only after reviewing the exact port and source restrictions.

The installer refuses to overwrite an existing `/opt/waterwall-manager` directory or service unit. After a keep-state uninstall, it reuses an existing `waterwall-manager` account only when its system UID, dedicated primary group, home directory and non-login shell match the expected Manager identity; other pre-existing accounts are rejected.

## Service commands

```
systemctl status waterwall-manager.service
```

```
journalctl -u waterwall-manager.service -f
```

```
systemctl restart waterwall-manager.service
```

## Forgotten panel URL, username or password

To display the current panel URL and administrator username:

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh show
```

To set a new password securely if it was forgotten:

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh reset-password
```

The old password cannot be recovered because only a scrypt hash is stored. The reset command preserves the username, panel port and secret URL path, rotates the session-signing secret, and restarts the Manager only if it was already active. On existing installations, run the Manager upgrade first if the recovery script is not present.

See [Access recovery](ACCESS-RECOVERY.md) for details and [Uninstall](UNINSTALL.md) for the Manager-only removal commands.

## HTTP warning

This is HTTP-only by design. HTTP does not encrypt the password, session cookie or panel traffic in transit. A random URL path is not encryption. Use a trusted VPN whenever possible and restrict the port with firewall rules where practical.

## Scope boundary

The installer creates the Manager panel service and provisions a root-owned,
allowlisted helper for the optional Core lifecycle page. It does not download
or start WaterWall Core during the one-line install. The administrator chooses
a release from the WaterWall Core page when ready.

A Core install uses only the dedicated Manager-owned paths and
waterwall-manager-core.service. Existing WaterWall binaries, processes,
services, tunnel configs, ports and firewall rules are not discovered,
adopted, changed or stopped. The Core service is enabled for boot but is not
started until a configuration generated and registered by this Manager exists.
No sample tunnel or imported config is created. See
[Core lifecycle](CORE-LIFECYCLE.md).

An end-to-end live VPS installation and tunnel-deployment test is still
required before treating tunnel creation or production traffic as ready.
