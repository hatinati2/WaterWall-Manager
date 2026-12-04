# Panel access recovery

## Show the saved panel URL and administrator username

Run this on the server that hosts the Manager:

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh show
```

The command prints:
- the complete HTTP panel URL, including its secret path;
- the configured administrator username;
- the configured panel TCP port;
- local IP addresses detected on the server.

Replace `SERVER_IP` in the printed URL with the public IP, VPN IP or DNS name that you use to reach the server. A private/LAN address detected by the command may not be reachable from outside that network.

The secret URL path is a credential-like secret. Do not post the output publicly, paste it into support tickets, or share it in screenshots.

## Reset a forgotten password

The password is stored as a one-way scrypt hash. The original password cannot be displayed or recovered. Set a new one interactively:

```bash
sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh reset-password
```

The command asks for the new password twice without echoing it to the terminal. The password must contain at least 12 characters.

On success:
- the existing administrator username is preserved;
- the panel port and secret URL path are preserved;
- only the password hash is replaced;
- a new session-signing secret is generated, invalidating existing browser sessions;
- the Manager service is restarted only if it was active before the reset.

If the Manager service was inactive, the command saves the new credentials but does not start it. Start it after checking the service:

```bash
sudo systemctl start waterwall-manager.service
```

The reset command does not print the password, its hash, or the session-signing secret. It does not alter WaterWall Core, tunnel configuration, firewall rules or ports.

## Required version

The `recover-access.sh` command is included in current Manager source releases. On an existing server, update the Manager first if the script is missing:

```bash
sudo bash /opt/waterwall-manager/source/scripts/upgrade.sh
```

The upgrade script creates and verifies a Manager-only backup before replacing the Manager application. Read [Upgrade](UPGRADE.md) first.

## Uninstall

For Manager-only removal, including a no-change preview and the difference between preserving or removing Manager state, follow [Uninstall](UNINSTALL.md). The uninstaller never removes WaterWall Core or its tunnel configurations.

## HTTP security note

The panel is HTTP-only. Its secret URL path does not encrypt passwords, cookies or panel traffic. Use a trusted VPN when possible and restrict network access to trusted addresses.
