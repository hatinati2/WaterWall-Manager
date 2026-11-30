# Security model

## Panel address and login

The panel remains HTTP-only by explicit product requirement. The installer collects one admin username and password, then generates a long random URL path. The panel address is:

`http://SERVER_IP:PORT/RANDOM_PATH`

Only the configured username/password pair is accepted. There is no public registration, second admin, reseller account or TOTP flow. Passwords are stored as scrypt hashes; sessions use HttpOnly, SameSite=Strict cookies and CSRF checks for state-changing API requests. Requests outside the configured path return 404.

## HTTP limitation

HTTP provides no transport encryption. Passwords, session cookies, configuration and API responses can be read or modified by a network observer. A random URL path is not encryption and does not replace authentication.

Recommended operational posture:
- Prefer routine access through a trusted VPN.
- Restrict public source addresses with firewall allowlists where feasible.
- Use a long, unique admin password.
- Keep the panel on its own selected port; do not take over ports 80/443 or modify unrelated Hiddify, HAProxy, GOST or WaterWall listeners.
- Never expose the Agent control port publicly without authenticated encryption and strict firewall rules.
- Never commit keys, passwords, generated secret paths or live server configs.

## Installer secrets

The installer writes the username, password hash, random path, panel port and session signing secret to a root-owned environment file. Its directory is mode 0750 and the file is mode 0640, owned by root and readable by the dedicated Manager service group; the service account cannot modify it. The installer must not print or log the password or hash. The full panel URL template and admin username are displayed to the operator at the end of installation; the password is not displayed. Secret-path values must be redacted from access and error logs.

## Agent security

Use unique Agent identities, short-lived one-time enrollment material, mutually authenticated encryption, replay protection, bounded messages, key rotation/revocation and typed command allowlists. Do not provide arbitrary shell-command execution through the API.

## Runtime safety

Never overwrite unmanaged config files or unrelated systemd services. Detect port conflicts before writing. Use atomic writes and rollback snapshots. Redact credentials, tokens, UUIDs, private keys and secret paths from logs/responses. Constrain paths to approved directories.
