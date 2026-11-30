# Security model

## Explicit HTTP requirement

The panel is served over HTTP because that is an explicit product requirement. It must not silently redirect to HTTPS or require TLS certificates.

HTTP provides no transport encryption. Passwords, session cookies, TOTP codes, configuration and API responses can be read or modified by a network observer. A secret URL path reduces casual discovery only; it is not confidentiality or integrity.

Recommended operational posture:
- Prefer routine access through a trusted VPN.
- If public HTTP access is enabled, restrict source addresses with firewall allowlists where feasible.
- Use a long unique admin password and enable TOTP.
- Keep the panel on its own port (default 18765); do not take over ports 80/443 or modify unrelated Hiddify, HAProxy, GOST or WaterWall listeners.
- Never expose the Agent control port publicly without authenticated encryption and strict firewall rules.
- Never commit keys, passwords, generated secret paths or live server configs.

## Admin-only design

- Exactly one local administrator. No registration route and no public account creation.
- Argon2id password hashes; no plaintext password storage.
- TOTP enrollment requires a confirmation step. Recovery codes are displayed once and stored hashed.
- Rate-limit login/TOTP attempts and record security audit events.
- Use short-lived revocable sessions, HttpOnly and SameSite=Strict cookies, CSRF tokens, strict Origin/Host validation and no wildcard CORS.
- The Secure cookie attribute cannot be relied upon for HTTP clients. This is a known trade-off, not a safety guarantee.

## Secret path

- Generate at least 32 cryptographically random bytes on first setup.
- Show the full path once and provide an explicit rotate operation.
- Redact the secret segment from access/error logs.
- Wrong paths return an indistinguishable 404.
- Rotation invalidates the former path and revokes sessions.
- The path does not replace authentication, TOTP, firewalling or transport encryption.

## Agent security

Use unique Agent identities, short-lived one-time enrollment material, mutually authenticated encryption, replay protection, bounded messages, key rotation/revocation and typed command allowlists. Expose status, validate, backup, apply, restart, rollback and logs as typed operations. Do not provide arbitrary shell-command execution through the API.

## Runtime safety

Never overwrite unmanaged config files or unrelated systemd services. Detect port conflicts before writing. Use atomic writes and rollback snapshots. Redact credentials, tokens, UUIDs, private keys and secret paths from logs/responses. Constrain paths to approved directories.
