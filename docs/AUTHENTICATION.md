# Authentication implementation status

The API now has a fail-closed single-admin authentication boundary.

## Provisioning contract

The installer/service environment must provide:

- `WATERWALL_MANAGER_ADMIN_PASSWORD_HASH`: a scrypt hash in the format emitted by `waterwall_manager.auth.hash_password`.
- `WATERWALL_MANAGER_SESSION_SECRET`: URL-safe base64 encoding of at least 48 cryptographically random bytes.

If either value is missing or invalid, protected API routes return HTTP 503. They do not silently become public. The health and authentication-status endpoints remain public; login is public by design. There is no registration or second-account endpoint.

## Session behavior

- Password verification uses scrypt and constant-time digest comparison.
- Sessions are signed, expire after eight hours, and use an HttpOnly, SameSite=Strict cookie.
- Mutating API requests require a matching CSRF cookie and `X-CSRF-Token` header.
- Failed login attempts are rate-limited per client address in the running process.
- Logout revokes the browser's session by deleting both cookies.

## HTTP limitation and remaining work

The product remains HTTP-only by requirement. Cookies are not marked Secure because browsers would not send them over ordinary HTTP; this does not protect credentials or sessions from network interception. Use a trusted VPN and firewall restrictions. Do not expose this service publicly until installer provisioning, TOTP, persistent rate limiting/audit, secret-path routing, frontend login/logout, and deployment hardening are complete.

This is the backend authentication foundation, not a production-ready security sign-off.
