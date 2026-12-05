# WaterWall Manager — Product Scope

## Required product behavior

- One administrator per installation only. No registration, public accounts, reseller roles, or multi-tenant users.
- HTTP is mandatory by product requirement; do not silently substitute HTTPS. Public and VPN access are both supported.
- Default panel port: 18765 (configurable). A cryptographically random secret path of at least 256 bits is generated during first setup; wrong paths return 404 and path rotation invalidates old sessions.
- One panel and local Agent on every WaterWall server. Each host remains operable independently; linked Agents coordinate multi-host tunnels.
- Visual chain builder (simple and advanced), full expert JSON editor, import/export, presets and a version-aware node catalog.
- Multiple tunnels per host; safe Start/Stop/Restart, live status/logs, metrics, backups, history and rollback.

## Immutable source-of-truth boundary\n\nAll WaterWall node types, settings, defaults, protocol semantics, compatibility rules and core.json options must match the official [WaterWall source](https://github.com/radkesvat/WaterWall) and [WaterWall documentation](https://radkesvat.github.io/WaterWall-Docs/) exactly. Do not add unofficial WaterWall features or omit documented public features. Manager-only installation and host-management functions must remain separate from the WaterWall core contract. See [non-negotiable project principles](PROJECT-PRINCIPLES.md).\n\n## WaterWall capability families to cover

1. TCP, UDP, combined TCP/UDP listeners and connectors.
2. SOCKS5, HTTP Proxy/CONNECT, VLESS, VMess, Trojan and BGP4 adapters.
3. TLS, Reality, HTTP/HTTP2/h2c, WebSocket, QUIC, KCP and UDP-over-TCP transports/framing.
4. AEAD EncryptionClient/Server, Obfuscator, FakeTcpHeader, authentication and WireGuard.
5. Mux, keepalive, reverse tunnel, connection-fisher, half-duplex and stream fragmentation.
6. Router, SniffRouter, Bridge, IP/user limits and speed limits.
7. TUN, raw IP, packet/datagram nodes and stream/packet bridges.
8. Diagnostic/test nodes: logger, tester, speed test, ping, packet counter/generator and disturber.
9. API server and authentication control-plane nodes.

The full documented node inventory is stored in `catalog/waterwall-nodes.json`. Every setting must be schema-backed and validated against the installed WaterWall build before deployment. An item in the catalog is not proof that a custom runtime binary supports it.

## Deployment behavior

- Build both ends of a tunnel from one graph model.
- Validate stream/datagram/packet compatibility, client/server pairs, settings and target ports.
- Stage configuration, back up manager-owned files, atomically apply, restart the exact service, run health checks and roll back on failure.
- Never overwrite unrelated services or existing WaterWall configurations without explicit ownership and confirmation.
- Each tunnel is owned by the Manager instance that created it. No Manager or
  Agent may discover, import, adopt, modify or stop tunnels/services/configs
  owned by another Manager or installed manually.
- Local runtime inspection and service controls are limited to the exact
  root-registered Manager-owned Core paths and dedicated service unit.

## Security constraints

HTTP is not encrypted. A secret URL path does not replace encryption. Use a strong admin password, login rate limits, strict Origin/CSRF checks, IP restrictions where practical, and a private VPN for routine access. The panel login is username/password only; no TOTP step is part of the specified flow. Agent-to-Agent traffic must use authenticated encryption independently of panel HTTP. Never commit secrets.

## تنظیمات سراسری core.json

پنل علاوه بر Nodeها باید ویرایشگر جداگانه‌ای برای تنظیمات فرایند WaterWall داشته باشد: فهرست فایل‌های configs، چهار Logger مستقل و log path، تمام فیلدهای misc شامل workers و ram-profile و MTU و splice و tcp-tune و بودجه‌ها/محدودیت‌های lwIP و BBR و libs-path، و تمام گزینه‌های DNS شامل استراتژی IPv4/IPv6، resolver timing/cache، flags، failover، پورت‌ها، bufferها، lookup sourceها، domains، servers و مسیر فایل‌های hosts/resolv.conf. گزینهٔ Windows kill-switch فقط با gate نسخه/پلتفرم مناسب نمایش داده شود. مرجع و snapshot ساخت‌یافته در [CORE-SETTINGS](CORE-SETTINGS.md) و [core-settings.schema.json](../catalog/core-settings.schema.json) قرار دارد.


## Immutable panel access contract

The panel stays HTTP-only at `http://SERVER_IP:PORT/RANDOM_PATH`. The configurable default port is 18765. One administrator username/password is provisioned at installation; no registration, second admin, multi-tenant role, TOTP step, HTTPS redirect, or panel TLS requirement may be added. The random path is at least 256 bits. HTTP's lack of transport encryption must remain clearly disclosed. Session, CSRF and rate-limit controls are retained without replacing HTTP.
