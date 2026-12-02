# WaterWall core.json — global runtime options

Source: https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/01-getting-started/tutorial-part1.mdx  
Documentation version: 165
WaterWall-Docs source commit: `1ce8d08171ffc73bb22db2988fb151a757b80e53`  
WaterWall core source commit: `560377f5f07d4617e86f84649c04755edcd9f031` (core version 1.6.1)

This is separate from the per-chain node configuration. The core file controls process-wide logging, worker count, memory profile, MTU defaults, Linux tuning, shared DNS and the list of node config files. The panel must therefore include a dedicated **Core Settings** page in addition to the visual Tunnel Builder.

## Top-level fields

- `configs` (required): non-empty array of node-config file paths. Multiple files are allowed.
- `log` (optional): base log path plus four independent loggers: `internal`, `core`, `network`, `dns`. Each logger has `loglevel`, `file`, and `console`. Log levels: VERBOSE, DEBUG, INFO, WARN, ERROR, FATAL, SILENT.
- `misc` (optional): runtime and memory/process tuning.
- `dns` (optional): shared c-ares resolver and default address-selection policy.
- `windows-kill-switch` (optional): Windows-only packed-launcher feature requiring `WW_ENABLE_WINDOWS_KILL_SWITCH=ON`; not an ordinary Linux toggle.

Paths in core.json are resolved relative to WaterWall's process working directory, not relative to the selected core.json file. Strict JSON is required; comments are not allowed in core.json.

## misc

| Key | Documented default / allowed values | Purpose |
|---|---|---|
| workers | Online logical CPU count; values above 254 capped; 0/negative falls back | Worker threads |
| ram-profile | server, client, client-larger, minimal, ultralow; legacy integers 0–6 | Memory-pool sizing and memory-sensitive node defaults |
| mtu | 1500; integer 68–65535 | Construction-time default for node MTUs, not measured path MTU |
| splice | true | Allow splice on eligible stream chains |
| tcp-tune | true on native Linux, false elsewhere | Best-effort Linux TCP memory tuning; RAM tuning requires splice |
| tcp-stack-receive-budget | RAM-profile dependent; 0 or 65536–1073741824 | Per-worker userspace TCP receive-window target |
| lwip-memory-budget | 536870912 bytes; minimum 1048576 | Process-wide userspace stack pool byte ceiling |
| lwip-max-tcp-flows | 655360; 1–4294967295 | Process-wide TCP state limit |
| lwip-max-udp-flows | 65536; 1–4294967295 | Process-wide UDP state limit |
| lwip-max-tcp-listeners | 1024; 1–4294967295 | Userspace TCP listener limit |
| lwip-max-tcp-segments | 1048576; 1–4294967295 | TCP segment object limit |
| lwip-max-rx-wrappers | 262144; 1–4294967295 | Receive-wrapper limit |
| lwip-max-ooseq-pbufs | RAM-profile dependent; 1–256 | Per-connection out-of-order packet buffer cap |
| try-enabling-bbr | true; Linux best effort | Attempts BBR/qdisc activation if kernel supports it |
| libs-path | libs/ | External tunnel-library directory |

The UI must explain that these settings can affect all chains in the process. It must not recommend arbitrary high buffer/memory values without showing RAM, cgroup and file-descriptor constraints.

## DNS

- `domain-strategy`: prefer-ipv4, prefer-ipv6, only-ipv4, only-ipv6, accept-dns-returned-order; legacy integer values 0–4 are also accepted.
- Resolver timing/cache: `timeout-ms` (1000), `max-timeout-ms` (5000), `tries` (5), `query-cache-max-ttl` (1800).
- `flags`: integer bitmask, one name, array of names, or boolean object. Default flags are edns and stayopen. Supported names include usevc/use-vc/tcp, primary, igntc/ignore-truncated, norecurse/no-recurse, stayopen/stay-open, no-search, no-aliases, nocheckresp/no-check-response, edns, no-default-server/no-dflt-svr and dns0x20.
- `server-failover.retry-chance` (10, 0–65535) and `retry-delay-ms` (5000, 0 or greater).
- Optional resolver behavior: `ndots` (0–15), `udp-port` and `tcp-port` (1–65535), `socket-send-buffer-size` and `socket-receive-buffer-size` (positive), `edns-packet-size` (1–65535), `udp-max-queries` (0 or greater), and `rotate` (boolean). When omitted, c-ares/OS defaults apply; no fixed WaterWall defaults are assumed for these fields.
- Search/source options: `domains` (non-empty array of non-empty strings), `lookups` (`b`, `f`, `bf`, or `fb`, without repeated characters), `resolvconf-path`, `hosts-path`, `sortlist`, and `servers` (non-empty CSV-style string or non-empty array of strings; array items must not contain commas).

The actual logger object shape is `log.path` plus four named objects: `log.internal`, `log.core`, `log.network`, and `log.dns`. Each named object has `loglevel`, `file`, and `console`. The catalog file models these by logger name; it must not serialize them as a JSON array.

The default for `misc.lwip-max-tcp-flows` in documentation version 165 is **655360**. The default `misc.tcp-stack-receive-budget` is selected by `ram-profile`; it is not a fixed 32 MiB value.

`dns.flags` defaults to `["edns", "stayopen"]`. An explicit flags value replaces that entire set. Supported forms are a non-negative numeric bitmask, one flag name, an array of names, or a boolean object. The target runtime must confirm numeric bitmask values.

`windows-kill-switch` is a Windows packed-launcher feature gated by `WW_ENABLE_WINDOWS_KILL_SWITCH=ON`; when multiple eligible TUN devices exist, exactly one must own the protected uplink through `settings.windows-kill-switch-owner`.

## Core UI requirements

- Dedicated editor for log, misc, dns and configs.
- Defaults and constraints shown inline, with platform/runtime gates.
- Resource-impact warnings for worker, RAM, buffer and lwIP settings.
- Advanced JSON view with lossless import/export.
- Display which settings require restart.
- Never silently insert Windows-only options on Linux.
- Preserve unknown settings in expert mode and validate against the installed binary.

The full machine-readable inventory is in `catalog/core-settings.schema.json`. It is a reference snapshot and must be checked against the installed core version before being treated as an authoritative executable schema.
