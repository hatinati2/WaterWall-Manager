# Security model

## Panel address and login

The panel remains HTTP-only by explicit product requirement. The installer collects one admin username and password, then generates a long random URL path. The panel address is:

`http://SERVER_IP:PORT/RANDOM_PATH`

Only the configured username/password pair is accepted. There is no public registration, second admin, reseller account or TOTP flow. Passwords are stored as scrypt hashes; sessions use HttpOnly, SameSite=Strict cookies and CSRF checks for state-changing API requests. Requests outside the configured path return 404.

## HTTP limitation

HTTP provides no transport encryption. Passwords, session cookies, configuration and API responses can be read or modified by a network observer. A random URL path is not encryption and does not replace authentication.

## Host and origin validation

Every request below the generated panel path must contain exactly one well-formed Host header whose port matches the configured panel listener. By default, the Manager accepts IP-literal hosts (IPv4 or IPv6) and localhost. This supports the public or VPN IP address printed by the installer while rejecting arbitrary DNS Host values that could be used for DNS-rebinding attacks.

An installation that intentionally uses a DNS name must set WATERWALL_MANAGER_ALLOWED_HOSTS in /etc/waterwall-manager/manager.env to a comma-separated list of exact hostnames, for example panel.example.net,panel.vpn.example.net. Wildcards are not supported. The service does not trust Forwarded, X-Forwarded-Host or X-Forwarded-Proto headers; Uvicorn proxy-header processing remains disabled.

When an Origin header is present, it must be a single HTTP origin with the same normalized host and port as the request Host. The literal null origin, HTTPS origins, malformed origins and cross-origin requests are rejected. For state-changing requests without Origin, cross-site or same-site Fetch Metadata is rejected, and a supplied Referer must match the same HTTP origin. The existing session and CSRF-token checks remain mandatory for authenticated state-changing API calls.

These checks are defense in depth only. They do not encrypt HTTP traffic, change the panel's HTTP-only contract, or remove the recommendation to access the panel through a trusted VPN.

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

The first typed Agent request contract is defined in [Agent protocol v1](AGENT-PROTOCOL.md). Durable one-time pairing and Ed25519 proof-of-possession primitives are documented in [Agent pairing and identity](AGENT-PAIRING.md), but they are local library functions only. No Agent daemon, listener, pairing API, TLS/mTLS transport, replay store or remote RPC is active. The Manager continues to use its existing local read-only inspection paths.

Before enabling remote Agents, use unique per-host identities and private keys generated on each Agent; short-lived, single-use enrollment tokens stored only as verifiers; explicit administrator approval; mutually authenticated TLS; request expiry and durable replay protection; bounded messages; key rotation/revocation; and typed operation allowlists. The Agent must initiate an outbound encrypted connection. Agent credentials must never be derived from the web-admin session, CSRF token or secret URL path. Do not provide arbitrary shell-command execution, caller-selected filesystem paths or unrestricted systemd property reads through the API. Write/deploy/lifecycle operations require a separate reviewed protocol and explicit authorization model.

## Manager state backup

The root-only backup command archives only manager.env and the private Manager state directory. It uses SQLite's online backup API for databases, coordinates with Manager Agent identity provisioning locks, rejects symlinks and unsafe file metadata, writes archives with mode 0600 without overwriting existing files, and verifies all archived file hashes. Archives contain plaintext credentials, session secrets and Agent private keys; store and transfer them only using independently protected or encrypted storage. The root-only restore command re-verifies the archive manifest, allowlisted paths, entry types, modes, sizes and file hashes; materializes only regular files/directories into private sibling staging paths; checks restored SQLite databases; maps ownership/modes to the current Manager installation; and attempts rollback if either the Manager state directory or manager.env replacement fails. The operator must stop waterwall-manager.service separately and explicitly confirm this with a required CLI flag. The command does not invoke systemctl or start/stop/restart services. Restore is limited to Manager state and manager.env; it never restores WaterWall configuration, binaries or services. A restore returns authentication/session secrets to the archived versions, invalidating sessions issued since that backup. Backup archives remain unencrypted and must be protected as described above.

## Read-only service discovery continuation

WaterWall-related system services are discovered only through bounded metadata queries to the system systemd manager. The authenticated endpoint returns at most 32 direct name/description matches plus one page of up to 64 additional custom-named service units per request. An opaque numeric continuation offset lets the administrator request the next page; the UI merges pages by exact unit name and retries the same page when metadata reads fail. Page ordering is deterministic by unit name so an unrelated service changing active state does not reorder subsequent pages. Discovery also reports whether a service is a systemd template or instance, its template unit name, and the escaped instance segment as systemd reports it. It does not decode instance names, execute `ExecStart`, return raw command arguments, change unit files, or control services. Results remain partial when any direct-match cap or metadata read limit is reached.

## Runtime safety

Never overwrite unmanaged config files or unrelated systemd services. Detect port conflicts before writing. Use atomic writes and rollback snapshots. Redact credentials, tokens, UUIDs, private keys and secret paths from logs/responses. Constrain paths to approved directories.


## Read-only WaterWall config inspection

The dashboard may inspect a config only after the service has been discovered from systemd metadata. The Manager does not accept a filesystem path from the browser; it re-discovers the selected service and uses only its parsed absolute `--config` path.

The inspector:
- Reads JSON files only. It opens files component-by-component with `O_NOFOLLOW`, refuses symlinks, and requires regular files.
- Reads only the core config and files explicitly referenced by its `configs` array. Relative entries are resolved using the service's `WorkingDirectory`, matching WaterWall's documented process behavior.
- Restricts referenced files to the service working directory or the core config directory. Paths containing traversal components, environment expansion, or home expansion are rejected.
- Limits the core file and each node file to 1 MiB, total JSON input to 4 MiB, referenced files to 16, and displayed nodes per file to 256.
- Returns only node type/role, sanitized hostnames/IPs, valid port numbers, and a small allowlist of transport flags. Node names, arbitrary settings, passwords, tokens, UUIDs, certificates, private keys, and raw JSON are never returned.
- Runs with the Manager service account's existing permissions. It never uses sudo or changes file ownership/modes. A permission failure results in an unavailable/partial report, not privilege escalation.
- Does not write configs, launch WaterWall, or start/stop/restart/reload any service.

The report is an informational summary, not a deployment approval. It also runs the existing graph/reference-schema validator against the bounded node list, but returns only valid/invalid status and counts; raw error messages and node labels are withheld. A truncated file is marked incomplete. Reference schemas cover only the checked-in catalog snapshot, and a passing graph check does not prove that the installed WaterWall binary supports the nodes or that the tunnel starts/connects. HTTP still exposes the report in transit; use the trusted VPN posture described above.


## Read-only host metrics

The authenticated dashboard can request a point-in-time host/Manager resource snapshot. The endpoint reads bounded procfs files and the current process's cgroup-v2 files only. It launches no commands, has no polling loop, and does not read other process command lines, environment variables, network addresses or service identities.

Reported values include host RAM/load/uptime, the Manager service cgroup's CPU quota and memory usage/limit when exposed, and the Manager process's RSS, thread count and open-file-descriptor count/limit. Cgroup paths are taken from the Manager process's own `/proc/self/cgroup` entry and checked to remain under `/sys/fs/cgroup`. Missing procfs/cgroup controllers produce partial or unavailable fields rather than guessed values.

The cgroup figures are for the Manager service itself, not the WaterWall service. The snapshot is not a time series and does not calculate CPU utilization or throughput. No WaterWall process is inspected or controlled.


## Read-only listener port observation

For a systemd-discovered WaterWall service, the panel can compare redacted `TcpListener`/`UdpListener` port settings with the current network namespace's `/proc/net/tcp`, `tcp6`, `udp`, and `udp6` tables. TCP entries are counted only in the kernel LISTEN state; UDP entries are reported when a local UDP socket has a nonzero port. Port lists and bounded port ranges are supported.

The operation does not bind or probe a socket, execute a command, enumerate PIDs, or inspect process file descriptors/command lines. It returns only the configured listener node index/type, sanitized bind host, configured port(s), and whether a matching port number was observed in the socket table. It deliberately does not attribute ownership or compare the exact local bind address. An observed port may belong to WaterWall itself or another process; an unobserved port is not a guarantee of availability. The result is a momentary observation of the Manager's network namespace and can become stale immediately.


## Read-only WaterWall service cgroup metrics

For an already discovered WaterWall systemd service, the panel can request a point-in-time read of its systemd-provided `ControlGroup` directory under the cgroup-v2 mount. The unit is rediscovered on each request; the browser supplies only the systemd unit name and cannot choose a cgroup path.

The metrics endpoint reads a fixed allowlist of cgroup accounting files only: `cpu.max`, `cpu.stat`, `memory.max`, `memory.current`, `memory.peak`, `memory.events`, `pids.max`, and `pids.current`. It validates the ControlGroup path, rejects traversal and paths outside `/sys/fs/cgroup`, and opens the final cgroup files without following symlinks. No process enumeration, PID lookup, command-line/environment inspection, subprocess, socket operation or service lifecycle action is performed.

The returned values describe the systemd service cgroup and its descendants. CPU usage and throttling counters are cumulative; a single snapshot is not a CPU utilization percentage. CPU, memory and task limits are the local values configured on that exact cgroup; parent slice limits are not aggregated and are not represented as an effective service-wide quota. Memory/task counters are reported only when their cgroup files can be read; missing controller data produces a partial/unavailable status rather than zero or an inferred unlimited value. Unlimited limits are distinguished from unavailable limits.


## Read-only WaterWall MainPID process metrics

For an already identified WaterWall systemd service, the panel can request point-in-time metrics for the exact MainPID returned by a fresh, allowlisted systemctl show query. The server verifies the service's unit ID and WaterWall-related description/executable metadata before using that PID. The browser supplies only the systemd unit name; it cannot choose a PID or procfs path.

The process collector opens only /proc/<MainPID>/stat, status, and io through directory-relative file descriptors with no-follow flags and a fixed size bound. It compares the process start-time counter before and after the sample to reject process exit or PID reuse. It returns cumulative user/system CPU time, resident/peak/virtual memory, thread count and allowlisted I/O counters. These values describe only the systemd MainPID, not its children; the separate cgroup endpoint remains the source for aggregate service/descendant counters and resource limits.

The PID is resolved from systemd and used internally for the fixed procfs reads, but it is never returned to the browser. The process name, UID, command line, environment, executable link and file-descriptor list are never read or returned. No process enumeration, socket operation, or service lifecycle action occurs. If procfs is unavailable or access is denied, the endpoint returns partial/unavailable values without adding groups, permissions, sudo rules or privilege escalation. CPU and I/O values are cumulative counters, not utilization rates.

## Read-only systemd service isolation properties

The WaterWall service discovery view includes an allowlist-only projection of selected `systemctl show` properties: `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `ProtectSystem`, `ProtectHome`, kernel protection toggles, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `PrivateNetwork`, and `RestrictAddressFamilies`.

The panel reports the values exposed by systemd as enabled, disabled, or unknown. Unknown/missing values are not guessed. It does not expose raw unit files, arbitrary `ExecStart` arguments, environment variables, or capability lists, and it does not execute `systemd-analyze security` or change the unit. This is a property summary only, not a security score, audit certification, or proof that a setting is effective for every runtime path. Whether a setting is appropriate depends on the WaterWall deployment's requirements.


## Isolated runtime validation

The local WaterWall version-probe and isolated pair-validation endpoints are
private API operations. Both are served only below the installer-generated
secret URL path and require a valid single-admin session; POST requests also
require the session CSRF token. They do not accept a browser-supplied executable
path, arbitrary command, working directory or host filesystem path.

`POST /api/runtime/validate-pair` runs the two submitted endpoint graphs in
separate disposable bubblewrap namespaces with no host network interfaces or
routes, dropped capabilities, read-only staged configs and temporary logs. If
bubblewrap or the required namespaces are unavailable, the operation fails
closed and does not launch WaterWall outside the sandbox. The process is stopped
after the startup observation window; no config is deployed and no WaterWall
systemd unit is restarted.

This check is not an end-to-end tunnel test. It cannot verify peer reachability,
DNS, host port ownership, firewall behavior, TUN devices, throughput or
production readiness. A passing result applies only to the node types included
in the submitted endpoint configs and must not be used to mark all catalog
schemas runtime-verified. Use a disposable staging host and the procedure in
[Staging runtime acceptance](STAGING-RUNTIME-ACCEPTANCE.md). The panel remains
HTTP-only, so access it over loopback or a trusted VPN.


## Repository source and dependency scanning

The repository includes a CodeQL workflow that analyzes Python, JavaScript/TypeScript,
and GitHub Actions workflow code on pull requests targeting `main`, pushes to
`main`, manual dispatches, and a weekly schedule. Findings are uploaded to GitHub
code scanning; this workflow does not claim that a clean scan is a runtime or
deployment acceptance test.

Dependabot version updates are configured weekly for the backend's pip
manifest (`backend/pyproject.toml`), frontend npm manifest
(`frontend/package.json`), and GitHub Actions used by workflows. Proposed
dependency updates still have to pass the repository's CI before merging.

The repository configures weekly Dependabot version updates and a
CodeQL workflow for Python, JavaScript/TypeScript and GitHub Actions.
A Dependency Review workflow is configured for pull requests to `main`,
failing on moderate-or-higher vulnerabilities in changed dependencies.
However, its first live run failed because GitHub reported that Dependency
Review is not supported on this repository and asked for the Dependency Graph
to be enabled. Although GitHub's current documentation says the graph is
permanently enabled for public repositories, the action's actual result means
it is not treated as verified here. Resolve the discrepancy in repository
Settings / Security & analysis and rerun the workflow successfully before
making Dependency Review a required status check.

Dependabot alerts must be enabled in GitHub Settings / Security & analysis.
Dependabot security updates must be verified there; GitHub may make the toggle
unavailable on public repositories where the feature is always enabled.
Branch protection also remains an administrator-managed repository setting.
The connected integration used during this maintenance could not read the
branch-protection endpoint (HTTP 403) and does not provide repository security
settings write operations; no claim is made that these settings have been
enabled. See [Repository security settings](REPOSITORY-SECURITY-SETUP.md) for
the exact remaining actions and recommended required checks.


## Persistent login throttling and administrator audit

Failed administrator login attempts are stored in the Manager-owned systemd state directory, not only in process memory. The limit is five failed attempts per observed client address in a rolling five-minute window; the counter survives application restarts. A successful login clears that client's failure window.

The app does not store raw source IP addresses for this feature. It derives a keyed HMAC client reference from the observed TCP peer address and the panel's session-signing secret. The reference is used for throttling and shown only as a short, non-reversible identifier in the panel. Forwarded client-address headers are not trusted.

The persistent SQLite database is created owner-only (mode 0600) inside the already private Manager state directory (mode 0700). The API fails closed with HTTP 503 when persistent security storage is unavailable; it does not silently fall back to process-local throttling.

The authenticated `GET /api/audit` endpoint and the Monitoring & Logs page show a bounded, newest-first audit of:
- failed administrator logins;
- successful administrator logins;
- rate-limit blocks.

The audit is retained for up to 90 days and capped at 5,000 events. The response never includes entered usernames, passwords, raw IP addresses, the secret panel path, session/CSRF values, Agent invitation tokens, configuration contents or raw request bodies. Client references are truncated in the UI. The audit is a security-history view, not a general HTTP access log; the Uvicorn access log remains disabled so the secret panel path is not written to journald.

Manager state archives can be restored only through the root-only backup CLI. The restore command re-verifies the archive, validates restored SQLite databases, stages the Manager state and manager.env beside their targets, maps ownership to the current installation, and attempts rollback if either target replacement fails. The operator must stop waterwall-manager.service separately and pass an explicit confirmation flag; the CLI does not control systemd or restart services. It restores Manager state only and never restores WaterWall configuration, binaries or services. A restore returns the login/session secrets to the archived values, invalidating sessions issued after that backup.

This addition does not change the required HTTP-only, single-administrator login contract.
