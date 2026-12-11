# Staging WaterWall runtime acceptance

This procedure verifies the Manager's **isolated startup-window** check against
the exact WaterWall Core build installed by that staging Manager. Run it on a
separate disposable staging host or VM, never on a production server.

The API starts the supplied client and server configs independently inside
fresh bubblewrap namespaces. It does not write host config files, use the host
network, bind production ports, or restart a systemd service. It stops each
WaterWall process automatically after the startup observation window.

## Scope and limitations

A successful result means that the submitted graph passed Manager-side graph
validation, this Manager verified its own registered Core binary and version,
and both configs reached the `Core: starting workers` marker and remained
alive for the short isolated observation window.

The capability evidence is deliberately narrow: it lists only sanitized node
type labels present in the submitted graphs, and records whether each combined
endpoint graph reached the startup marker. It does not establish independent
support for every listed node type or any node type absent from the graphs.

It does **not** prove peer reachability, DNS, external address binding, host
port availability, firewall rules, data transfer, throughput or production
readiness. The sandbox has no host network interfaces or routes, drops
capabilities, and does not expose `/dev/net/tun`. TUN/device nodes and
privileged listeners are not validated by this profile.

One successful pair does not make all extracted schemas or catalog nodes
runtime-verified.

## Preconditions

- A separate Linux staging VM or disposable server with a restorable snapshot.
- A Manager instance installed on that staging host, running a revision that
  includes isolated runtime validation and version-bound capability evidence.
- WaterWall Core installed on that host **through that same Manager's Core
  lifecycle page/API**. Its root ownership helper must verify the ownership
  record and the fixed binary path
  `/opt/waterwall-manager-core/current/Waterwall`.
- Bubblewrap at `/usr/bin/bwrap` or `/bin/bwrap`, with user, PID, mount and
  network namespaces available to the Manager service account.
- Access to the Manager over loopback or a trusted VPN. The panel is HTTP-only;
  its random path and login do not encrypt passwords, cookies or configs.
- Client and server test graphs saved in a private local JSON file with mode
  `0600`. Use temporary test credentials and non-production addresses.

**Do not configure `WATERWALL_BINARY`, provide a custom binary path, copy a
binary into a conventional system path, or manually register/adopt an existing
Core installation for this test.** The validator accepts only the Core binary
whose ownership is verified by this Manager. Existing or manually installed
WaterWall instances remain outside its scope and must not be changed.

## Preflight checks

1. Confirm the staging Manager reports the expected source commit and that the
   endpoint is reached through the configured secret URL path.
2. Confirm `bubblewrap` is installed at one of the trusted paths and is not
   writable by group or others.
3. In the staging Manager's Core page, confirm the Core installed by this
   Manager is present and its ownership-verified status is healthy. Do not use
   a Core installation belonging to another tool or Manager.
4. Call `POST /api/runtime/probe` and record only the returned status and
   WaterWall version. A successful version probe alone says nothing about node
   compatibility.
5. If the probe is not `ready`, stop. Install or repair the Core through this
   staging Manager's own lifecycle flow; do not point the validator at another
   binary and do not run a config directly on the host.

Do not edit the Manager environment, replace its binary, or restart a Manager
or Core service as a workaround for a failed preflight.

## Run the authenticated check

The example below prompts for the panel URL, administrator username/password
and a private JSON payload path. It keeps the password out of the command line,
uses the login response's CSRF token, and prints only status, version, isolation
and sanitized node-type evidence. It uses only Python's standard library.

The panel URL must include the installer's random path, for example
`http://127.0.0.1:8000/<random-path>`. When accessing a remote staging Manager,
use a trusted VPN. Do not use an untrusted public network.

```python
import getpass
import json
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import (
    HTTPCookieProcessor,
    ProxyHandler,
    Request,
    build_opener,
)

panel_url = input("Manager panel URL including secret path: ").rstrip("/")
username = input("Administrator username: ")
password = getpass.getpass("Administrator password: ")
payload_path = Path(input("Private client/server JSON file: ").strip()).expanduser()

cookies = CookieJar()
opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(cookies))


def post(path, body=None, csrf=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if csrf:
        headers["x-csrf-token"] = csrf
    request = Request(
        f"{panel_url}{path}",
        data=data,
        headers=headers,
        method="POST",
    )
    with opener.open(request, timeout=35) as response:
        return json.load(response)


login = post(
    "/api/auth/login",
    {"username": username, "password": password},
)
csrf = login["csrf_token"]
del password

probe_result = post("/api/runtime/probe", csrf=csrf)
print({
    "probe_status": probe_result.get("status"),
    "waterwall_version": probe_result.get("probe", {}).get("version"),
})
if probe_result.get("status") != "ready":
    raise SystemExit("Stop: this Manager has no verified Manager-owned Core.")

payload = json.loads(payload_path.read_text(encoding="utf-8"))
report = post("/api/runtime/validate-pair", payload, csrf=csrf)
evidence = report.get("capability_probe") or {}
endpoints = evidence.get("endpoints") or {}

print({
    "status": report.get("status"),
    "waterwall_version": report.get("waterwall_version"),
    "capability_probe_status": evidence.get("status"),
    "method": evidence.get("method"),
    "endpoints": {
        role: {
            "startup_status": endpoint.get("startup_status"),
            "graph_startup_observed": endpoint.get("graph_startup_observed"),
            "node_types_in_graph": endpoint.get("node_types_in_graph"),
            "node_types_truncated": endpoint.get("node_types_truncated"),
        }
        for role, endpoint in endpoints.items()
    },
    "isolation": report.get("isolation"),
})
```

The payload file must contain two complete WaterWall config graph objects:

```json
{
  "client_config": {
    "name": "staging-client",
    "config-version": 1,
    "nodes": []
  },
  "server_config": {
    "name": "staging-server",
    "config-version": 1,
    "nodes": []
  }
}
```

This is only the payload shape; the empty `nodes` arrays are not valid test
graphs. Replace them with complete graphs that pass the Manager's graph
validator. Use only disposable test credentials and non-production values.
Do not include arbitrary paths, shell commands or a requested binary path; the
API does not accept those fields.

## Interpret the result

- `startup_window_passed`: both endpoint configs reached the startup marker
  and stayed alive through the isolated grace period.
- `rejected`: at least one endpoint exited before the marker or exceeded the
  output cap. Treat the affected combined graph as not accepted by this build;
  do not infer which individual node caused the failure.
- `inconclusive`: the marker was not observed within the time limit or the
  sandbox process could not be started reliably. Do not infer success.
- `sandbox_unavailable`: bubblewrap or the required namespaces are unavailable.
  No unsandboxed fallback is permitted. Stop the test; do not weaken the sandbox.
- `runtime_unavailable`: this Manager could not verify its own registered
  WaterWall Core binary.
- `graph_validation_failed` or `invalid_request`: fix the submitted graphs
  or payload before any external process is started.

For each endpoint, `graph_startup_observed: true` means only that the **combined
graph** containing the listed node types reached the startup marker. It is not
an isolated per-node test or a guarantee of peer connectivity. The node type
list is bounded; `node_types_truncated: true` means some labels were omitted.

## Evidence and cleanup

Record the staging host identifier, Manager commit, WaterWall version, date,
node types present in each graph and per-endpoint startup status. Do not store
passwords, full configs, private keys, session cookies or raw request bodies in
the acceptance report.

The Manager uses private temporary directories and removes staged files after
each endpoint check. Remove the local payload file when the test is complete.
Keep the staging snapshot until results have been reviewed. Do not treat this
procedure as permission to deploy, restart, or change any production tunnel.
