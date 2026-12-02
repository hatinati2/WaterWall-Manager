# Staging WaterWall runtime acceptance

This procedure verifies the Manager's **isolated startup-window** check against
a specific installed WaterWall build. Run it on a separate disposable staging
host or VM, not on a production server.

The API starts the supplied client and server configs independently inside
fresh bubblewrap namespaces. It does not write host config files, use the host
network, bind production ports, or restart a systemd service. It stops each
WaterWall process automatically after the startup observation window.

## Scope and limitations

A successful result means that the submitted graph passed Manager-side graph
validation, the detected binary passed `--version`, and both configs reached
the `Core: starting workers` marker and remained alive for the short isolated
observation window.

It does **not** prove peer reachability, DNS, external address binding, host
port availability, firewall rules, data transfer, throughput or production
readiness. The sandbox has no host network interfaces or routes, drops
capabilities, and does not expose `/dev/net/tun`. TUN/device nodes and
privileged listeners are not validated by this profile.

The result applies only to the node types actually present in the submitted
client and server graphs. One successful pair does not make all 53 extracted
schemas, or all 95 catalog nodes, runtime-verified.

## Preconditions

- A separate Linux staging VM or disposable server with a restorable snapshot.
- A trusted WaterWall binary for the exact build being evaluated. Prefer a
  staging build matching the intended deployment; do not copy private production
  configs or keys into the test.
- Bubblewrap at `/usr/bin/bwrap` or `/bin/bwrap`, with user, PID, mount and
  network namespaces available to the Manager service account.
- A provisioned Manager instance with the current single-admin authentication.
- Access to the Manager over loopback or a trusted VPN. The panel is HTTP-only;
  its random path and login do not encrypt passwords, cookies or configs.
- Client and server test graphs saved in a private local JSON file with mode
  `0600`. Use temporary test credentials and non-production addresses.

The Manager's `WATERWALL_BINARY` setting must point to an absolute executable
path on the **staging Manager host**. The resolved binary must be a regular,
executable file owned by root or the Manager service account and not writable
by group or others. Custom binaries under transient or home directories
(`/tmp`, `/var`, `/run`, `/home`, `/root`) are not mounted into the
sandbox; use a stable trusted path such as `/opt/waterwall/Waterwall`.

Set `WATERWALL_BINARY` only in the staging Manager environment. For an
installed staging service, this is commonly the staging-only
`/etc/waterwall-manager/manager.env`; restart only that staging Manager
service after changing its environment. Do not edit the environment of a
production Manager or restart a production service for this procedure.

## Preflight checks

1. Confirm the staging Manager reports the expected source commit and that the
   endpoint is reached through the configured secret URL path.
2. Confirm `bubblewrap` is installed at one of the trusted paths and is not
   writable by group or others.
3. Confirm `WATERWALL_BINARY` resolves to the intended staging executable.
4. Call `POST /api/runtime/probe` and record only the returned status and
   WaterWall version. A successful version probe alone says nothing about node
   compatibility.
5. If the probe is not `ready`, stop and correct the staging binary selection.
   Do not attempt to validate by running a config directly on the host.

## Run the authenticated check

The example below prompts for the panel URL, administrator username/password
and a private JSON payload path. It keeps the password out of the command line,
uses the login response's CSRF token, and prints only status/version fields.
The example uses only Python's standard library. It prompts for the panel
URL, administrator username/password and a private JSON payload path. The
password is read without echo, the cookie jar remains in memory, and only
status/version fields are printed.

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
    raise SystemExit("Stop: no verified WaterWall binary is ready.")

payload = json.loads(payload_path.read_text(encoding="utf-8"))
report = post("/api/runtime/validate-pair", payload, csrf=csrf)
print({
    "status": report.get("status"),
    "waterwall_version": report.get("waterwall_version"),
    "client_status": (report.get("client") or {}).get("status"),
    "server_status": (report.get("server") or {}).get("status"),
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

Replace the empty `nodes` arrays with the actual test graphs. Each graph must
pass the Manager's graph validator before WaterWall is started. Do not include
arbitrary paths, shell commands or a requested binary path; the API does not
accept those fields.

## Interpret the result

- `startup_window_passed`: both configs reached the startup marker and stayed
  alive through the isolated grace period. Record the WaterWall version and
  exact node types tested.
- `rejected`: at least one endpoint exited before the marker or exceeded the
  output cap. Treat the affected config as not accepted by this build.
- `inconclusive`: the marker was not observed within the time limit or the
  sandbox process could not be started reliably. Do not infer success.
- `sandbox_unavailable`: bubblewrap or the required namespaces are unavailable.
  No unsandboxed fallback is permitted. Stop the test; do not weaken the sandbox.
- `runtime_unavailable`: the Manager could not verify the configured local
  WaterWall binary.
- `graph_validation_failed` or `invalid_request`: fix the submitted graphs
  or payload before any external process is started.

## Evidence and cleanup

Record the staging host identifier, Manager commit, WaterWall version, date,
node types present in each graph and per-endpoint result status. Do not store
passwords, full configs, private keys, session cookies or raw request bodies in
the acceptance report.

The Manager uses private temporary directories and removes staged files after
each endpoint check. Remove the local payload file when the test is complete.
Keep the staging snapshot until results have been reviewed. Do not treat this
procedure as permission to deploy, restart, or change any production tunnel.
