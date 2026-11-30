# Interactive HTTP panel port selection

The Linux installer will ask the operator for the panel's HTTP TCP port. It
does not silently take over port 80, 443, 18765, or another service's listener.

## Prompt behavior

- Read the answer from /dev/tty, not stdin. This supports an interactive
  terminal even when the installer source is piped directly into Bash.
- Accept decimal ports from 1024 through 65535. Privileged ports are excluded
  because the panel is intended to run as a restricted service account.
- Reject blank input, non-numeric input, out-of-range values and ports which
  cannot be bound on the server.
- Check both IPv4 wildcard and IPv6 dual-stack wildcard binds. A port occupied
  on any interface is treated as unavailable.
- Repeat the prompt until an available port is entered. If there is no
  controlling terminal, stop with an explanatory error instead of guessing.
- Normalize leading zeroes before returning the selected port.

The reusable implementation is scripts/lib/panel-port.sh. The function
wm_prompt_panel_http_port prints exactly the selected decimal port to stdout
and sends prompts/errors to the controlling terminal.

## Installer integration contract

The final installer entry point will source this helper, ask for the port
before writing service files, then persist the answer in the manager-owned
environment file as PANEL_HTTP_PORT. The systemd unit will use that value
for Uvicorn's --port argument. The installer will check availability again
immediately before starting the panel because a port can be claimed by
another process between the initial prompt and service startup.

This helper alone is not the complete installer and does not install or start
the Manager. The public installer must not start a remotely reachable panel
until single-admin authentication and the HTTP session protections are ready.
