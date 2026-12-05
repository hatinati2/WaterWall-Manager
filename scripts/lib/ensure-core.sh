#!/usr/bin/env bash
# Install the official Manager-owned Core only when this Manager has no valid
# ownership record yet. Existing or unmanaged WaterWall installations are never
# adopted, stopped, overwritten or otherwise modified.
set -Eeuo pipefail

wm_ensure_manager_owned_core() {
  local helper_path="${1:-/usr/local/libexec/waterwall-manager-core}"
  local log_prefix="${2:-WaterWall Manager}"
  local status_payload core_state

  if [[ ! -f "$helper_path" || -L "$helper_path" || ! -x "$helper_path" ]]; then
    printf '[%s] WARNING: the restricted Core helper is unavailable; automatic Core installation was skipped.\n' "$log_prefix" >&2
    return 1
  fi

  if ! status_payload="$("$helper_path" status)"; then
    printf '[%s] WARNING: Core ownership could not be verified; automatic installation was skipped.\n' "$log_prefix" >&2
    return 1
  fi

  if ! core_state="$(python3 - "$status_payload" <<'PY'
import json
import sys

try:
    payload = json.loads(sys.argv[1])
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        raise ValueError
    result = payload.get("result")
    status = result.get("status") if isinstance(result, dict) else None
    if not isinstance(status, dict):
        raise ValueError
    if status.get("installed") is True and status.get("ownership") == "manager_owned":
        print("installed")
    elif status.get("installed") is False and status.get("ownership") == "not_installed":
        print("not-installed")
    else:
        raise ValueError
except (ValueError, TypeError, json.JSONDecodeError):
    raise SystemExit(2)
PY
  )"; then
    printf '[%s] WARNING: Core status response was invalid; automatic installation was skipped.\n' "$log_prefix" >&2
    return 1
  fi

  if [[ "$core_state" == "installed" ]]; then
    printf '[%s] Manager-owned WaterWall Core is already installed; leaving its version and service state unchanged.\n' "$log_prefix"
    return 0
  fi

  printf '[%s] Installing the latest official WaterWall Core for this host.\n' "$log_prefix"
  if ! "$helper_path" install --version latest; then
    printf '[%s] WARNING: Manager installation succeeded, but automatic Core installation failed. Retry from WaterWall Core in the panel.\n' "$log_prefix" >&2
    return 1
  fi
  printf '[%s] Official WaterWall Core installed. Its service remains stopped until a Manager-created tunnel configuration is registered.\n' "$log_prefix"
}
