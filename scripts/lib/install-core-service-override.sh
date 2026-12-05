#!/usr/bin/env bash
# Install the narrowly scoped systemd override required by the restricted Core helper.
set -Eeuo pipefail
set +x

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly OVERRIDE_SOURCE="${REPOSITORY_ROOT}/deploy/systemd/waterwall-manager.service.d/20-core-helper.conf"
readonly OVERRIDE_DIR="/etc/systemd/system/waterwall-manager.service.d"
readonly OVERRIDE_PATH="${OVERRIDE_DIR}/20-core-helper.conf"

die() { printf '[WaterWall Manager Core systemd] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "Run as root."
[[ -d /etc/systemd/system && ! -L /etc/systemd/system ]] || die "The systemd unit directory is unavailable."
[[ -f "$OVERRIDE_SOURCE" && ! -L "$OVERRIDE_SOURCE" ]] || die "The Core helper systemd override source is missing or unsafe."

if [[ -e "$OVERRIDE_DIR" || -L "$OVERRIDE_DIR" ]]; then
  [[ -d "$OVERRIDE_DIR" && ! -L "$OVERRIDE_DIR" ]] || die "The Manager service drop-in path is not a real directory."
  [[ "$(stat -c '%u:%a' "$OVERRIDE_DIR")" == "0:755" ]] || die "The Manager service drop-in directory ownership or mode is unexpected."
  shopt -s nullglob dotglob
  for entry in "$OVERRIDE_DIR"/*; do
    [[ "$entry" == "$OVERRIDE_PATH" ]] || die "An unexpected Manager service drop-in exists; refusing to replace it."
  done
  shopt -u nullglob dotglob
else
  install -d -o root -g root -m 0755 "$OVERRIDE_DIR"
fi

if [[ -e "$OVERRIDE_PATH" || -L "$OVERRIDE_PATH" ]]; then
  [[ -f "$OVERRIDE_PATH" && ! -L "$OVERRIDE_PATH" ]] || die "The Core helper override is not a regular file."
  [[ "$(stat -c '%u:%a' "$OVERRIDE_PATH")" == "0:644" ]] || die "The Core helper override ownership or mode is unexpected."
  cmp -s "$OVERRIDE_SOURCE" "$OVERRIDE_PATH" || die "The existing Core helper override differs from the official Manager definition."
else
  install -o root -g root -m 0644 "$OVERRIDE_SOURCE" "$OVERRIDE_PATH"
fi

systemctl daemon-reload
printf '[WaterWall Manager Core systemd] Installed the restricted Core helper override.\n'
