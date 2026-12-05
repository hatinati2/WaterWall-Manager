#!/usr/bin/env bash
# Resume the known interrupted first installation without deleting or replacing
# the existing Manager files, administrator credentials, session secret, or port.
# Usage: curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/<commit>/scripts/resume-install.sh | sudo bash
set -Eeuo pipefail
set +x
umask 077

readonly REPOSITORY_URL="https://github.com/hatinati2/WaterWall-Manager.git"
readonly BASE_SOURCE_COMMIT="dd8d151b8f461f666c1940d2cbe98e2e9bf7fc98"
readonly CORE_HELPER_FIX_COMMIT="6b3ea65072124898e60df2fae5a96442c02a23f6"
readonly INSTALL_ROOT="/opt/waterwall-manager"
readonly SOURCE_DIR="$INSTALL_ROOT/source"
readonly VENV_DIR="$INSTALL_ROOT/venv"
readonly ENV_DIR="/etc/waterwall-manager"
readonly ENV_FILE="$ENV_DIR/manager.env"
readonly STATE_DIR="/var/lib/waterwall-manager"
readonly BACKUP_DIR="/var/lib/waterwall-manager-backups"
readonly MANAGER_SERVICE="waterwall-manager.service"
readonly MANAGER_UNIT="/etc/systemd/system/$MANAGER_SERVICE"
readonly MANAGER_DROPINS="$MANAGER_UNIT.d"
readonly AGENT_SERVICE="waterwall-manager-agent.service"

log() { printf '[WaterWall Manager recovery] %s\n' "$*"; }
die() { printf '[WaterWall Manager recovery] ERROR: %s\n' "$*" >&2; exit 1; }
cleanup_on_error() {
  local status=$?
  if (( status != 0 )); then
    printf '\n[WaterWall Manager recovery] Recovery stopped (exit %s).\n' "$status" >&2
    printf '[WaterWall Manager recovery] Hiddify services, settings, packages, and ports 80/443 were not changed by this script.\n' >&2
    printf '[WaterWall Manager recovery] Existing WaterWall tunnels were not stopped or reconfigured.\n' >&2
  fi
}
trap cleanup_on_error EXIT

[[ "$(id -u)" -eq 0 ]] || die "Run this recovery script as root."
[[ -d /run/lock && ! -L /run/lock ]] || die "The system lock directory /run/lock is unavailable."
readonly MAINTENANCE_LOCK="/run/lock/waterwall-manager-maintenance.lock"
if [[ ! -e "$MAINTENANCE_LOCK" ]]; then install -o root -g root -m 0600 /dev/null "$MAINTENANCE_LOCK"; fi
[[ -f "$MAINTENANCE_LOCK" && ! -L "$MAINTENANCE_LOCK" ]] || die "The Manager maintenance lock is unsafe."
[[ "$(stat -c '%u:%a' "$MAINTENANCE_LOCK")" == "0:600" ]] || die "The Manager maintenance lock must be root-owned with mode 0600."
exec 9>>"$MAINTENANCE_LOCK"
flock -n 9 || die "Another WaterWall Manager operation is running."

for command_name in bash curl git getent id install stat systemctl flock python3 chown chmod grep sha256sum visudo cmp mktemp mv awk rm cp seq sleep; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done

# Accept only the exact known partial-install layout.
for directory in "$INSTALL_ROOT" "$SOURCE_DIR" "$VENV_DIR"; do
  [[ -d "$directory" && ! -L "$directory" ]] || die "Expected partial-install directory is missing or unsafe: $directory"
  [[ "$(stat -c '%u' "$directory")" == "0" ]] || die "Expected partial-install directory is not root-owned: $directory"
done
[[ -x "$VENV_DIR/bin/python" ]] || die "The existing Manager Python environment is incomplete."
[[ -s "$SOURCE_DIR/frontend/dist/index.html" ]] || die "The existing Manager frontend build is missing."
[[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]] || die "The existing Manager settings directory is missing or unsafe."
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "The existing Manager settings file is missing or unsafe."
[[ "$(stat -c '%u:%a' "$ENV_DIR")" == "0:700" ]] || die "The existing Manager settings directory permissions are unexpected."
[[ "$(stat -c '%u:%a' "$ENV_FILE")" == "0:600" ]] || die "The existing Manager settings file permissions are unexpected."
[[ ! -e "$MANAGER_UNIT" && ! -L "$MANAGER_UNIT" ]] || die "The Manager service unit already exists; refusing to overwrite it."
[[ ! -e "$MANAGER_DROPINS" && ! -L "$MANAGER_DROPINS" ]] || die "Manager service drop-ins exist; refusing to change them."

# Parse the existing EnvironmentFile as data, never as shell code.
declare -A manager_settings=()
line_count=0
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ "$line" == *=* ]] || die "The existing Manager settings file has an invalid line."
  key="${line%%=*}"
  value="${line#*=}"
  [[ -n "$key" && -n "$value" ]] || die "The existing Manager settings file contains an empty setting."
  case "$key" in
    WATERWALL_MANAGER_PORT|WATERWALL_MANAGER_ADMIN_USERNAME|WATERWALL_MANAGER_ADMIN_PASSWORD_HASH|WATERWALL_MANAGER_BASE_PATH|WATERWALL_MANAGER_SESSION_SECRET) ;;
    *) die "The existing Manager settings file contains an unexpected setting." ;;
  esac
  [[ ! -v "manager_settings[$key]" ]] || die "The existing Manager settings file contains a duplicate setting."
  manager_settings["$key"]="$value"
  ((line_count += 1))
done < "$ENV_FILE"
(( line_count == 5 )) || die "The existing Manager settings file is incomplete."

WM_PANEL_PORT="${manager_settings[WATERWALL_MANAGER_PORT]}"
WM_ADMIN_USERNAME="${manager_settings[WATERWALL_MANAGER_ADMIN_USERNAME]}"
WM_ADMIN_PASSWORD_HASH="${manager_settings[WATERWALL_MANAGER_ADMIN_PASSWORD_HASH]}"
WM_PANEL_BASE_PATH="${manager_settings[WATERWALL_MANAGER_BASE_PATH]}"
WM_PANEL_SESSION_SECRET="${manager_settings[WATERWALL_MANAGER_SESSION_SECRET]}"

[[ "$WM_PANEL_PORT" =~ ^[0-9]{1,5}$ ]] || die "The saved Manager panel port is invalid."
(( 10#$WM_PANEL_PORT >= 1024 && 10#$WM_PANEL_PORT <= 65535 )) || die "The saved Manager panel port is outside the permitted range."
[[ "$WM_ADMIN_USERNAME" =~ ^[A-Za-z0-9_.-]{3,32}$ ]] || die "The saved Manager administrator username is invalid."
[[ "$WM_ADMIN_PASSWORD_HASH" =~ ^scrypt\$16384\$8\$1\$[A-Za-z0-9_-]+={0,2}\$[A-Za-z0-9_-]+={0,2}$ ]] || die "The saved Manager password hash is invalid."
[[ "$WM_PANEL_BASE_PATH" =~ ^/[A-Za-z0-9_-]{32,64}$ ]] || die "The saved Manager URL path is invalid."
[[ "$WM_PANEL_SESSION_SECRET" =~ ^[A-Za-z0-9_-]{64}$ ]] || die "The saved Manager session secret is invalid."

# Validate the dedicated Manager account and its existing state directory.
account_record="$(getent passwd waterwall-manager 2>/dev/null)" || die "The existing waterwall-manager account is missing."
IFS=: read -r account_name _ manager_uid manager_gid _ account_home account_shell <<<"$account_record"
[[ "$account_name" == "waterwall-manager" && "$account_home" == "$STATE_DIR" && "$account_shell" == "/usr/sbin/nologin" ]] || die "The existing Manager account identity is unexpected."
[[ "$manager_uid" =~ ^[0-9]+$ && "$manager_uid" -gt 0 && "$manager_uid" -lt 1000 ]] || die "The existing Manager account UID is unexpected."
group_record="$(getent group waterwall-manager 2>/dev/null)" || die "The existing waterwall-manager group is missing."
IFS=: read -r group_name _ group_gid group_members <<<"$group_record"
[[ "$group_name" == "waterwall-manager" && "$group_gid" == "$manager_gid" && -z "$group_members" ]] || die "The existing Manager group is shared or unexpected."
[[ "$(id -G waterwall-manager)" == "$manager_gid" ]] || die "The existing Manager account has unexpected supplementary groups."
[[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]] || die "The existing Manager state directory is missing or unsafe."
[[ "$(stat -c '%u:%g' "$STATE_DIR")" == "$manager_uid:$manager_gid" ]] || die "The existing Manager state directory ownership is unexpected."
if [[ -e "$BACKUP_DIR" || -L "$BACKUP_DIR" ]]; then
  [[ -d "$BACKUP_DIR" && ! -L "$BACKUP_DIR" ]] || die "The existing Manager backup directory is unsafe."
  [[ "$(stat -c '%u:%g' "$BACKUP_DIR")" == "$manager_uid:$manager_gid" ]] || die "The existing Manager backup directory ownership is unexpected."
fi

# This is only for the run that stopped before Agent and Manager service setup.
[[ ! -e "/etc/systemd/system/$AGENT_SERVICE" && ! -L "/etc/systemd/system/$AGENT_SERVICE" ]] || die "The Agent listener unit already exists; refusing to adopt another installation."
[[ -x "$SOURCE_DIR/scripts/lib/install-core-helper.sh" ]] || die "The existing Core helper installer is missing."
[[ -f "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh" && ! -L "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh" ]] || die "The existing Agent listener installer is missing."
[[ -f "$SOURCE_DIR/scripts/lib/ensure-core.sh" && ! -L "$SOURCE_DIR/scripts/lib/ensure-core.sh" ]] || die "The existing Core ownership helper is missing."

# Do not choose a different panel port or alter anything currently listening.
python3 - "$WM_PANEL_PORT" <<'PY'
import errno
import socket
import sys

port = int(sys.argv[1])
for family, address in (
    (socket.AF_INET, ("0.0.0.0", port)),
    (socket.AF_INET6, ("::", port, 0, 0)),
):
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(address)
    except OSError as exc:
        if family == socket.AF_INET6 and exc.errno in {
            errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EADDRNOTAVAIL
        }:
            continue
        raise SystemExit(f"Saved Manager panel port {port} is no longer available.")
    finally:
        if sock is not None:
            sock.close()
PY

# Fast-forward only the clean Manager checkout. Never reset, clean, or touch
# backend/build, backend, frontend, host packages, or unrelated services.
[[ -d "$SOURCE_DIR/.git" && ! -L "$SOURCE_DIR/.git" ]] || die "The existing Manager source is not a normal Git checkout."
[[ "$(git -C "$SOURCE_DIR" rev-parse --show-toplevel)" == "$SOURCE_DIR" ]] || die "The existing Manager source path is not the Git repository root."
[[ "$(git -C "$SOURCE_DIR" remote get-url origin)" == "$REPOSITORY_URL" ]] || die "The existing Manager source has an unexpected Git remote."
[[ "$(git -C "$SOURCE_DIR" branch --show-current)" == "main" ]] || die "The existing Manager source is not on its original main branch."
[[ "$(git -C "$SOURCE_DIR" rev-parse HEAD)" == "$BASE_SOURCE_COMMIT" ]] || die "The existing Manager source is not at the expected interrupted-install commit."
[[ -z "$(git -C "$SOURCE_DIR" status --porcelain --untracked-files=no)" ]] || die "The existing Manager source has tracked local changes; refusing to overwrite them."

log "Fetching the verified Manager installer correction (no packages are installed or upgraded)."
if [[ "$(git -C "$SOURCE_DIR" rev-parse --is-shallow-repository)" == "true" ]]; then
  git -C "$SOURCE_DIR" fetch --unshallow origin +refs/heads/main:refs/remotes/origin/main
else
  git -C "$SOURCE_DIR" fetch origin +refs/heads/main:refs/remotes/origin/main
fi
git -C "$SOURCE_DIR" merge-base --is-ancestor "$CORE_HELPER_FIX_COMMIT" origin/main \
  || die "The verified Core helper correction is not present in the fetched main branch."
if ! git -C "$SOURCE_DIR" diff --quiet HEAD origin/main -- backend/build backend frontend; then
  die "The fetched source contains backend/build, backend, or frontend changes; refusing to refresh this partial install."
fi
while IFS= read -r changed_path; do
  case "$changed_path" in
    .github/workflows/ci.yml|scripts/lib/install-core-helper.sh|scripts/resume-install.sh|scripts/tests/test_core_lifecycle_bridge.py|scripts/tests/test_install_resume.py) ;;
    *) die "The fetched source contains an unexpected change ($changed_path); refusing to refresh this partial install." ;;
  esac
done < <(git -C "$SOURCE_DIR" diff --name-only HEAD origin/main)
git -C "$SOURCE_DIR" merge --ff-only origin/main

if grep -Fq 'visudo -c >/dev/null' "$SOURCE_DIR/scripts/lib/install-core-helper.sh"; then
  die "The updated Core helper installer still contains the unrelated global sudoers check."
fi
grep -Fq 'visudo -c -f "$LEGACY_SUDOERS"' "$SOURCE_DIR/scripts/lib/install-core-helper.sh" \
  || die "The updated Core helper installer is missing its exact legacy Manager rule validation."

log "Installing or verifying only the Manager-owned Core helper socket."
bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"

log "Installing or verifying the Agent listener unit in its disabled, inactive state."
bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"

# Reuse the saved panel configuration, changing only permissions required by
# the dedicated Manager service account.
chown root:waterwall-manager "$ENV_DIR" "$ENV_FILE"
chmod 0750 "$ENV_DIR"
chmod 0640 "$ENV_FILE"

# The unit was confirmed absent above; install only the Manager panel service.
[[ ! -e "$MANAGER_UNIT" && ! -L "$MANAGER_UNIT" ]] || die "The Manager service unit appeared during recovery; refusing to overwrite it."
install -o root -g root -m 0644 "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$MANAGER_UNIT"
systemctl daemon-reload
systemctl enable --now "$MANAGER_SERVICE"

log "Checking the existing panel URL on its saved port."
health_url="http://127.0.0.1:$WM_PANEL_PORT$WM_PANEL_BASE_PATH/api/health"
healthy=0
for _ in $(seq 1 15); do
  if curl --silent --show-error --fail --max-time 2 "$health_url" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done
(( healthy == 1 )) || die "The Manager service did not become healthy. Check journalctl -u $MANAGER_SERVICE."

# This helper can install only a new Manager-owned Core. Existing/unmanaged
# WaterWall installations and their service state are deliberately untouched.
# A Core download/verification failure does not roll back the healthy panel.
# shellcheck source=lib/ensure-core.sh
source "$SOURCE_DIR/scripts/lib/ensure-core.sh"
wm_ensure_manager_owned_core "/usr/local/libexec/waterwall-manager-core" "WaterWall Manager recovery" || true

# Open only the selected Manager panel TCP port, and only if UFW is already
# active. Never enable UFW or edit another firewall rule.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  ufw allow "$WM_PANEL_PORT/tcp" comment 'WaterWall Manager HTTP panel' >/dev/null \
    || log "WARNING: UFW did not accept the Manager panel rule; no other firewall rule was changed."
else
  log "UFW is not active; no firewall settings were changed."
fi

trap - EXIT
printf '\n'
log "The interrupted Manager installation has been resumed successfully."
printf 'Panel URL:      http://SERVER_IP:%s%s\n' "$WM_PANEL_PORT" "$WM_PANEL_BASE_PATH"
printf 'Admin username: %s\n' "$WM_ADMIN_USERNAME"
printf 'Panel service:  systemctl status %s\n' "$MANAGER_SERVICE"
printf 'Panel logs:     journalctl -u %s -f\n' "$MANAGER_SERVICE"
printf 'HTTP only:      this panel does not use HTTPS; use a trusted VPN when accessing it.\n'
printf 'Agent listener: installed but remains disabled and inactive.\n'
printf 'WaterWall Core: its service remains stopped until a Manager-created tunnel is registered.\n'
