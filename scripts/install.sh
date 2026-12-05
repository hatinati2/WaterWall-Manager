#!/usr/bin/env bash
# WaterWall Manager one-line installer.
# Usage: curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh | sudo bash

set -Eeuo pipefail
set +x

readonly REPOSITORY_URL="https://github.com/hatinati2/WaterWall-Manager.git"
readonly REPOSITORY_BRANCH="main"
readonly INSTALL_ROOT="/opt/waterwall-manager"
readonly SOURCE_DIR="${INSTALL_ROOT}/source"
readonly VENV_DIR="${INSTALL_ROOT}/venv"
readonly ENV_DIR="/etc/waterwall-manager"
readonly ENV_FILE="${ENV_DIR}/manager.env"
readonly SERVICE_NAME="waterwall-manager.service"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"

log() { printf '[WaterWall Manager] %s\n' "$*"; }
die() { printf '[WaterWall Manager] ERROR: %s\n' "$*" >&2; exit 1; }

cleanup_on_error() {
  local status=$?
  if (( status != 0 )); then
    printf '\n[WaterWall Manager] Installation stopped (exit %s).\n' "$status" >&2
    printf '[WaterWall Manager] No WaterWall service, existing tunnel or ports 80/443 were changed.\n' >&2
    if [[ -f "$SERVICE_FILE" ]]; then
      printf '[WaterWall Manager] Review manager service logs with: journalctl -u %s -n 100 --no-pager\n' "$SERVICE_NAME" >&2
    fi
  fi
}
trap cleanup_on_error EXIT

[[ "$(id -u)" -eq 0 ]] || die "Run this installer as root: sudo bash install.sh"
[[ -d /run/lock && ! -L /run/lock ]] || die "The system lock directory /run/lock is unavailable."
readonly MAINTENANCE_LOCK="/run/lock/waterwall-manager-maintenance.lock"
if [[ ! -e "$MAINTENANCE_LOCK" ]]; then
  install -o root -g root -m 0600 /dev/null "$MAINTENANCE_LOCK"
fi
[[ -f "$MAINTENANCE_LOCK" && ! -L "$MAINTENANCE_LOCK" ]] || die "The Manager maintenance lock is unsafe."
[[ "$(stat -c '%u:%a' "$MAINTENANCE_LOCK")" == "0:600" ]] || die "The Manager maintenance lock must be root-owned with mode 0600."
exec 9>>"$MAINTENANCE_LOCK"
flock -n 9 || die "Another WaterWall Manager install, upgrade or uninstall operation is running."
[[ -r /etc/os-release ]] || die "Cannot identify this operating system."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || die "This installer currently supports Ubuntu 24.04 or newer only."
dpkg --compare-versions "${VERSION_ID:-0}" ge "24.04" || die "Ubuntu 24.04 or newer is required."

for command_name in apt-get systemctl git getent useradd install id stat flock visudo; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done

[[ ! -e "$INSTALL_ROOT" ]] || die "$INSTALL_ROOT already exists. The installer will not overwrite an existing installation."
[[ ! -e "$SERVICE_FILE" ]] || die "$SERVICE_FILE already exists. The installer will not replace an existing service."
WM_REUSE_MANAGER_ACCOUNT=0
if wm_account_record="$(getent passwd waterwall-manager 2>/dev/null)"; then
  IFS=: read -r wm_account_name _ wm_account_uid wm_account_gid _ wm_account_home wm_account_shell <<<"$wm_account_record"
  [[ "$wm_account_name" == "waterwall-manager" \
    && "$wm_account_home" == "/var/lib/waterwall-manager" \
    && "$wm_account_shell" == "/usr/sbin/nologin" \
    && "$wm_account_uid" =~ ^[0-9]+$ \
    && "$wm_account_uid" -gt 0 \
    && "$wm_account_uid" -lt 1000 ]] \
    || die "An existing waterwall-manager account has unexpected identity settings."
  wm_group_record="$(getent group waterwall-manager)" \
    || die "The existing waterwall-manager account has no dedicated group."
  IFS=: read -r wm_group_name _ wm_group_gid wm_group_members <<<"$wm_group_record"
  [[ "$wm_group_name" == "waterwall-manager" \
    && "$wm_group_gid" == "$wm_account_gid" \
    && -z "$wm_group_members" ]] \
    || die "The existing waterwall-manager primary group is unexpected or shared."
  [[ "$(id -G waterwall-manager)" == "$wm_account_gid" ]] \
    || die "The existing waterwall-manager account has unexpected supplementary groups."
  if [[ -e /var/lib/waterwall-manager || -L /var/lib/waterwall-manager ]]; then
    [[ -d /var/lib/waterwall-manager && ! -L /var/lib/waterwall-manager ]] \
      || die "The existing Manager state path is not a real directory."
    [[ "$(stat -c '%u:%g:%a' /var/lib/waterwall-manager)" == "$wm_account_uid:$wm_account_gid:700" ]] \
      || die "The existing Manager state directory ownership or permissions are unexpected."
  fi
  WM_REUSE_MANAGER_ACCOUNT=1
fi

if [[ -e /var/lib/waterwall-manager-backups || -L /var/lib/waterwall-manager-backups ]]; then
  (( WM_REUSE_MANAGER_ACCOUNT == 1 )) \
    || die "An unexpected /var/lib/waterwall-manager-backups path already exists."
  [[ -d /var/lib/waterwall-manager-backups && ! -L /var/lib/waterwall-manager-backups ]] \
    || die "The existing Manager backup path is not a real directory."
  [[ "$(stat -c '%u:%g:%a' /var/lib/waterwall-manager-backups)" == "$wm_account_uid:$wm_account_gid:700" ]] \
    || die "The existing Manager backup directory ownership or permissions are unexpected."
fi

log "Installing required Ubuntu packages (this does not modify existing Hiddify or WaterWall services)."
export DEBIAN_FRONTEND=noninteractive

# Reuse a working Node.js/npm runtime when present. Hiddify and other panels
# may depend on the host's NodeSource package; never upgrade or replace it
# during Manager installation.
NODE_RUNTIME_READY=0
NPM_RUNTIME_READY=0
if command -v node >/dev/null 2>&1; then
  node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
    || die "An existing Node.js runtime is older than 18. Refusing to replace or upgrade it automatically; no Hiddify or WaterWall service has been changed."
  NODE_RUNTIME_READY=1
fi
if command -v npm >/dev/null 2>&1 && npm --version >/dev/null 2>&1; then
  NPM_RUNTIME_READY=1
fi

apt-get update
required_packages=(
  ca-certificates
  curl
  git
  python3
  python3-venv
  python3-pip
  bubblewrap
)
if (( NODE_RUNTIME_READY == 0 )); then
  required_packages+=(nodejs)
fi
apt-get install -y --no-install-recommends "${required_packages[@]}"

# Ubuntu packages Node.js and npm separately, while NodeSource's nodejs
# package conflicts with Ubuntu's npm package and already provides npm.
# Install the separate npm package only for a non-NodeSource Node.js runtime.
if (( NPM_RUNTIME_READY == 0 )); then
  nodejs_package_version="$(dpkg-query -W -f='${Version}' nodejs 2>/dev/null || true)"
  if [[ "$nodejs_package_version" == *nodesource* ]]; then
    die "The existing NodeSource Node.js package does not expose npm on PATH. Refusing to install Ubuntu's conflicting npm package or alter the existing Node.js runtime."
  fi
  apt-get install -y --no-install-recommends npm
fi

python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python 3.11 or newer is required. No Hiddify or WaterWall service has been changed."
node --version >/dev/null 2>&1 || die "Node.js is required to build the panel frontend."
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
  || die "Node.js 18 or newer is required to build the frontend."
npm --version >/dev/null 2>&1 || die "npm is required to build the frontend."
command -v bwrap >/dev/null 2>&1 || die "bubblewrap installation failed."

log "Downloading WaterWall Manager source."
install -d -o root -g root -m 0755 "$INSTALL_ROOT"
git clone --depth 1 --branch "$REPOSITORY_BRANCH" "$REPOSITORY_URL" "$SOURCE_DIR"
chown -R root:root "$SOURCE_DIR"
chmod -R go-w "$SOURCE_DIR"

log "Creating the isolated Python environment."
python3 -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install "$SOURCE_DIR/backend"

log "Building the web panel."
(
  cd "$SOURCE_DIR/frontend"
  npm install --package-lock=false --no-audit --no-fund
  npm run build
)
[[ -s "$SOURCE_DIR/frontend/dist/index.html" ]] || die "Frontend build did not produce index.html."
chown -R root:root "$SOURCE_DIR/frontend/dist"
find "$SOURCE_DIR/frontend/dist" -type d -exec chmod 0755 {} +
find "$SOURCE_DIR/frontend/dist" -type f -exec chmod 0644 {} +

if (( WM_REUSE_MANAGER_ACCOUNT == 1 )); then
  log "Reusing the validated waterwall-manager system account and preserved state."
else
  log "Creating the dedicated unprivileged panel account."
  useradd --system --user-group --home-dir /var/lib/waterwall-manager \
    --create-home --shell /usr/sbin/nologin waterwall-manager
fi

log "Choose panel port and set the one administrator account."
# shellcheck source=lib/panel-port.sh
source "$SOURCE_DIR/scripts/lib/panel-port.sh"
# shellcheck source=lib/admin-setup.sh
source "$SOURCE_DIR/scripts/lib/admin-setup.sh"
wm_prompt_panel_install_settings || die "Panel setup was not completed."
wm_write_admin_environment "$ENV_FILE"

log "Installing the restricted Manager-owned Core helper."
bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"

log "Installing the optional Agent listener unit (disabled by default)."
bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"

# The service account needs read access to the settings file but must not be
# able to change the username, password hash, path or signing secret.
chown root:waterwall-manager "$ENV_DIR" "$ENV_FILE"
chmod 0750 "$ENV_DIR"
chmod 0640 "$ENV_FILE"

log "Installing only the WaterWall Manager systemd unit."
install -o root -g root -m 0644 \
  "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable --now "$SERVICE_NAME"

log "Checking the local HTTP endpoint."
health_url="http://127.0.0.1:$WM_PANEL_HTTP_PORT$WM_PANEL_BASE_PATH/api/health"
healthy=0
for _ in $(seq 1 15); do
  if curl --silent --show-error --fail --max-time 2 "$health_url" >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 1
done
(( healthy == 1 )) || die "The manager service did not become healthy. Check journalctl for details."

log "Ensuring the official WaterWall Core is installed for this host."
# Core remains stopped until a tunnel config created by this Manager is registered.
# A Core download/verification failure must not leave the web panel half-installed;
# the panel keeps its retry action and the warning is printed here.
# shellcheck source=lib/ensure-core.sh
source "$SOURCE_DIR/scripts/lib/ensure-core.sh"
wm_ensure_manager_owned_core "/usr/local/libexec/waterwall-manager-core" "WaterWall Manager installation" || true

# Open only the chosen Manager TCP port when UFW is already active. Never
# enable UFW or alter any unrelated firewall rule.
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
  if ufw allow "$WM_PANEL_HTTP_PORT/tcp" comment 'WaterWall Manager HTTP panel' >/dev/null; then
    log "Added the selected panel port to the already-active UFW firewall."
  else
    log "WARNING: UFW did not accept the panel rule. Add $WM_PANEL_HTTP_PORT/tcp manually if needed."
  fi
else
  log "UFW is not active; no firewall settings were changed."
fi

trap - EXIT
printf '\n'
log "Installation completed."
wm_print_panel_access_details
printf 'Panel service: systemctl status %s\n' "$SERVICE_NAME"
printf 'Panel logs:    journalctl -u %s -f\n' "$SERVICE_NAME"
printf 'HTTP only:     this panel does not use HTTPS.\n'
printf 'Firewall:      cloud/provider firewall rules may still need TCP port %s open.\n' "$WM_PANEL_HTTP_PORT"
printf '\n'
printf 'IMPORTANT: HTTP does not encrypt passwords or session cookies in transit.\n'
printf 'Use a trusted VPN when possible. The random URL path is not encryption.\n'
