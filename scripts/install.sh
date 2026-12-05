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

readonly AGENT_SERVICE_NAME="waterwall-manager-agent.service"
readonly AGENT_SERVICE_FILE="/etc/systemd/system/$AGENT_SERVICE_NAME"
readonly AGENT_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-agent.service.sha256"
readonly CORE_HELPER_PATH="/usr/local/libexec/waterwall-manager-core"
readonly CORE_HELPER_STAMP="/usr/local/libexec/waterwall-manager-core.sha256"
readonly CORE_BRIDGE_PATH="/usr/local/libexec/waterwall-manager-core-bridge"
readonly CORE_BRIDGE_STAMP="/usr/local/libexec/waterwall-manager-core-bridge.sha256"
readonly CORE_SOCKET_NAME="waterwall-manager-core-helper.socket"
readonly CORE_SOCKET_UNIT="/etc/systemd/system/$CORE_SOCKET_NAME"
readonly CORE_SOCKET_STAMP="/usr/local/libexec/$CORE_SOCKET_NAME.sha256"
readonly CORE_HELPER_SERVICE_UNIT="/etc/systemd/system/waterwall-manager-core-helper@.service"
readonly CORE_HELPER_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-core-helper@.service.sha256"

INSTALL_COMMITTED=0
INSTALL_ROOT_CREATED=0
INSTALL_ACCOUNT_CREATED=0
INSTALL_ENV_DIR_PREEXISTED=0
INSTALL_ENV_DIR_METADATA=""
INSTALL_ENV_FILE_PREEXISTED=0
INSTALL_ENV_BACKUP=""
INSTALL_ROLLBACK_DIR=""
INSTALL_MANAGER_SERVICE_INSTALL_STARTED=0
INSTALL_CORE_HELPER_SETUP_STARTED=0
INSTALL_AGENT_UNIT_PREEXISTED=0
INSTALL_CORE_ASSETS_PREEXISTED=0
INSTALL_CORE_SOCKET_WAS_ENABLED=0
INSTALL_CORE_SOCKET_WAS_ACTIVE=0
INSTALL_LIBEXEC_DIR_PREEXISTED=0
INSTALL_BACKUP_STATE_PREEXISTED=0

wm_remove_created_asset() {
  local source_file="$1" destination="$2" stamp="$3"
  local expected_hash recorded_hash
  if [[ -e "$destination" || -L "$destination" ]]; then
    if [[ ! -f "$destination" || -L "$destination" ]] || ! cmp -s "$source_file" "$destination"; then
      printf '[WaterWall Manager] Rollback preserved an unexpected file: %s\n' "$destination" >&2
      return 0
    fi
    expected_hash="$(sha256sum "$destination" | awk '{print $1}')"
    if [[ -e "$stamp" || -L "$stamp" ]]; then
      if [[ ! -f "$stamp" || -L "$stamp" ]]; then
        printf '[WaterWall Manager] Rollback preserved an unsafe ownership stamp: %s\n' "$stamp" >&2
        return 0
      fi
      recorded_hash="$(cat "$stamp")"
      if [[ "$recorded_hash" != "$expected_hash" ]]; then
        printf '[WaterWall Manager] Rollback preserved an ownership stamp mismatch: %s\n' "$stamp" >&2
        return 0
      fi
      rm -f -- "$stamp" "$destination" || return 1
    else
      rm -f -- "$destination" || return 1
    fi
  elif [[ -e "$stamp" || -L "$stamp" ]]; then
    expected_hash="$(sha256sum "$source_file" | awk '{print $1}')"
    if [[ -f "$stamp" && ! -L "$stamp" && "$(cat "$stamp")" == "$expected_hash" ]]; then
      rm -f -- "$stamp" || return 1
    else
      printf '[WaterWall Manager] Rollback preserved an orphan or unexpected stamp: %s\n' "$stamp" >&2
    fi
  fi
}

cleanup_on_error() {
  local status=$?
  local changed_systemd=0
  trap - EXIT

  if (( status != 0 && INSTALL_COMMITTED == 0 )); then
    printf '\n[WaterWall Manager] Installation stopped (exit %s); rolling back this attempt only.\n' "$status" >&2

    if (( INSTALL_MANAGER_SERVICE_INSTALL_STARTED == 1 )) \
      && [[ -f "$SERVICE_FILE" && ! -L "$SERVICE_FILE" ]] \
      && [[ -f "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" ]] \
      && cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"; then
      systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1 \
        || systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
      rm -f -- "$SERVICE_FILE" || status=1
      changed_systemd=1
    fi

    if (( INSTALL_AGENT_UNIT_PREEXISTED == 0 )) \
      && [[ -f "$SOURCE_DIR/deploy/systemd/waterwall-manager-agent.service" ]] \
      && [[ -f "$AGENT_SERVICE_FILE" && ! -L "$AGENT_SERVICE_FILE" ]] \
      && cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-agent.service" "$AGENT_SERVICE_FILE"; then
      systemctl disable --now "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
      wm_remove_created_asset "$SOURCE_DIR/deploy/systemd/waterwall-manager-agent.service" \
        "$AGENT_SERVICE_FILE" "$AGENT_SERVICE_STAMP" || status=1
      changed_systemd=1
    fi

    if (( INSTALL_CORE_ASSETS_PREEXISTED == 0 )) \
      && [[ -d "$SOURCE_DIR" && ! -L "$SOURCE_DIR" ]]; then
      if [[ -f "$CORE_SOCKET_UNIT" && ! -L "$CORE_SOCKET_UNIT" ]] \
        && cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper.socket" "$CORE_SOCKET_UNIT"; then
        systemctl disable --now "$CORE_SOCKET_NAME" >/dev/null 2>&1 || true
      fi
      wm_remove_created_asset "$SOURCE_DIR/scripts/libexec/waterwall-manager-core" \
        "$CORE_HELPER_PATH" "$CORE_HELPER_STAMP" || status=1
      wm_remove_created_asset "$SOURCE_DIR/scripts/libexec/waterwall-manager-core-bridge" \
        "$CORE_BRIDGE_PATH" "$CORE_BRIDGE_STAMP" || status=1
      wm_remove_created_asset "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper.socket" \
        "$CORE_SOCKET_UNIT" "$CORE_SOCKET_STAMP" || status=1
      wm_remove_created_asset "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper@.service" \
        "$CORE_HELPER_SERVICE_UNIT" "$CORE_HELPER_SERVICE_STAMP" || status=1
      changed_systemd=1
    elif (( INSTALL_CORE_ASSETS_PREEXISTED == 1 && INSTALL_CORE_HELPER_SETUP_STARTED == 1 )) \
      && [[ -f "$CORE_SOCKET_UNIT" && ! -L "$CORE_SOCKET_UNIT" ]] \
      && [[ -f "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper.socket" ]] \
      && cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper.socket" "$CORE_SOCKET_UNIT"; then
      # Preserve the helper and restore only the socket state observed before
      # this install attempt. The socket belongs exclusively to this Manager.
      if (( INSTALL_CORE_SOCKET_WAS_ENABLED == 1 )); then
        systemctl enable "$CORE_SOCKET_NAME" >/dev/null 2>&1 || status=1
      else
        systemctl disable "$CORE_SOCKET_NAME" >/dev/null 2>&1 || status=1
      fi
      if (( INSTALL_CORE_SOCKET_WAS_ACTIVE == 1 )); then
        systemctl start "$CORE_SOCKET_NAME" >/dev/null 2>&1 || status=1
      else
        systemctl stop "$CORE_SOCKET_NAME" >/dev/null 2>&1 || status=1
      fi
    fi

    if (( changed_systemd == 1 )); then
      systemctl daemon-reload >/dev/null 2>&1 || status=1
    fi

    if [[ -n "$INSTALL_ENV_BACKUP" && -f "$INSTALL_ENV_BACKUP" ]]; then
      if [[ ! -d "$ENV_DIR" || -L "$ENV_DIR" ]]; then
        install -d -o root -g root -m 0700 "$ENV_DIR" || status=1
      fi
      cp -a -- "$INSTALL_ENV_BACKUP" "$ENV_FILE" || status=1
    elif (( INSTALL_ENV_FILE_PREEXISTED == 0 )) \
      && [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]]; then
      rm -f -- "$ENV_FILE" || status=1
    fi
    if (( INSTALL_ENV_DIR_PREEXISTED == 1 )) && [[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]]; then
      IFS=: read -r env_owner env_group env_mode <<<"$INSTALL_ENV_DIR_METADATA"
      chown "$env_owner:$env_group" "$ENV_DIR" || status=1
      chmod "$env_mode" "$ENV_DIR" || status=1
    elif (( INSTALL_ENV_DIR_PREEXISTED == 0 )) && [[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]]; then
      rmdir "$ENV_DIR" 2>/dev/null || true
    fi

    if (( INSTALL_ROOT_CREATED == 1 )) && [[ -d "$INSTALL_ROOT" && ! -L "$INSTALL_ROOT" ]] \
      && [[ "$(stat -c '%u' "$INSTALL_ROOT" 2>/dev/null || printf 'x')" == "0" ]]; then
      rm -rf -- "$INSTALL_ROOT" || status=1
    fi

    if (( INSTALL_ACCOUNT_CREATED == 1 )) \
      && wm_account_record="$(getent passwd waterwall-manager 2>/dev/null)"; then
      IFS=: read -r wm_account_name _ _ _ _ wm_account_home wm_account_shell <<<"$wm_account_record"
      if [[ "$wm_account_name" == "waterwall-manager" \
        && "$wm_account_home" == "/var/lib/waterwall-manager" \
        && "$wm_account_shell" == "/usr/sbin/nologin" ]]; then
        userdel --remove waterwall-manager >/dev/null 2>&1 || {
          printf '[WaterWall Manager] WARNING: could not remove the account created by this failed attempt.\n' >&2
          status=1
        }
        if getent group waterwall-manager >/dev/null 2>&1; then
          groupdel waterwall-manager >/dev/null 2>&1 || true
        fi
      else
        printf '[WaterWall Manager] WARNING: account identity changed during install; preserving it.\n' >&2
      fi
    fi

    if (( INSTALL_BACKUP_STATE_PREEXISTED == 0 )) \
      && [[ -d /var/lib/waterwall-manager-backups && ! -L /var/lib/waterwall-manager-backups ]]; then
      rmdir /var/lib/waterwall-manager-backups 2>/dev/null || true
    fi
    if (( INSTALL_LIBEXEC_DIR_PREEXISTED == 0 )) \
      && [[ -d /usr/local/libexec && ! -L /usr/local/libexec ]]; then
      rmdir /usr/local/libexec 2>/dev/null || true
    fi

    if [[ -f "$SERVICE_FILE" ]]; then
      printf '[WaterWall Manager] WARNING: review Manager service logs with: journalctl -u %s -n 100 --no-pager\n' "$SERVICE_NAME" >&2
    fi
    printf '[WaterWall Manager] Shared OS packages, Hiddify files/services/ports, firewall rules and unrelated WaterWall tunnels were left untouched.\n' >&2
  fi

  if [[ -n "$INSTALL_ROLLBACK_DIR" && -d "$INSTALL_ROLLBACK_DIR" ]]; then
    rm -rf -- "$INSTALL_ROLLBACK_DIR"
  fi
  exit "$status"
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

for command_name in apt-get dpkg systemctl git getent useradd userdel groupdel install mkdir rmdir id stat flock visudo chown chmod sha256sum cmp awk; do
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

if (( WM_REUSE_MANAGER_ACCOUNT == 0 ))   && [[ -e /var/lib/waterwall-manager || -L /var/lib/waterwall-manager ]]; then
  die "A Manager state path exists without its dedicated account; preserving it for manual review."
fi

if [[ -e /var/lib/waterwall-manager-backups || -L /var/lib/waterwall-manager-backups ]]; then
  INSTALL_BACKUP_STATE_PREEXISTED=1
  (( WM_REUSE_MANAGER_ACCOUNT == 1 )) \
    || die "An unexpected /var/lib/waterwall-manager-backups path already exists."
  [[ -d /var/lib/waterwall-manager-backups && ! -L /var/lib/waterwall-manager-backups ]] \
    || die "The existing Manager backup path is not a real directory."
  [[ "$(stat -c '%u:%g:%a' /var/lib/waterwall-manager-backups)" == "$wm_account_uid:$wm_account_gid:700" ]] \
    || die "The existing Manager backup directory ownership or permissions are unexpected."
fi

# Snapshot pre-existing Manager data and helper ownership before package installation,
# frontend build or interactive input can fail. The rollback trap must never mistake
# retained state from an earlier --keep-state uninstall for newly created files.
if [[ -e "$ENV_DIR" || -L "$ENV_DIR" ]]; then
  INSTALL_ENV_DIR_PREEXISTED=1
  [[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]] || die "The Manager settings directory is not a real directory."
  INSTALL_ENV_DIR_METADATA="$(stat -c '%u:%g:%a' "$ENV_DIR")"
  [[ "${INSTALL_ENV_DIR_METADATA%%:*}" == "0" ]] || die "The Manager settings directory is not root-owned."
fi
if [[ -e "$ENV_FILE" || -L "$ENV_FILE" ]]; then
  INSTALL_ENV_FILE_PREEXISTED=1
  [[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "The Manager environment file is not a regular file."
  [[ "$(stat -c '%u' "$ENV_FILE")" == "0" ]] || die "The Manager environment file is not root-owned."
  INSTALL_ROLLBACK_DIR="$(mktemp -d /run/waterwall-manager-install.XXXXXX)"
  chmod 0700 "$INSTALL_ROLLBACK_DIR"
  cp -a -- "$ENV_FILE" "$INSTALL_ROLLBACK_DIR/manager.env"
  chmod 0600 "$INSTALL_ROLLBACK_DIR/manager.env"
  INSTALL_ENV_BACKUP="$INSTALL_ROLLBACK_DIR/manager.env"
fi

if [[ -e /usr/local/libexec || -L /usr/local/libexec ]]; then
  INSTALL_LIBEXEC_DIR_PREEXISTED=1
fi
for path in "$CORE_HELPER_PATH" "$CORE_HELPER_STAMP" "$CORE_BRIDGE_PATH" "$CORE_BRIDGE_STAMP" \
  "$CORE_SOCKET_UNIT" "$CORE_SOCKET_STAMP" "$CORE_HELPER_SERVICE_UNIT" "$CORE_HELPER_SERVICE_STAMP"; do
  if [[ -e "$path" || -L "$path" ]]; then
    INSTALL_CORE_ASSETS_PREEXISTED=1
  fi
done
if (( INSTALL_CORE_ASSETS_PREEXISTED == 1 )) \
  && [[ -f "$CORE_SOCKET_UNIT" && ! -L "$CORE_SOCKET_UNIT" ]]; then
  systemctl is-enabled --quiet "$CORE_SOCKET_NAME" && INSTALL_CORE_SOCKET_WAS_ENABLED=1 || true
  systemctl is-active --quiet "$CORE_SOCKET_NAME" && INSTALL_CORE_SOCKET_WAS_ACTIVE=1 || true
fi
if [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" \
    || -e "$AGENT_SERVICE_STAMP" || -L "$AGENT_SERVICE_STAMP" ]]; then
  INSTALL_AGENT_UNIT_PREEXISTED=1
fi

log "Checking the existing Ubuntu package state before installation."
export DEBIAN_FRONTEND=noninteractive

# Used servers may already host panels, tunnels and pinned packages. Do not
# repair a broken dpkg/apt state automatically: report it before touching any
# package, service or application path.
if ! dpkg_audit_output="$(dpkg --audit 2>&1)"; then
  printf '%s\\n' "$dpkg_audit_output" >&2
  die "dpkg could not audit the host package state. Repair it separately; WaterWall Manager made no package changes."
fi
if [[ -n "$dpkg_audit_output" ]]; then
  printf '%s\\n' "$dpkg_audit_output" >&2
  die "The host has unfinished package operations. Complete them before installing WaterWall Manager; no package changes were made."
fi
if ! apt_check_output="$(apt-get check 2>&1)"; then
  printf '%s\\n' "$apt_check_output" >&2
  die "APT reports broken dependencies. Resolve the host package state before installing WaterWall Manager; no package changes were made."
fi

# Reuse a working Node.js/npm runtime when present. Hiddify and other panels
# may depend on the host's NodeSource package; never upgrade or replace it
# during Manager installation.
NODE_RUNTIME_READY=0
if command -v node >/dev/null 2>&1; then
  node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
    || die "An existing Node.js runtime is older than 18. Refusing to replace or upgrade it automatically; no Hiddify or WaterWall service has been changed."
  NODE_RUNTIME_READY=1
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
log "Simulating the minimal package transaction; removals and upgrades are forbidden."
if ! apt-get -s install --no-upgrade --no-install-recommends --no-remove "${required_packages[@]}"; then
  die "APT could not resolve the required packages without removing or upgrading existing packages. No package transaction was applied."
fi
apt-get install -y --no-upgrade --no-install-recommends --no-remove "${required_packages[@]}"

# Ubuntu packages Node.js and npm separately, while NodeSource's nodejs
# package conflicts with Ubuntu's npm package and already provides npm.
# Install the separate npm package only for a non-NodeSource Node.js runtime.
if ! command -v npm >/dev/null 2>&1 || ! npm --version >/dev/null 2>&1; then
  nodejs_package_version="$(dpkg-query -W -f='${Version}' nodejs 2>/dev/null || true)"
  if [[ "$nodejs_package_version" == *nodesource* ]]; then
    die "The existing NodeSource Node.js package does not expose npm on PATH. Refusing to install Ubuntu's conflicting npm package or alter the existing Node.js runtime."
  fi
  if ! apt-get -s install --no-upgrade --no-install-recommends --no-remove npm; then
    die "APT cannot add npm without removing or upgrading existing packages. The existing Node.js runtime was left unchanged."
  fi
  apt-get install -y --no-upgrade --no-install-recommends --no-remove npm
fi

python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python 3.11 or newer is required. No Hiddify or WaterWall service has been changed."
node --version >/dev/null 2>&1 || die "Node.js is required to build the panel frontend."
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
  || die "Node.js 18 or newer is required to build the frontend."
npm --version >/dev/null 2>&1 || die "npm is required to build the frontend."
command -v bwrap >/dev/null 2>&1 || die "bubblewrap installation failed."

log "Existing Hiddify, WaterWall and other tunnel services are outside the install scope; only Manager-reserved paths and the explicitly selected free panel port will be used."
log "Downloading WaterWall Manager source."
mkdir -m 0755 -- "$INSTALL_ROOT"
INSTALL_ROOT_CREATED=1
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
  INSTALL_ACCOUNT_CREATED=1
  useradd --system --user-group --home-dir /var/lib/waterwall-manager \
    --create-home --shell /usr/sbin/nologin waterwall-manager
  # Do not rely on the host's HOME_MODE default for the private Manager state.
  manager_uid="$(id -u waterwall-manager)"
  manager_gid="$(id -g waterwall-manager)"
  chmod 0700 /var/lib/waterwall-manager
  [[ "$(stat -c '%u:%g:%a' /var/lib/waterwall-manager)" == "$manager_uid:$manager_gid:700" ]] \
    || die "The new Manager state directory ownership or permissions are unexpected."
fi

log "Choose panel port and set the one administrator account."
# shellcheck source=lib/panel-port.sh
source "$SOURCE_DIR/scripts/lib/panel-port.sh"
# shellcheck source=lib/admin-setup.sh
source "$SOURCE_DIR/scripts/lib/admin-setup.sh"
wm_prompt_panel_install_settings || die "Panel setup was not completed."
wm_write_admin_environment "$ENV_FILE"

log "Installing the restricted Manager-owned Core helper."
INSTALL_CORE_HELPER_SETUP_STARTED=1
bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"

log "Installing the optional Agent listener unit (disabled by default)."
bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"

# The service account needs read access to the settings file but must not be
# able to change the username, password hash, path or signing secret.
chown root:waterwall-manager "$ENV_DIR" "$ENV_FILE"
chmod 0750 "$ENV_DIR"
chmod 0640 "$ENV_FILE"

log "Installing only the WaterWall Manager systemd unit."
INSTALL_MANAGER_SERVICE_INSTALL_STARTED=1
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

INSTALL_COMMITTED=1
trap - EXIT
if [[ -n "$INSTALL_ROLLBACK_DIR" && -d "$INSTALL_ROLLBACK_DIR" ]]; then
  rm -rf -- "$INSTALL_ROLLBACK_DIR"
fi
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
