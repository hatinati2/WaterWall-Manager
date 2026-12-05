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
INSTALL_ENV_FILE_PREEXISTED=0
INSTALL_ENV_BACKUP=""
INSTALL_ROLLBACK_DIR=""
INSTALL_MANAGER_SERVICE_INSTALL_STARTED=0
INSTALL_AGENT_UNIT_PREEXISTED=0
INSTALL_CORE_ASSETS_PREEXISTED=0
INSTALL_CORE_SOCKET_WAS_ENABLED=0
INSTALL_CORE_SOCKET_WAS_ACTIVE=0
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
