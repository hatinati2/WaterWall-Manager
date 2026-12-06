#!/usr/bin/env bash
# Upgrade WaterWall Manager and ensure its own official Core exists when missing.
# Never update or operate an already-installed Core or any unmanaged WaterWall.
# Usage: curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/upgrade.sh | sudo bash

set -Eeuo pipefail
set +x
umask 077

readonly REPOSITORY_URL="https://github.com/hatinati2/WaterWall-Manager.git"
readonly REPOSITORY_BRANCH="main"
readonly INSTALL_ROOT="/opt/waterwall-manager"
readonly SOURCE_DIR="${INSTALL_ROOT}/source"
readonly VENV_DIR="${INSTALL_ROOT}/venv"
readonly ENV_FILE="/etc/waterwall-manager/manager.env"
readonly STATE_DIR="/var/lib/waterwall-manager"
readonly SERVICE_NAME="waterwall-manager.service"
readonly SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"
readonly AGENT_SERVICE_NAME="waterwall-manager-agent.service"
readonly AGENT_SERVICE_FILE="/etc/systemd/system/${AGENT_SERVICE_NAME}"
readonly AGENT_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-agent.service.sha256"
readonly BACKUP_ROOT="/var/backups/waterwall-manager"

log() { printf '[WaterWall Manager upgrade] %s\n' "$*"; }
die() { printf '[WaterWall Manager upgrade] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Upgrade WaterWall Manager from the latest main branch.

Usage:
  curl -fsSL https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/upgrade.sh | sudo bash

Fetch the current upgrader from main, especially when upgrading an installation
that predates a previous upgrade-script fix. The command creates and verifies
a private Manager-state backup before replacing the Manager source and Python
environment. If installation or the local health check fails, it attempts to
restore the previous source and Python environment.

Only waterwall-manager.service and the optional waterwall-manager-agent.service
are stopped/restarted when they were active before the upgrade. The optional
Agent unit is installed disabled and inactive unless an administrator enabled
it. If this Manager has no valid Core ownership record,
the upgrader installs the official Core into its dedicated Manager-owned paths.
An existing Manager-owned Core version and service state are left unchanged.
Unmanaged WaterWall services, configs, binaries, ports and firewall rules are
never changed. The panel remains HTTP-only and single-admin.

The backup archive is not encrypted. It contains Manager credentials and
private keys; keep /var/backups/waterwall-manager protected.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi
[[ "$#" -eq 0 ]] || die "Unexpected argument. Use --help for usage."

[[ "$(id -u)" -eq 0 ]] || die "Run this command as root."
for command_name in git python3 npm node systemctl curl flock install stat getent grep find runuser visudo cp; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done

[[ -d "$INSTALL_ROOT" && ! -L "$INSTALL_ROOT" ]] || die "The Manager install root is missing or is a symlink."
[[ -d "$SOURCE_DIR" && ! -L "$SOURCE_DIR" ]] || die "The Manager source directory is missing or is a symlink."
[[ -d "$VENV_DIR" && ! -L "$VENV_DIR" ]] || die "The Manager Python environment is missing or is a symlink."
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "The Manager environment file is missing or is a symlink."
[[ -f "$SERVICE_FILE" && ! -L "$SERVICE_FILE" ]] || die "The installed Manager systemd unit is missing or is a symlink."
[[ -x "$VENV_DIR/bin/python" ]] || die "The installed Manager Python interpreter is unavailable."
getent passwd waterwall-manager >/dev/null 2>&1 || die "The waterwall-manager account does not exist."

for directory in "$INSTALL_ROOT" "$SOURCE_DIR" "$VENV_DIR"; do
  [[ "$(stat -c '%u' "$directory")" == "0" ]] || die "$directory is not owned by root."
done
[[ "$(stat -c '%u' "$ENV_FILE")" == "0" ]] || die "$ENV_FILE is not owned by root."
[[ "$(stat -c '%a' "$ENV_FILE")" =~ ^(600|640)$ ]] || die "$ENV_FILE permissions are not restricted."
[[ "$(stat -c '%u' "$SERVICE_FILE")" == "0" ]] || die "$SERVICE_FILE is not owned by root."

# The current systemd unit must continue to point at the stable install paths.
# Refuse custom units rather than guessing how an upgrade should rewrite them.
grep -Fqx "WorkingDirectory=${SOURCE_DIR}/backend" "$SERVICE_FILE" \
  || die "The Manager unit has a custom WorkingDirectory; refusing an unsafe upgrade."
grep -Fqx "EnvironmentFile=${ENV_FILE}" "$SERVICE_FILE" \
  || die "The Manager unit has a custom EnvironmentFile; refusing an unsafe upgrade."
grep -Fqx "ExecStart=${VENV_DIR}/bin/python -m waterwall_manager.server" "$SERVICE_FILE" \
  || die "The Manager unit has a custom ExecStart; refusing an unsafe upgrade."

exec 9>/run/lock/waterwall-manager-maintenance.lock
flock -n 9 || die "Another Manager upgrade is already running."

git -C "$SOURCE_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || die "The installed source is not a Git checkout."
[[ "$(git -C "$SOURCE_DIR" remote get-url origin)" == "$REPOSITORY_URL" ]] \
  || die "The installed source has an unexpected Git remote."
PRESERVE_BACKEND_BUILD=0
local_changes="$(git -C "$SOURCE_DIR" status --porcelain --untracked-files=normal)"
if [[ -n "$local_changes" ]]; then
  local_changes_to_review=()
  while IFS= read -r change; do
    # These are generated artifacts, not application source. Preserve the build
    # directory in the staged checkout; the new .gitignore prevents repeat blocks.
    case "$change" in
      "?? frontend/package-lock.json") ;;
      "?? backend/build/") PRESERVE_BACKEND_BUILD=1 ;;
      *) local_changes_to_review+=("$change") ;;
    esac
  done <<<"$local_changes"
  if (( ${#local_changes_to_review[@]} > 0 )); then
    log "Local changes detected; no files have been modified. Review these paths first:"
    printf '  %s\n' "${local_changes_to_review[@]}" >&2
    die "The installed source contains local changes; preserve or review them before upgrading."
  fi
fi
if (( PRESERVE_BACKEND_BUILD == 1 )); then
  BACKEND_BUILD_DIR="$SOURCE_DIR/backend/build"
  [[ -d "$BACKEND_BUILD_DIR" && ! -L "$BACKEND_BUILD_DIR" ]] \
    || die "The generated backend build path is not a real directory."
  [[ "$(stat -c '%u' "$BACKEND_BUILD_DIR")" == "0" ]] \
    || die "The generated backend build directory is not root-owned; review it before upgrading."
  unsafe_build_entry="$(find "$BACKEND_BUILD_DIR" -mindepth 1 \
    \( -type l -o ! -type d -a ! -type f \) -print -quit)"
  [[ -z "$unsafe_build_entry" ]] \
    || die "The generated backend build directory contains a symlink or special file; review it manually."
  unowned_build_entry="$(find "$BACKEND_BUILD_DIR" ! -user root -print -quit)"
  [[ -z "$unowned_build_entry" ]] \
    || die "The generated backend build directory contains non-root-owned files; review it manually."
fi
if [[ -e "$SOURCE_DIR/frontend/package-lock.json" ]]; then
  [[ -f "$SOURCE_DIR/frontend/package-lock.json" && ! -L "$SOURCE_DIR/frontend/package-lock.json" ]] \
    || die "The generated frontend package lock is not a regular file."
fi

readonly CURRENT_COMMIT="$(git -C "$SOURCE_DIR" rev-parse HEAD)"
STAGE_ROOT=""
SOURCE_ROLLBACK="${INSTALL_ROOT}/.source.rollback.$$"
VENV_ROLLBACK="${INSTALL_ROOT}/.venv.rollback.$$"
WAS_ACTIVE=0
AGENT_WAS_ACTIVE=0
AGENT_UNIT_WAS_PRESENT=0
AGENT_UNIT_ROLLBACK_DIR=""
MANAGER_UNIT_REFRESH_REQUIRED=0
MANAGER_UNIT_WAS_UPDATED=0
MANAGER_UNIT_ROLLBACK_FILE=""
SWAP_STARTED=0
KEEP_STAGE=0

wait_for_health() {
  local panel_values port base_path
  panel_values="$(python3 - "$ENV_FILE" <<'PY'
import re
import sys

values = {}
with open(sys.argv[1], encoding="utf-8") as handle:
    for line in handle:
        key, separator, value = line.rstrip("\n").partition("=")
        if separator and key in {
            "WATERWALL_MANAGER_PORT",
            "WATERWALL_MANAGER_BASE_PATH",
        }:
            values[key] = value

port = values.get("WATERWALL_MANAGER_PORT", "")
base_path = values.get("WATERWALL_MANAGER_BASE_PATH", "")
if not port.isascii() or not port.isdigit() or not 1024 <= int(port) <= 65535:
    raise SystemExit(2)
if not re.fullmatch(r"/[A-Za-z0-9_-]{32,128}", base_path):
    raise SystemExit(2)
print(f"{port}\t{base_path}")
PY
  )" || return 1
  IFS=$'\t' read -r port base_path <<<"$panel_values"
  [[ -n "$port" && -n "$base_path" ]] || return 1

  for _ in {1..30}; do
    if curl --silent --show-error --fail --max-time 2 \
      "http://127.0.0.1:${port}${base_path}/api/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

rollback_upgrade() {
  local failed=0
  log "Upgrade failed; restoring the previous Manager source and Python environment."

  if (( AGENT_WAS_ACTIVE == 1 )); then
    systemctl stop "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  if (( WAS_ACTIVE == 1 )); then
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi

  if [[ -d "$SOURCE_ROLLBACK" && ! -L "$SOURCE_ROLLBACK" ]]; then
    if [[ -e "$SOURCE_DIR" || -L "$SOURCE_DIR" ]]; then
      if [[ -n "$STAGE_ROOT" && -d "$STAGE_ROOT" ]]; then
        mv "$SOURCE_DIR" "$STAGE_ROOT/failed-source" || failed=1
      else
        failed=1
      fi
    fi
    mv "$SOURCE_ROLLBACK" "$SOURCE_DIR" || failed=1
  fi

  if [[ -d "$VENV_ROLLBACK" && ! -L "$VENV_ROLLBACK" ]]; then
    if [[ -e "$VENV_DIR" || -L "$VENV_DIR" ]]; then
      rm -rf -- "$VENV_DIR" || failed=1
    fi
    mv "$VENV_ROLLBACK" "$VENV_DIR" || failed=1
  fi

  # Restore the exact previous optional listener unit and stamp, or remove
  # only the unit this upgrade installed when no Manager-owned unit existed.
  if (( failed == 0 )); then
    if (( AGENT_UNIT_WAS_PRESENT == 1 )); then
      [[ -f "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service" \
        && -f "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service.sha256" ]] || failed=1
      if (( failed == 0 )); then
        install -o root -g root -m 0644 \
          "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service" "$AGENT_SERVICE_FILE" || failed=1
        install -o root -g root -m 0644 \
          "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service.sha256" "$AGENT_SERVICE_STAMP" || failed=1
      fi
    elif [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" \
        || -e "$AGENT_SERVICE_STAMP" || -L "$AGENT_SERVICE_STAMP" ]]; then
      staged_unit="$STAGE_ROOT/failed-source/deploy/systemd/waterwall-manager-agent.service"
      if [[ -f "$staged_unit" && -f "$AGENT_SERVICE_FILE" && ! -L "$AGENT_SERVICE_FILE" \
          && -f "$AGENT_SERVICE_STAMP" && ! -L "$AGENT_SERVICE_STAMP" ]] \
        && cmp -s "$staged_unit" "$AGENT_SERVICE_FILE" \
        && [[ "$(sha256sum "$AGENT_SERVICE_FILE" | awk '{print $1}')" == "$(cat "$AGENT_SERVICE_STAMP")" ]]; then
        rm -f -- "$AGENT_SERVICE_FILE" "$AGENT_SERVICE_STAMP" || failed=1
      else
        failed=1
      fi
    fi
    if (( MANAGER_UNIT_WAS_UPDATED == 1 )); then
      if [[ -n "$MANAGER_UNIT_ROLLBACK_FILE" && -f "$MANAGER_UNIT_ROLLBACK_FILE" \
          && ! -L "$MANAGER_UNIT_ROLLBACK_FILE" ]]; then
        install -o root -g root -m 0644 "$MANAGER_UNIT_ROLLBACK_FILE" "$SERVICE_FILE" || failed=1
      else
        failed=1
      fi
    fi
    systemctl daemon-reload || failed=1
  fi

  if (( failed == 0 )) && (( WAS_ACTIVE == 1 )); then
    systemctl start "$SERVICE_NAME" || failed=1
    wait_for_health || failed=1
  fi
  if (( failed == 0 )) && (( AGENT_WAS_ACTIVE == 1 )); then
    systemctl start "$AGENT_SERVICE_NAME" || failed=1
    systemctl is-active --quiet "$AGENT_SERVICE_NAME" || failed=1
  fi

  if (( failed != 0 )); then
    KEEP_STAGE=1
    printf '[WaterWall Manager upgrade] CRITICAL: automatic rollback was incomplete.\n' >&2
    printf '[WaterWall Manager upgrade] Preserve %s and inspect the Manager service before proceeding.\n' "$STAGE_ROOT" >&2
    return 1
  fi

  log "Previous Manager source and Python environment were restored."
  return 0
}

cleanup() {
  local status=$?
  trap - EXIT
  if (( status != 0 )) && (( SWAP_STARTED == 1 )); then
    rollback_upgrade || status=1
  fi
  if [[ -n "$STAGE_ROOT" && -d "$STAGE_ROOT" && "$STAGE_ROOT" == "${INSTALL_ROOT}/.upgrade."* ]] \
    && (( KEEP_STAGE == 0 )); then
    rm -rf -- "$STAGE_ROOT"
  fi
  exit "$status"
}
trap cleanup EXIT

STAGE_ROOT="$(mktemp -d "${INSTALL_ROOT}/.upgrade.XXXXXX")"
STAGE_SOURCE="${STAGE_ROOT}/source"
log "Fetching the latest Manager source from ${REPOSITORY_BRANCH}."
(
  # The staging directory stays private under umask 077; the installed
  # checkout must be traversable by the unprivileged systemd service user.
  umask 022
  git clone --depth 1 --branch "$REPOSITORY_BRANCH" "$REPOSITORY_URL" "$STAGE_SOURCE"
)
if (( PRESERVE_BACKEND_BUILD == 1 )); then
  log "Preserving the generated backend/build directory in the upgraded checkout."
  [[ ! -e "$STAGE_SOURCE/backend/build" && ! -L "$STAGE_SOURCE/backend/build" ]] \
    || die "The staged checkout already contains backend/build; refusing to overwrite it."
  cp -a -- "$SOURCE_DIR/backend/build" "$STAGE_SOURCE/backend/build"
fi
readonly TARGET_COMMIT="$(git -C "$STAGE_SOURCE" rev-parse HEAD)"
if [[ "$TARGET_COMMIT" == "$CURRENT_COMMIT" ]]; then
  log "Manager is already at ${CURRENT_COMMIT}; no upgrade is needed."
  exit 0
fi

# Refresh only an exact Manager-owned unit template. The installed template
# must match either this checkout's known unit or the staged target unit;
# customized or unknown units are preserved by failing closed.
if cmp -s "$SERVICE_FILE" "$STAGE_SOURCE/deploy/systemd/waterwall-manager.service"; then
  MANAGER_UNIT_REFRESH_REQUIRED=0
elif cmp -s "$SERVICE_FILE" "$SOURCE_DIR/deploy/systemd/waterwall-manager.service"; then
  MANAGER_UNIT_REFRESH_REQUIRED=1
elif [[ "$(git hash-object "$SERVICE_FILE")" == "a207b96105cda3190850365bd7dfd790bcda110c" ]]; then
  # Exact released template from before AF_NETLINK was added. This is safe
  # to migrate; arbitrary local/custom unit content remains fail-closed.
  MANAGER_UNIT_REFRESH_REQUIRED=1
else
  die "The installed Manager unit differs from both known Manager templates; refusing to overwrite a custom unit."
fi
MANAGER_UNIT_ROLLBACK_FILE="$STAGE_ROOT/waterwall-manager.service.rollback"
if (( MANAGER_UNIT_REFRESH_REQUIRED == 1 )); then
  cp -a -- "$SERVICE_FILE" "$MANAGER_UNIT_ROLLBACK_FILE"
fi

# Check the optional Agent unit before any live service or installation files
# are changed. Only an absent unit or the exact stamped Manager-owned unit is
# eligible for refresh.
bash "$STAGE_SOURCE/scripts/lib/install-agent-listener-service.sh" --check

if [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" ]]; then
  [[ -f "$AGENT_SERVICE_FILE" && ! -L "$AGENT_SERVICE_FILE" ]] \
    || die "The optional Agent listener unit path is unsafe."
  [[ -f "$AGENT_SERVICE_STAMP" && ! -L "$AGENT_SERVICE_STAMP" ]] \
    || die "The optional Agent listener ownership stamp is missing or unsafe."
  AGENT_UNIT_WAS_PRESENT=1
fi

AGENT_UNIT_ROLLBACK_DIR="$STAGE_ROOT/agent-listener-rollback"
mkdir -p -m 0700 "$AGENT_UNIT_ROLLBACK_DIR"
if (( AGENT_UNIT_WAS_PRESENT == 1 )); then
  cp -a -- "$AGENT_SERVICE_FILE" "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service"
  cp -a -- "$AGENT_SERVICE_STAMP" "$AGENT_UNIT_ROLLBACK_DIR/waterwall-manager-agent.service.sha256"
fi

python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "Python 3.11 or newer is required."
node -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 18 ? 0 : 1)' \
  || die "Node.js 18 or newer is required."
[[ -f "$STAGE_SOURCE/frontend/package.json" ]] || die "The staged frontend package manifest is missing."

log "Building the staged frontend without touching the running installation."
(
  cd "$STAGE_SOURCE/frontend"
  if [[ -f package-lock.json ]]; then
    npm ci --no-audit --no-fund
  else
    npm install --package-lock=false --no-audit --no-fund
  fi
  npm run build
)
[[ -s "$STAGE_SOURCE/frontend/dist/index.html" ]] || die "The staged frontend build did not produce index.html."
chown -R root:root "$STAGE_SOURCE"
chmod -R go-w "$STAGE_SOURCE"
# The frontend is served by the unprivileged Manager account. npm ran under
# the private umask, so explicitly normalize only the static production assets.
chown -R root:root "$STAGE_SOURCE/frontend/dist"
find "$STAGE_SOURCE/frontend/dist" -type d -exec chmod 0755 {} +
find "$STAGE_SOURCE/frontend/dist" -type f -exec chmod 0644 {} +

readonly TARGET_COMMIT_SHORT="${TARGET_COMMIT:0:12}"
readonly CURRENT_COMMIT_SHORT="${CURRENT_COMMIT:0:12}"
readonly BACKUP_NAME="pre-upgrade-${CURRENT_COMMIT_SHORT}-to-${TARGET_COMMIT_SHORT}-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
readonly BACKUP_FILE="${BACKUP_ROOT}/${BACKUP_NAME}"

if [[ ! -e "$BACKUP_ROOT" ]]; then
  install -d -o root -g root -m 0700 "$BACKUP_ROOT"
fi
[[ -d "$BACKUP_ROOT" && ! -L "$BACKUP_ROOT" ]] || die "The backup directory is not a real directory."
[[ "$(stat -c '%u' "$BACKUP_ROOT")" == "0" && "$(stat -c '%a' "$BACKUP_ROOT")" == "700" ]] \
  || die "The backup directory must be root-owned with mode 0700."
[[ ! -e "$BACKUP_FILE" && ! -L "$BACKUP_FILE" ]] || die "The pre-upgrade backup path already exists."

log "Creating and verifying the mandatory Manager-only backup."
# Use the staged backup implementation before replacing the installed source/venv.
# The existing virtualenv supplies dependencies only; PYTHONPATH forces imports
# to resolve from the exact source revision being upgraded to.
run_staged_backup_cli() {
  PYTHONPATH="$STAGE_SOURCE/backend" "$VENV_DIR/bin/python" -m waterwall_manager.backup_cli "$@"
}
run_staged_backup_cli create \
  --output "$BACKUP_FILE" --state-dir "$STATE_DIR" --env-file "$ENV_FILE"
run_staged_backup_cli verify "$BACKUP_FILE"

if systemctl is-active --quiet "$SERVICE_NAME"; then
  WAS_ACTIVE=1
fi
if systemctl is-active --quiet "$AGENT_SERVICE_NAME"; then
  AGENT_WAS_ACTIVE=1
fi

[[ ! -e "$SOURCE_ROLLBACK" && ! -L "$SOURCE_ROLLBACK" ]] || die "A previous source rollback directory exists."
[[ ! -e "$VENV_ROLLBACK" && ! -L "$VENV_ROLLBACK" ]] || die "A previous venv rollback directory exists."

if (( AGENT_WAS_ACTIVE == 1 )); then
  log "Stopping only the previously active ${AGENT_SERVICE_NAME}."
  if ! systemctl stop "$AGENT_SERVICE_NAME"; then
    systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    die "Could not stop ${AGENT_SERVICE_NAME}; no installation files were replaced."
  fi
fi
if (( WAS_ACTIVE == 1 )); then
  log "Stopping only ${SERVICE_NAME}."
  if ! systemctl stop "$SERVICE_NAME"; then
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if (( AGENT_WAS_ACTIVE == 1 )); then
      systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    die "Could not stop ${SERVICE_NAME}; no installation files were replaced."
  fi
fi

SWAP_STARTED=1
mv "$SOURCE_DIR" "$SOURCE_ROLLBACK"
mv "$STAGE_SOURCE" "$SOURCE_DIR"
mv "$VENV_DIR" "$VENV_ROLLBACK"

log "Installing the new backend dependencies into a fresh Manager virtual environment."
(
  # Keep the outer maintenance process private, but make the root-owned
  # runtime readable/traversable by the unprivileged systemd service account.
  umask 022
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --no-cache-dir "$SOURCE_DIR/backend"
)
[[ -x "$VENV_DIR/bin/python" ]] || die "The upgraded Manager Python environment is incomplete."
[[ -s "$SOURCE_DIR/frontend/dist/index.html" ]] || die "The upgraded frontend build is missing."
runuser -u waterwall-manager -- test -x "$SOURCE_DIR/backend" \
  || die "The upgraded backend directory is not accessible to the Manager service account."
runuser -u waterwall-manager -- test -r "$SOURCE_DIR/frontend/dist/index.html" \
  || die "The upgraded frontend assets are not readable by the Manager service account."
runuser -u waterwall-manager -- "$VENV_DIR/bin/python" -c 'import waterwall_manager.server' \
  || die "The upgraded Python environment is not usable by the Manager service account."

if (( MANAGER_UNIT_REFRESH_REQUIRED == 1 )); then
  log "Refreshing the exact Manager-owned systemd unit template."
  # Set the rollback flag before installation so even a partial write is restored.
  MANAGER_UNIT_WAS_UPDATED=1
  install -o root -g root -m 0644 \
    "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"
  systemctl daemon-reload
fi

if (( WAS_ACTIVE == 1 )); then
  log "Starting the upgraded Manager and checking its local health endpoint."
  systemctl start "$SERVICE_NAME"
  wait_for_health || die "The upgraded Manager did not become healthy."
else
  log "The Manager was inactive before the upgrade and remains inactive."
fi

log "Refreshing the root-owned, restricted Core lifecycle helper."
bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"

# Refresh the optional Agent unit without enabling it or opening a port.
bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"

# Install Core only when this Manager has no valid Core ownership record.
# Existing Core versions/services and all unmanaged WaterWall resources remain untouched.
# shellcheck source=lib/ensure-core.sh
source "$SOURCE_DIR/scripts/lib/ensure-core.sh"
wm_ensure_manager_owned_core "/usr/local/libexec/waterwall-manager-core" "WaterWall Manager upgrade" || true

# Restore only the Agent listener's prior active state. A previously inactive
# (or disabled) listener remains inactive (or disabled).
if (( AGENT_WAS_ACTIVE == 1 )); then
  log "Restoring the previously active optional Agent listener."
  systemctl start "$AGENT_SERVICE_NAME"
  systemctl is-active --quiet "$AGENT_SERVICE_NAME" \
    || die "The previously active Agent listener did not become active."
fi

SWAP_STARTED=0
log "Upgrade succeeded: ${CURRENT_COMMIT} -> ${TARGET_COMMIT}."
log "Verified pre-upgrade backup: ${BACKUP_FILE}"
log "The panel's manager.env, state, HTTP-only access model, and firewall rules were not changed."
log "An existing Manager-owned Core version/service and all unmanaged WaterWall resources were left unchanged."

# Keep the verified state archive; remove only the rollback source and venv.
rm -rf -- "$SOURCE_ROLLBACK" "$VENV_ROLLBACK" || \
  log "WARNING: upgrade succeeded, but an old rollback directory needs manual cleanup."
