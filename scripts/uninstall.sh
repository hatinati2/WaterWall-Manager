#!/usr/bin/env bash
# Remove only WaterWall Manager. The default operation is a read-only dry run.

set -Eeuo pipefail
set +x
umask 077

readonly INSTALL_ROOT="/opt/waterwall-manager"
readonly SOURCE_DIR="$INSTALL_ROOT/source"
readonly VENV_DIR="$INSTALL_ROOT/venv"
readonly ENV_DIR="/etc/waterwall-manager"
readonly ENV_FILE="$ENV_DIR/manager.env"
readonly CORE_HELPER="/usr/local/libexec/waterwall-manager-core"
readonly CORE_HELPER_STAMP="/usr/local/libexec/waterwall-manager-core.sha256"
readonly CORE_SUDOERS="/etc/sudoers.d/waterwall-manager-core"
readonly CORE_SUDOERS_RULE="waterwall-manager ALL=(root) NOPASSWD: /usr/local/libexec/waterwall-manager-core *"
readonly CORE_BRIDGE="/usr/local/libexec/waterwall-manager-core-bridge"
readonly CORE_BRIDGE_STAMP="/usr/local/libexec/waterwall-manager-core-bridge.sha256"
readonly CORE_HELPER_SOCKET_NAME="waterwall-manager-core-helper.socket"
readonly CORE_HELPER_SOCKET_UNIT="/etc/systemd/system/waterwall-manager-core-helper.socket"
readonly CORE_HELPER_SERVICE_UNIT="/etc/systemd/system/waterwall-manager-core-helper@.service"
readonly CORE_HELPER_SOCKET_STAMP="/usr/local/libexec/waterwall-manager-core-helper.socket.sha256"
readonly CORE_HELPER_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-core-helper@.service.sha256"
CORE_HELPER_SOCKET_WAS_ENABLED=0
CORE_HELPER_SOCKET_WAS_ACTIVE=0
readonly CORE_RUNTIME_ROOT="/var/lib/waterwall-manager-core"
readonly CORE_RUNTIME_MARKER="$CORE_RUNTIME_ROOT/ownership.json"
readonly CORE_RUNTIME_UNIT="/etc/systemd/system/waterwall-manager-core.service"
readonly CORE_INSTALL_ROOT="/opt/waterwall-manager-core"
readonly CORE_CONFIG_ROOT="/etc/waterwall-manager-core"
readonly CORE_LOG_ROOT="/var/log/waterwall-manager-core"
CORE_RUNTIME_PRESENT=0
if [[ -e "$CORE_RUNTIME_ROOT" || -L "$CORE_RUNTIME_ROOT" || -e "$CORE_RUNTIME_UNIT" || -L "$CORE_RUNTIME_UNIT" \
   || -e "$CORE_INSTALL_ROOT" || -L "$CORE_INSTALL_ROOT" || -e "$CORE_CONFIG_ROOT" || -L "$CORE_CONFIG_ROOT" \
   || -e "$CORE_LOG_ROOT" || -L "$CORE_LOG_ROOT" ]]; then
  CORE_RUNTIME_PRESENT=1
fi
readonly STATE_DIR="/var/lib/waterwall-manager"
readonly BACKUP_STATE_DIR="/var/lib/waterwall-manager-backups"
BACKUP_STATE_PRESENT=0
readonly SERVICE_NAME="waterwall-manager.service"
readonly SERVICE_FILE="/etc/systemd/system/$SERVICE_NAME"
readonly AGENT_SERVICE_NAME="waterwall-manager-agent.service"
readonly AGENT_SERVICE_FILE="/etc/systemd/system/$AGENT_SERVICE_NAME"
readonly AGENT_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-agent.service.sha256"
AGENT_SERVICE_PRESENT=0
AGENT_SERVICE_WAS_ENABLED=0
AGENT_SERVICE_WAS_ACTIVE=0
readonly BACKUP_ROOT="/var/backups/waterwall-manager"
readonly REPOSITORY_URL="https://github.com/hatinati2/WaterWall-Manager.git"

log() { printf '[WaterWall Manager uninstall] %s\n' "$*"; }
die() { printf '[WaterWall Manager uninstall] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Safely remove the WaterWall Manager application. Default operation is a read-only dry run.

Interactive menu (terminal only):
  sudo bash scripts/uninstall.sh --interactive

The interactive menu offers full removal with backup (recommended), full
removal without backup, panel-only removal preserving Manager data/Core, or
cancel. The default Enter choice is full removal with backup.

Dry run:
  sudo bash scripts/uninstall.sh
  sudo bash scripts/uninstall.sh --dry-run --remove-all

Recover an interrupted install that never registered waterwall-manager.service:
  sudo bash scripts/uninstall.sh --dry-run --recover-partial-install
  sudo bash scripts/uninstall.sh --apply --recover-partial-install --remove-state \
    --confirm-manager-only --confirm-remove-state

Remove the application and service, preserving Manager state and account:
  sudo bash scripts/uninstall.sh --apply --keep-state --confirm-manager-only

Remove all active Manager data and the Core runtime whose Manager ownership verifies:
  sudo bash scripts/uninstall.sh --apply --remove-all --confirm-manager-only --confirm-remove-all

The private panel backup store at /var/lib/waterwall-manager-backups is removed
by --remove-state and --remove-all, and preserved by --keep-state.

To skip creating new archives on a disposable test host, full removal also
supports this explicit opt-out:
  --no-backup --confirm-no-backup

This skips both the Manager-state archive and the Manager-owned Core archive.
Any archives that already exist are left untouched. There is no post-removal
recovery archive; use only when that is intentional.

To permanently delete existing Manager backup archives too, add:
  --purge-backups --confirm-purge-backups

The default remains to create verified private archives. Archives are NOT
encrypted and may contain configs, credentials and private keys.

Removal disables only waterwall-manager.service, the optional stamped
waterwall-manager-agent.service, and the Manager-owned local Core helper socket.
The Agent listener unit is removed while its private state is retained in
--keep-state mode. Full removal also removes waterwall-manager-core.service
and its dedicated binary/config/state/log paths after ownership verification.
Unmanaged WaterWall services, binaries, configs, listeners and tunnels are never
adopted or modified. Shared OS packages, UFW/cloud firewall rules, and unrelated
systemd units are intentionally left untouched.
EOF
}

APPLY=0
MODE=""
MODE_SELECTED=0
CONFIRM_MANAGER=0
CONFIRM_REMOVE_STATE=0
CONFIRM_REMOVE_ALL=0
PURGE_BACKUPS=0
CONFIRM_PURGE_BACKUPS=0
NO_BACKUP=0
CONFIRM_NO_BACKUP=0
INTERACTIVE=0
DRY_RUN_REQUESTED=0
RECOVER_PARTIAL_INSTALL=0
STATE_DIR_MODE_CHANGED=0
STATE_DIR_ORIGINAL_MODE=""
declare -a STATE_HOME_SKELETON_FILES_CHANGED=()
PARTIAL_INSTALL=0

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --dry-run) [[ "$APPLY" -eq 0 ]] || die "--dry-run cannot be combined with --apply."; DRY_RUN_REQUESTED=1 ;;
    --apply) [[ "$APPLY" -eq 0 && "$DRY_RUN_REQUESTED" -eq 0 ]] || die "--apply cannot be combined with --dry-run."; APPLY=1 ;;
    --keep-state)
      [[ -z "$MODE" ]] || die "Choose only one state-retention mode."
      MODE="keep"
      MODE_SELECTED=1
      ;;
    --remove-state)
      [[ -z "$MODE" ]] || die "Choose only one state-retention mode."
      MODE="remove"
      MODE_SELECTED=1
      ;;
    --remove-all)
      [[ -z "$MODE" ]] || die "Choose only one removal mode."
      MODE="full"
      MODE_SELECTED=1
      ;;
    --recover-partial-install) RECOVER_PARTIAL_INSTALL=1 ;;
    --confirm-manager-only) CONFIRM_MANAGER=1 ;;
    --confirm-remove-state) CONFIRM_REMOVE_STATE=1 ;;
    --confirm-remove-all) CONFIRM_REMOVE_ALL=1 ;;
    --purge-backups) PURGE_BACKUPS=1 ;;
    --confirm-purge-backups) CONFIRM_PURGE_BACKUPS=1 ;;
    --no-backup) NO_BACKUP=1 ;;
    --confirm-no-backup) CONFIRM_NO_BACKUP=1 ;;
    --interactive) INTERACTIVE=1 ;;
    *) die "Unexpected argument: $1" ;;
  esac
  shift
done

if (( INTERACTIVE == 1 )); then
  if (( APPLY != 0 || MODE_SELECTED != 0 || CONFIRM_MANAGER != 0
        || CONFIRM_REMOVE_STATE != 0 || CONFIRM_REMOVE_ALL != 0
        || PURGE_BACKUPS != 0 || CONFIRM_PURGE_BACKUPS != 0
        || NO_BACKUP != 0 || CONFIRM_NO_BACKUP != 0
        || DRY_RUN_REQUESTED != 0 || RECOVER_PARTIAL_INSTALL != 0 )); then
    die "--interactive cannot be combined with explicit uninstall mode/confirmation flags."
  fi
  [[ "$(id -u)" -eq 0 ]] || die "Run the interactive uninstall as root (for example, with sudo)."
  [[ -t 0 && -t 1 ]] || die "--interactive requires an interactive terminal; use the documented explicit flags for automation."

  printf '\nWaterWall Manager uninstall\n'
  printf '%s\n' "Choose what to remove:"
  printf '%s\n' "  1) Full uninstall + verified backup (recommended) / حذف کامل همراه با پشتیبان"
  printf '%s\n' "  2) Full uninstall without a new backup / حذف کامل بدون پشتیبان"
  printf '%s\n' "  3) Remove panel only; keep Manager data and Core / حذف پنل و حفظ اطلاعات و Core"
  printf '%s\n' "  4) Cancel / انصراف"
  read -r -p "Choice [1]: " interactive_choice || die "Could not read the uninstall choice."
  interactive_choice="${interactive_choice:-1}"
  case "$interactive_choice" in
    1)
      MODE="full"
      MODE_SELECTED=1
      APPLY=1
      CONFIRM_MANAGER=1
      CONFIRM_REMOVE_ALL=1
      printf '%s\n' "Full uninstall removes Manager data, Agent identity and only a Core runtime whose Manager ownership verifies."
      printf '%s\n' "Any running tunnels in that Manager-owned Core will stop. The verified archives are not encrypted and may contain private keys/configs."
      read -r -p "Type DELETE to confirm full removal with backup: " interactive_confirm || die "Could not read the confirmation."
      [[ "$interactive_confirm" == "DELETE" ]] || die "Confirmation did not match; nothing was removed."
      ;;
    2)
      MODE="full"
      MODE_SELECTED=1
      APPLY=1
      CONFIRM_MANAGER=1
      CONFIRM_REMOVE_ALL=1
      NO_BACKUP=1
      CONFIRM_NO_BACKUP=1
      printf '%s\n' "Full uninstall permanently removes Manager data and the verified Manager-owned Core runtime."
      printf '%s\n' "Any running tunnels in that Manager-owned Core will stop."
      printf '%s\n' "No new recovery archive will be created. Any pre-existing archives are left untouched."
      read -r -p "Type DELETE WITHOUT BACKUP to confirm: " interactive_confirm || die "Could not read the confirmation."
      [[ "$interactive_confirm" == "DELETE WITHOUT BACKUP" ]] || die "Confirmation did not match; nothing was removed."
      ;;
    3)
      MODE="keep"
      MODE_SELECTED=1
      APPLY=1
      CONFIRM_MANAGER=1
      printf '%s\n' "Only the Manager panel application and its service are removed."
      printf '%s\n' "Manager settings/state, account, Agent identity, backups and any Manager-owned Core runtime are preserved."
      read -r -p "Type REMOVE PANEL to confirm: " interactive_confirm || die "Could not read the confirmation."
      [[ "$interactive_confirm" == "REMOVE PANEL" ]] || die "Confirmation did not match; nothing was removed."
      ;;
    4)
      log "Uninstall cancelled. No files or services were changed."
      exit 0
      ;;
    *)
      die "Invalid choice; nothing was removed. Run --interactive and choose 1, 2, 3 or 4."
      ;;
  esac
fi
if (( RECOVER_PARTIAL_INSTALL == 1 )) && [[ "$MODE" == "full" ]]; then
  die "--recover-partial-install handles the panel only; it never removes a Core runtime."
fi

if (( APPLY == 1 )); then
  (( MODE_SELECTED == 1 )) || die "Applying uninstall requires an explicit --keep-state, --remove-state or --remove-all mode."
  (( CONFIRM_MANAGER == 1 )) || die "Applying uninstall requires --confirm-manager-only."
  if [[ "$MODE" == "remove" ]]; then
    (( CONFIRM_REMOVE_STATE == 1 )) || die "Removing state requires --confirm-remove-state."
    (( CONFIRM_REMOVE_ALL == 0 )) || die "--confirm-remove-all is valid only with --remove-all."
  elif [[ "$MODE" == "full" ]]; then
    (( CONFIRM_REMOVE_ALL == 1 )) || die "Full removal requires --confirm-remove-all."
    (( CONFIRM_REMOVE_STATE == 0 )) || die "--confirm-remove-state is not used with --remove-all."
  elif (( CONFIRM_REMOVE_STATE == 1 || CONFIRM_REMOVE_ALL == 1 )); then
    die "The removal confirmation does not match the selected mode."
  fi
  if (( PURGE_BACKUPS == 1 )); then
    [[ "$MODE" == "full" ]] || die "--purge-backups is valid only with --remove-all."
    (( CONFIRM_PURGE_BACKUPS == 1 )) || die "Purging backups requires --confirm-purge-backups."
  elif (( CONFIRM_PURGE_BACKUPS == 1 )); then
    die "--confirm-purge-backups requires --purge-backups."
  fi
  if (( NO_BACKUP == 1 )); then
    [[ "$MODE" == "full" ]] || die "--no-backup is valid only with --remove-all."
    (( CONFIRM_NO_BACKUP == 1 )) || die "Skipping uninstall backups requires --confirm-no-backup."
    (( PURGE_BACKUPS == 0 && CONFIRM_PURGE_BACKUPS == 0 )) || die "--no-backup cannot be combined with backup purge."
  elif (( CONFIRM_NO_BACKUP == 1 )); then
    die "--confirm-no-backup requires --no-backup."
  fi
else
  (( CONFIRM_MANAGER == 0 && CONFIRM_REMOVE_STATE == 0 && CONFIRM_REMOVE_ALL == 0 && PURGE_BACKUPS == 0 && CONFIRM_PURGE_BACKUPS == 0 && NO_BACKUP == 0 && CONFIRM_NO_BACKUP == 0 )) \
    || die "Confirmation and backup-control flags are valid only with --apply."
fi
[[ "$(id -u)" -eq 0 ]] || die "Run this command as root."
for name in systemctl git stat getent id flock cp mv rm install grep sed userdel groupdel awk cmp sha256sum tar; do
  command -v "$name" >/dev/null 2>&1 || die "$name is required."
done

for parent in /opt /etc /var /var/lib /var/backups /run /run/lock; do
  [[ -d "$parent" && ! -L "$parent" ]] || die "Expected system directory $parent is missing or is a symlink."
  [[ "$(stat -c '%u' "$parent")" == "0" ]] || die "Expected system directory $parent is not root-owned."
done

[[ -d "$INSTALL_ROOT" && ! -L "$INSTALL_ROOT" ]] || die "The Manager install root is missing or is a symlink."
[[ -d "$SOURCE_DIR" && ! -L "$SOURCE_DIR" ]] || die "The Manager source directory is missing or is a symlink."
[[ -d "$VENV_DIR" && ! -L "$VENV_DIR" ]] || die "The Manager Python environment is missing or is a symlink."
[[ -x "$VENV_DIR/bin/python" && -x "$VENV_DIR/bin/waterwall-manager-backup" ]] \
  || die "The installed Manager Python environment or backup command is unavailable."
[[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]] || die "The Manager settings directory is missing or is a symlink."
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "The Manager environment file is missing or is a symlink."
[[ -d "$STATE_DIR" && ! -L "$STATE_DIR" ]] || die "The Manager state directory is missing or is a symlink."
[[ ! -e "$SERVICE_FILE.d" && ! -L "$SERVICE_FILE.d" ]] \
  || die "Manager systemd drop-ins exist; review them manually before uninstall."
if [[ -e "$SERVICE_FILE" || -L "$SERVICE_FILE" ]]; then
  (( RECOVER_PARTIAL_INSTALL == 0 )) \
    || die "The Manager service unit exists; use the standard uninstall mode without --recover-partial-install."
  [[ -f "$SERVICE_FILE" && ! -L "$SERVICE_FILE" ]] || die "The installed Manager systemd unit is missing or is a symlink."
  fragment_path="$(systemctl show -p FragmentPath --value "$SERVICE_NAME" 2>/dev/null)" \
    || die "Cannot determine the loaded Manager systemd unit path."
  [[ "$fragment_path" == "$SERVICE_FILE" ]] || die "systemd resolves the Manager service from an unexpected unit path."
  dropin_paths="$(systemctl show -p DropInPaths --value "$SERVICE_NAME" 2>/dev/null)" \
    || die "Cannot determine Manager systemd drop-in paths."
  [[ -z "$dropin_paths" ]] || die "Manager systemd drop-ins exist; review them manually before uninstall."
else
  (( RECOVER_PARTIAL_INSTALL == 1 )) \
    || die "The Manager service unit is absent. Use --recover-partial-install to inspect and remove an interrupted installation."
  PARTIAL_INSTALL=1
  if fragment_path="$(systemctl show -p FragmentPath --value "$SERVICE_NAME" 2>/dev/null)"; then
    [[ -z "$fragment_path" ]] \
      || die "A Manager service resolves from $fragment_path; refusing partial-install recovery."
  fi
fi

for path in "$INSTALL_ROOT" "$SOURCE_DIR" "$VENV_DIR"; do
  [[ "$(stat -c '%u' "$path")" == "0" ]] || die "$path is not owned by root."
done
if (( PARTIAL_INSTALL == 0 )); then
  [[ "$(stat -c '%u:%a' "$SERVICE_FILE")" == "0:644" ]] || die "Unexpected systemd unit ownership or mode."

  # Refuse to remove a service unit unless it matches the standard Manager contract.
  grep -Fqx "User=waterwall-manager" "$SERVICE_FILE" || die "Unexpected systemd User setting."
  grep -Fqx "Group=waterwall-manager" "$SERVICE_FILE" || die "Unexpected systemd Group setting."
  grep -Fqx "WorkingDirectory=$SOURCE_DIR/backend" "$SERVICE_FILE" || die "Unexpected systemd WorkingDirectory."
  grep -Fqx "EnvironmentFile=$ENV_FILE" "$SERVICE_FILE" || die "Unexpected systemd EnvironmentFile."
  grep -Fqx "Environment=WATERWALL_MANAGER_FRONTEND_DIR=$SOURCE_DIR/frontend/dist" "$SERVICE_FILE" \
    || die "Unexpected systemd frontend path."
  grep -Fqx "Environment=WATERWALL_MANAGER_STATE_DIR=$STATE_DIR" "$SERVICE_FILE" \
    || die "Unexpected systemd state path."
  grep -Fqx "ExecStart=$VENV_DIR/bin/python -m waterwall_manager.server" "$SERVICE_FILE" \
    || die "Unexpected systemd ExecStart."
fi
source_state_directories="$(grep -E '^StateDirectory=' "$SOURCE_DIR/deploy/systemd/waterwall-manager.service")" \
  || die "The Manager source unit has no StateDirectory setting."
[[ "$source_state_directories" == "StateDirectory=waterwall-manager waterwall-manager-backups" ]] \
  || die "The checked-out Manager unit has an unexpected StateDirectory setting."
if (( PARTIAL_INSTALL == 0 )); then
  actual_state_directories="$(grep -E '^StateDirectory=' "$SERVICE_FILE")" \
    || die "Unexpected systemd StateDirectory."
  # Accept the two released Manager layouts: the earlier unit created only the
  # Manager state directory; newer releases also declare the backup directory.
  case "$actual_state_directories" in
    "StateDirectory=waterwall-manager"|"StateDirectory=waterwall-manager waterwall-manager-backups") ;;
    *) die "Unexpected systemd StateDirectory." ;;
  esac
fi

wm_user_record="$(getent passwd waterwall-manager)" || die "The Manager service account is missing."
IFS=: read -r wm_user _ wm_uid wm_gid _ wm_home wm_shell <<<"$wm_user_record"
[[ "$wm_user" == "waterwall-manager" && "$wm_home" == "$STATE_DIR" && "$wm_shell" == "/usr/sbin/nologin" ]] \
  || die "The waterwall-manager account has unexpected identity settings."
[[ "$wm_uid" =~ ^[0-9]+$ && "$wm_gid" =~ ^[0-9]+$ && "$wm_uid" -gt 0 && "$wm_uid" -lt 1000 ]] \
  || die "The waterwall-manager account is not a standard system account."

wm_group_record="$(getent group waterwall-manager)" || die "The Manager service group is missing."
IFS=: read -r wm_group _ wm_group_gid wm_group_members <<<"$wm_group_record"
[[ "$wm_group" == "waterwall-manager" && "$wm_group_gid" == "$wm_gid" ]] \
  || die "The Manager account does not use its dedicated primary group."
[[ -z "$wm_group_members" ]] || die "The Manager group has supplementary members; refusing to alter it."
[[ "$(id -G waterwall-manager)" == "$wm_gid" ]] || die "The Manager account belongs to unexpected supplementary groups."
state_dir_identity="$(stat -c '%u:%g:%a' "$STATE_DIR")"
if (( PARTIAL_INSTALL == 1 )); then
  # useradd --create-home may create the dedicated home with the host's
  # HOME_MODE default (commonly 0750). Accept that one default only during
  # partial recovery, after proving the primary group has no other members.
  [[ "$state_dir_identity" == "$wm_uid:$wm_gid:700" || "$state_dir_identity" == "$wm_uid:$wm_gid:750" ]] \
    || die "The partial Manager state directory ownership or permissions are unexpected."
else
  [[ "$state_dir_identity" == "$wm_uid:$wm_gid:700" ]] \
    || die "The Manager state directory ownership or permissions are unexpected."
fi

# This separate systemd StateDirectory holds user-created panel backups.
# It is removed only after validating the dedicated owner, private modes and
# every entry. Unknown files or symlinks stop the uninstall without deletion.
if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
  if [[ -e "$BACKUP_STATE_DIR" || -L "$BACKUP_STATE_DIR" ]]; then
    [[ -d "$BACKUP_STATE_DIR" && ! -L "$BACKUP_STATE_DIR" ]] \
      || die "The Manager private backup-store path is not a real directory; nothing was removed."
    [[ "$(stat -c '%u:%g:%a' "$BACKUP_STATE_DIR")" == "$wm_uid:$wm_gid:700" ]] \
      || die "The Manager private backup-store ownership or permissions are unexpected."
    shopt -s nullglob dotglob
    for archive in "$BACKUP_STATE_DIR"/*; do
      [[ -f "$archive" && ! -L "$archive" ]] \
        || die "The Manager private backup store contains an unexpected entry; nothing was removed."
      archive_name="$(basename "$archive")"
      [[ "$archive_name" =~ ^manager-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\.tar\.gz$ ]] \
        || die "The Manager private backup store contains an unrecognized file; nothing was removed."
      [[ "$(stat -c '%u:%g:%a:%h' "$archive")" == "$wm_uid:$wm_gid:600:1" && -s "$archive" ]] \
        || die "A Manager private backup has unexpected ownership, permissions or link count; nothing was removed."
    done
    shopt -u nullglob dotglob
    BACKUP_STATE_PRESENT=1
  fi
fi

env_dir_identity="$(stat -c '%u:%g:%a' "$ENV_DIR")"
if (( PARTIAL_INSTALL == 1 )); then
  [[ "$env_dir_identity" == "0:0:700" || "$env_dir_identity" == "0:$wm_gid:750" ]] \
    || die "The partial Manager settings directory ownership or permissions are unexpected."
else
  [[ "$env_dir_identity" == "0:$wm_gid:750" ]] \
    || die "The Manager settings directory ownership or permissions are unexpected."
fi
env_file_identity="$(stat -c '%u:%g' "$ENV_FILE")"
if (( PARTIAL_INSTALL == 1 )); then
  [[ "$env_file_identity" == "0:0" || "$env_file_identity" == "0:$wm_gid" ]] \
    || die "The partial Manager environment file ownership is unexpected."
else
  [[ "$env_file_identity" == "0:$wm_gid" ]] \
    || die "The Manager environment file ownership is unexpected."
fi
env_mode="$(stat -c '%a' "$ENV_FILE")"
if (( PARTIAL_INSTALL == 1 )); then
  [[ "$env_mode" == "600" || "$env_mode" == "640" ]] \
    || die "The partial Manager environment file mode is unexpected."
else
  [[ "$env_mode" == "640" ]] || die "The Manager environment file mode is unexpected."
fi

# Validate only the helper integration installed by this Manager. Full removal
# additionally requires its ownership-verified Core uninstall operation.
if [[ -e "$CORE_HELPER" || -L "$CORE_HELPER" ]]; then
  [[ -f "$CORE_HELPER" && ! -L "$CORE_HELPER" && -x "$CORE_HELPER" ]] || die "The restricted Core helper path is unexpected."
  [[ -f "$CORE_HELPER_STAMP" && ! -L "$CORE_HELPER_STAMP" ]] || die "The Core helper ownership stamp is missing."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER")" == "0:750" ]] || die "The Core helper ownership or mode is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_STAMP")" == "0:644" ]] || die "The Core helper stamp ownership or mode is unexpected."
  helper_hash="$(sha256sum "$CORE_HELPER" | awk '{print $1}')"
  IFS= read -r stamp_hash < "$CORE_HELPER_STAMP"
  [[ "$helper_hash" == "$stamp_hash" ]] || die "The Core helper differs from its ownership stamp."
elif [[ -e "$CORE_HELPER_STAMP" || -L "$CORE_HELPER_STAMP" ]]; then
  [[ -f "$CORE_HELPER_STAMP" && ! -L "$CORE_HELPER_STAMP" ]] || die "The Core helper stamp path is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_STAMP")" == "0:644" ]] || die "The Core helper stamp ownership or mode is unexpected."
fi

if [[ -e "$CORE_BRIDGE" || -L "$CORE_BRIDGE" || -e "$CORE_BRIDGE_STAMP" || -L "$CORE_BRIDGE_STAMP" ]]; then
  [[ -f "$CORE_BRIDGE" && ! -L "$CORE_BRIDGE" && -x "$CORE_BRIDGE" ]] || die "The Core helper bridge path is unexpected."
  [[ -f "$CORE_BRIDGE_STAMP" && ! -L "$CORE_BRIDGE_STAMP" ]] || die "The Core helper bridge ownership stamp is missing."
  [[ "$(stat -c '%u:%a' "$CORE_BRIDGE")" == "0:750" ]] || die "The Core helper bridge ownership or mode is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_BRIDGE_STAMP")" == "0:644" ]] || die "The Core helper bridge stamp ownership or mode is unexpected."
  bridge_hash="$(sha256sum "$CORE_BRIDGE" | awk '{print $1}')"
  IFS= read -r bridge_stamp_hash < "$CORE_BRIDGE_STAMP"
  [[ "$bridge_hash" == "$bridge_stamp_hash" ]] || die "The Core helper bridge differs from its ownership stamp."
fi

if [[ -e "$CORE_HELPER_SOCKET_UNIT" || -L "$CORE_HELPER_SOCKET_UNIT" ]]; then
  [[ -f "$CORE_HELPER_SOCKET_UNIT" && ! -L "$CORE_HELPER_SOCKET_UNIT" ]] || die "The Core helper socket unit path is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_SOCKET_UNIT")" == "0:644" ]] || die "The Core helper socket unit ownership or mode is unexpected."
  [[ -f "$CORE_HELPER_SOCKET_STAMP" && ! -L "$CORE_HELPER_SOCKET_STAMP" ]] || die "The Core helper socket unit stamp is missing or unsafe."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_SOCKET_STAMP")" == "0:644" ]] || die "The Core helper socket unit stamp ownership or mode is unexpected."
  socket_unit_hash="$(sha256sum "$CORE_HELPER_SOCKET_UNIT" | awk '{print $1}')"
  IFS= read -r socket_unit_stamp < "$CORE_HELPER_SOCKET_STAMP"
  [[ "$socket_unit_hash" == "$socket_unit_stamp" ]] || die "The Core helper socket unit differs from its ownership stamp."
  cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper.socket" "$CORE_HELPER_SOCKET_UNIT" \
    || die "The Core helper socket unit differs from its current Manager-owned template."
  systemctl is-enabled --quiet "$CORE_HELPER_SOCKET_NAME" && CORE_HELPER_SOCKET_WAS_ENABLED=1 || true
  systemctl is-active --quiet "$CORE_HELPER_SOCKET_NAME" && CORE_HELPER_SOCKET_WAS_ACTIVE=1 || true
elif [[ -e "$CORE_HELPER_SOCKET_STAMP" || -L "$CORE_HELPER_SOCKET_STAMP" ]]; then
  die "A Core helper socket unit stamp exists without its unit."
fi
if [[ -e "$CORE_HELPER_SERVICE_UNIT" || -L "$CORE_HELPER_SERVICE_UNIT" ]]; then
  [[ -f "$CORE_HELPER_SERVICE_UNIT" && ! -L "$CORE_HELPER_SERVICE_UNIT" ]] || die "The Core helper service template path is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_SERVICE_UNIT")" == "0:644" ]] || die "The Core helper service template ownership or mode is unexpected."
  [[ -f "$CORE_HELPER_SERVICE_STAMP" && ! -L "$CORE_HELPER_SERVICE_STAMP" ]] || die "The Core helper service unit stamp is missing or unsafe."
  [[ "$(stat -c '%u:%a' "$CORE_HELPER_SERVICE_STAMP")" == "0:644" ]] || die "The Core helper service unit stamp ownership or mode is unexpected."
  service_unit_hash="$(sha256sum "$CORE_HELPER_SERVICE_UNIT" | awk '{print $1}')"
  IFS= read -r service_unit_stamp < "$CORE_HELPER_SERVICE_STAMP"
  [[ "$service_unit_hash" == "$service_unit_stamp" ]] || die "The Core helper service unit differs from its ownership stamp."
  cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-core-helper@.service" "$CORE_HELPER_SERVICE_UNIT" \
    || die "The Core helper service template differs from its current Manager-owned source."
elif [[ -e "$CORE_HELPER_SERVICE_STAMP" || -L "$CORE_HELPER_SERVICE_STAMP" ]]; then
  die "A Core helper service unit stamp exists without its unit."
fi

# The optional Agent listener is removable only when its installed unit and
# ownership stamp prove the exact Manager-owned template. Any drop-in or drift
# is preserved and blocks uninstall rather than guessing.
if [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" \
    || -e "$AGENT_SERVICE_STAMP" || -L "$AGENT_SERVICE_STAMP" \
    || -e "$AGENT_SERVICE_FILE.d" || -L "$AGENT_SERVICE_FILE.d" ]]; then
  for parent in /usr /usr/local /usr/local/libexec /etc/systemd /etc/systemd/system; do
    [[ -d "$parent" && ! -L "$parent" ]] \
      || die "Agent listener parent directory $parent is missing or unsafe."
    [[ "$(stat -c '%u' "$parent")" == "0" ]] \
      || die "Agent listener parent directory $parent is not root-owned."
    parent_mode="$(stat -c '%a' "$parent")"
    (( (8#$parent_mode & 022) == 0 )) \
      || die "Agent listener parent directory $parent is writable by a non-root account."
  done
  [[ -f "$AGENT_SERVICE_FILE" && ! -L "$AGENT_SERVICE_FILE" ]] \
    || die "The optional Agent listener unit path is missing or unsafe."
  [[ -f "$AGENT_SERVICE_STAMP" && ! -L "$AGENT_SERVICE_STAMP" ]] \
    || die "The optional Agent listener ownership stamp is missing or unsafe."
  [[ ! -e "$AGENT_SERVICE_FILE.d" && ! -L "$AGENT_SERVICE_FILE.d" ]] \
    || die "Agent listener systemd drop-ins exist; review them manually before uninstall."
  [[ "$(stat -c '%u:%a' "$AGENT_SERVICE_FILE")" == "0:644" ]] \
    || die "The Agent listener unit ownership or mode is unexpected."
  [[ "$(stat -c '%u:%a' "$AGENT_SERVICE_STAMP")" == "0:644" ]] \
    || die "The Agent listener stamp ownership or mode is unexpected."
  agent_unit_hash="$(sha256sum "$AGENT_SERVICE_FILE" | awk '{print $1}')"
  IFS= read -r agent_unit_stamp < "$AGENT_SERVICE_STAMP"
  [[ "$agent_unit_hash" == "$agent_unit_stamp" ]] \
    || die "The Agent listener unit differs from its ownership stamp."
  cmp -s "$SOURCE_DIR/deploy/systemd/waterwall-manager-agent.service" "$AGENT_SERVICE_FILE" \
    || die "The Agent listener unit differs from its current Manager-owned template."
  agent_fragment_path="$(systemctl show -p FragmentPath --value "$AGENT_SERVICE_NAME" 2>/dev/null)" \
    || die "Cannot determine the Agent listener systemd unit path."
  [[ "$agent_fragment_path" == "$AGENT_SERVICE_FILE" ]] \
    || die "systemd resolves the Agent listener from an unexpected unit path."
  agent_dropin_paths="$(systemctl show -p DropInPaths --value "$AGENT_SERVICE_NAME" 2>/dev/null)" \
    || die "Cannot determine Agent listener systemd drop-in paths."
  [[ -z "$agent_dropin_paths" ]] \
    || die "Agent listener systemd drop-ins exist; review them manually before uninstall."
  AGENT_SERVICE_PRESENT=1
  systemctl is-enabled --quiet "$AGENT_SERVICE_NAME" && AGENT_SERVICE_WAS_ENABLED=1 || true
  systemctl is-active --quiet "$AGENT_SERVICE_NAME" && AGENT_SERVICE_WAS_ACTIVE=1 || true
fi

if [[ -e "$CORE_SUDOERS" || -L "$CORE_SUDOERS" ]]; then
  [[ -f "$CORE_SUDOERS" && ! -L "$CORE_SUDOERS" ]] || die "The Core sudoers path is unexpected."
  [[ "$(stat -c '%u:%a' "$CORE_SUDOERS")" == "0:440" ]] || die "The Core sudoers ownership or mode is unexpected."
  [[ "$(cat "$CORE_SUDOERS")" == "$CORE_SUDOERS_RULE" ]] || die "The Core sudoers file contains an unexpected rule."
fi

if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
  other_group_users="$(getent passwd | awk -F: -v gid="$wm_gid" '$4 == gid && $1 != "waterwall-manager" { print $1 }')"
  [[ -z "$other_group_users" ]] || die "Other accounts use the Manager group; refusing to remove state/account."
  shopt -s nullglob dotglob
  for entry in "$ENV_DIR"/*; do
    [[ "$entry" == "$ENV_FILE" ]] || die "The Manager settings directory contains unexpected files."
  done
  shopt -u nullglob dotglob
fi

git -C "$SOURCE_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1 \
  || die "The installed source is not a Git checkout."
[[ "$(git -C "$SOURCE_DIR" remote get-url origin)" == "$REPOSITORY_URL" ]] \
  || die "The installed source has an unexpected Git remote."
local_changes="$(git -C "$SOURCE_DIR" status --porcelain --untracked-files=normal)"
if [[ -n "$local_changes" ]]; then
  while IFS= read -r change; do
    [[ "$change" == "?? frontend/package-lock.json" ]] \
      || die "The installed source contains local changes; preserve or review them before uninstall."
  done <<<"$local_changes"
fi
[[ -f "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" ]] \
  || die "The installed source does not contain its Manager systemd unit."
# Older official installations may lack only the backup StateDirectory and
# Environment directive introduced with Manager backups. Normalize those two
# supported compatibility differences, then require every remaining line to
# match the checked-out unit exactly.
if (( PARTIAL_INSTALL == 0 )); then
  cmp -s \
    <(sed -e '/^StateDirectory=/d' \
          -e '/^Environment=WATERWALL_MANAGER_BACKUP_DIR=\/var\/lib\/waterwall-manager-backups$/d' \
          "$SERVICE_FILE") \
    <(sed -e '/^StateDirectory=/d' \
          -e '/^Environment=WATERWALL_MANAGER_BACKUP_DIR=\/var\/lib\/waterwall-manager-backups$/d' \
          "$SOURCE_DIR/deploy/systemd/waterwall-manager.service") \
    || die "The installed systemd unit differs from the supported Manager unit layouts; review it manually."
fi

shopt -s nullglob dotglob
for entry in "$INSTALL_ROOT"/*; do
  case "$(basename "$entry")" in
    source|venv) ;;
    *) die "Unexpected entry in $INSTALL_ROOT: $(basename "$entry")" ;;
  esac
done
shopt -u nullglob dotglob

if (( APPLY == 1 )); then
  exec 9>/run/lock/waterwall-manager-maintenance.lock
  flock -n 9 || die "Another Manager uninstall/upgrade operation is running."
fi

WAS_ACTIVE=0
WAS_ENABLED=0
if (( PARTIAL_INSTALL == 0 )); then
  if systemctl is-active --quiet "$SERVICE_NAME"; then WAS_ACTIVE=1; fi
  if systemctl is-enabled --quiet "$SERVICE_NAME"; then WAS_ENABLED=1; fi
fi

if [[ "$MODE" == "full" && "$CORE_RUNTIME_PRESENT" -eq 1 ]]; then
  [[ -f "$CORE_HELPER" && ! -L "$CORE_HELPER" && -x "$CORE_HELPER" ]] \
    || die "Manager-owned Core paths exist but the verified root helper is unavailable; Core was preserved."
  "$CORE_HELPER" verify-uninstall >/dev/null \
    || die "The Manager-owned Core runtime failed ownership verification; nothing was removed."
fi

if (( PARTIAL_INSTALL == 1 )); then
  log "Validated interrupted Manager installation (the panel service was never registered):"
else
  log "Validated standard installation:"
fi
log "  Application: $INSTALL_ROOT"
if (( PARTIAL_INSTALL == 1 )); then
  log "  Service: absent (no Manager panel service will be stopped or removed)"
else
  log "  Service: $SERVICE_NAME (active=$WAS_ACTIVE, enabled=$WAS_ENABLED)"
fi
if (( AGENT_SERVICE_PRESENT == 1 )); then
  log "  Agent listener: $AGENT_SERVICE_NAME (active=$AGENT_SERVICE_WAS_ACTIVE, enabled=$AGENT_SERVICE_WAS_ENABLED)"
else
  log "  Agent listener: no Manager-owned systemd unit is installed"
fi
if [[ "$MODE" == "keep" ]]; then
  log "  State action: preserve $ENV_DIR, $STATE_DIR, $BACKUP_STATE_DIR, and the service account."
elif [[ "$MODE" == "remove" ]]; then
  log "  State action: remove $ENV_DIR, $STATE_DIR, $BACKUP_STATE_DIR, and the service account."
elif [[ "$MODE" == "full" ]]; then
  log "  State action: remove active Manager settings, state, private backup store, account and group."
  log "  Core action: remove only the runtime with a valid Manager ownership record."
else
  log "  State action: none (read-only dry run; no state mode selected)."
fi
if (( NO_BACKUP == 1 )); then
  log "  Backups: create no Manager or Core archives; leave any existing archives untouched."
elif (( PURGE_BACKUPS == 1 )); then
  log "  Backups: permanently delete private Manager archives after removal."
else
  log "  Backups: retain verified archives under $BACKUP_ROOT."
fi
log "  Firewall: no UFW/cloud firewall rule will be changed."
if [[ "$MODE" == "full" ]]; then
  log "  Unmanaged WaterWall services, configs, listeners and tunnels: untouched."
else
  log "  WaterWall Core runtime: preserved; only the panel application is removed."
fi
if [[ -f "$CORE_HELPER_SOCKET_UNIT" ]]; then
  log "  Core helper socket: disable only the Manager-owned local socket."
fi

if (( APPLY == 0 )); then
  log "Dry run only. No service, file, account, firewall or systemd setting was changed."
  log "Read docs/UNINSTALL.md before using the explicit --apply command."
  exit 0
fi

INSTALLED_COMMIT="$(git -C "$SOURCE_DIR" rev-parse --short=12 HEAD)"
BACKUP_NAME="pre-uninstall-$INSTALLED_COMMIT-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
BACKUP_FILE="$BACKUP_ROOT/$BACKUP_NAME"
INSTALL_ROLLBACK="/opt/.waterwall-manager-uninstall-$$"
STATE_ROLLBACK="/var/lib/.waterwall-manager-uninstall-${BASHPID}"
BACKUP_STATE_ROLLBACK="/var/lib/.waterwall-manager-backups-uninstall-${BASHPID}"
ENV_ROLLBACK="/etc/.waterwall-manager-uninstall-$$"
ROLLBACK_DIR="$(mktemp -d /run/waterwall-manager-uninstall.XXXXXX)"

USER_REMOVED=0
CHANGES_STARTED=0
KEEP_ROLLBACK=0

restore_partial_state_permissions() {
  local target_dir="$1"
  local failed=0
  local name path identity

  for name in "${STATE_HOME_SKELETON_FILES_CHANGED[@]}"; do
    path="$target_dir/$name"
    identity="$(stat -c '%u:%g:%a:%h' "$path" 2>/dev/null || printf 'x')"
    if [[ "$identity" == "$wm_uid:$wm_gid:600:1" ]]; then
      chmod 0644 "$path" || {
        log "ERROR: could not restore default home file permissions: $path."
        failed=1
      }
    elif [[ "$identity" != "$wm_uid:$wm_gid:644:1" ]]; then
      log "ERROR: default home file metadata changed unexpectedly; preserving $path."
      failed=1
    fi
  done

  if (( STATE_DIR_MODE_CHANGED == 1 )); then
    if [[ "$(stat -c '%u:%g:%a' "$target_dir" 2>/dev/null || printf 'x')" == "$wm_uid:$wm_gid:700" ]]; then
      chmod "$STATE_DIR_ORIGINAL_MODE" "$target_dir" || {
        log "ERROR: could not restore the previous Manager state directory mode: $target_dir."
        failed=1
      }
    else
      log "ERROR: Manager state directory changed unexpectedly; preserving $target_dir."
      failed=1
    fi
  fi

  if (( failed == 0 )); then
    STATE_HOME_SKELETON_FILES_CHANGED=()
    STATE_DIR_MODE_CHANGED=0
    return 0
  fi
  return 1
}

restore_uninstall() {
  local failed=0
  log "Restoring the pre-uninstall Manager application state."
  if [[ -d "$INSTALL_ROLLBACK" && ! -e "$INSTALL_ROOT" ]]; then
    mv "$INSTALL_ROLLBACK" "$INSTALL_ROOT" || failed=1
  fi
  if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
    if [[ -d "$STATE_ROLLBACK" && ! -e "$STATE_DIR" ]]; then
      mv "$STATE_ROLLBACK" "$STATE_DIR" || failed=1
    fi
    if (( BACKUP_STATE_PRESENT == 1 )) && [[ -d "$BACKUP_STATE_ROLLBACK" && ! -e "$BACKUP_STATE_DIR" ]]; then
      mv "$BACKUP_STATE_ROLLBACK" "$BACKUP_STATE_DIR" || failed=1
    fi
    if [[ -d "$ENV_ROLLBACK" && ! -e "$ENV_DIR" ]]; then
      mv "$ENV_ROLLBACK" "$ENV_DIR" || failed=1
    fi
  fi
  if [[ ! -e "$SERVICE_FILE" && -f "$ROLLBACK_DIR/waterwall-manager.service" ]]; then
    install -o root -g root -m 0644 "$ROLLBACK_DIR/waterwall-manager.service" "$SERVICE_FILE" || failed=1
  fi
  if (( AGENT_SERVICE_PRESENT == 1 )); then
    if [[ -f "$ROLLBACK_DIR/waterwall-manager-agent.service" \
        && -f "$ROLLBACK_DIR/waterwall-manager-agent.service.sha256" ]]; then
      install -o root -g root -m 0644 \
        "$ROLLBACK_DIR/waterwall-manager-agent.service" "$AGENT_SERVICE_FILE" || failed=1
      install -o root -g root -m 0644 \
        "$ROLLBACK_DIR/waterwall-manager-agent.service.sha256" "$AGENT_SERVICE_STAMP" || failed=1
    else
      failed=1
    fi
  elif [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" \
      || -e "$AGENT_SERVICE_STAMP" || -L "$AGENT_SERVICE_STAMP" ]]; then
    # The unit was absent before apply. Remove only an exact canonical file
    # created by this uninstall's current source and matching ownership stamp.
    expected_agent_unit="$SOURCE_DIR/deploy/systemd/waterwall-manager-agent.service"
    if [[ -f "$expected_agent_unit" && -f "$AGENT_SERVICE_FILE" && ! -L "$AGENT_SERVICE_FILE" \
        && -f "$AGENT_SERVICE_STAMP" && ! -L "$AGENT_SERVICE_STAMP" ]] \
      && cmp -s "$expected_agent_unit" "$AGENT_SERVICE_FILE" \
      && [[ "$(sha256sum "$AGENT_SERVICE_FILE" | awk '{print $1}')" == "$(cat "$AGENT_SERVICE_STAMP")" ]]; then
      rm -f -- "$AGENT_SERVICE_FILE" "$AGENT_SERVICE_STAMP" || failed=1
    else
      failed=1
    fi
  fi
  systemctl daemon-reload || failed=1
  if (( failed == 0 )) && (( CORE_HELPER_SOCKET_WAS_ENABLED == 1 )); then
    systemctl enable "$CORE_HELPER_SOCKET_NAME" >/dev/null || failed=1
  fi
  if (( failed == 0 )) && (( CORE_HELPER_SOCKET_WAS_ACTIVE == 1 )); then
    systemctl start "$CORE_HELPER_SOCKET_NAME" || failed=1
  fi
  if (( failed == 0 )) && (( WAS_ENABLED == 1 )); then
    systemctl enable "$SERVICE_NAME" >/dev/null || failed=1
  fi
  if (( failed == 0 )) && (( AGENT_SERVICE_PRESENT == 1 )); then
    if (( AGENT_SERVICE_WAS_ENABLED == 1 )); then
      systemctl enable "$AGENT_SERVICE_NAME" >/dev/null || failed=1
    else
      systemctl disable "$AGENT_SERVICE_NAME" >/dev/null || failed=1
    fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then
      systemctl start "$AGENT_SERVICE_NAME" || failed=1
    else
      systemctl stop "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
  fi
  if (( failed == 0 )) && (( WAS_ACTIVE == 1 )); then
    systemctl start "$SERVICE_NAME" || failed=1
  fi
  if (( failed != 0 )); then
    KEEP_ROLLBACK=1
    printf '[WaterWall Manager uninstall] CRITICAL: rollback was incomplete.\n' >&2
    printf '[WaterWall Manager uninstall] Preserve %s and inspect the Manager unit and state.\n' "$ROLLBACK_DIR" >&2
    return 1
  fi
  log "The previous Manager installation and service state were restored."
  return 0
}

cleanup() {
  local status=$?
  local state_restore_path="$STATE_DIR"
  trap - EXIT
  if (( status != 0 )) && (( CHANGES_STARTED == 1 )) && (( USER_REMOVED == 0 )); then
    restore_uninstall || status=1
  fi
  if (( status != 0 )) && (( STATE_DIR_MODE_CHANGED == 1 || ${#STATE_HOME_SKELETON_FILES_CHANGED[@]} > 0 )); then
    if [[ ! -d "$state_restore_path" && -d "$STATE_ROLLBACK" && ! -L "$STATE_ROLLBACK" ]]; then
      state_restore_path="$STATE_ROLLBACK"
    fi
    if [[ -d "$state_restore_path" && ! -L "$state_restore_path" ]] \
      && [[ "$(stat -c '%u:%g:%a' "$state_restore_path" 2>/dev/null || printf 'x')" == "$wm_uid:$wm_gid:700" ]]; then
      restore_partial_state_permissions "$state_restore_path" || status=1
    else
      log "ERROR: Manager state directory changed unexpectedly; preserving it without changing permissions."
      status=1
    fi
  fi
  if [[ -n "$ROLLBACK_DIR" && -d "$ROLLBACK_DIR" ]] && (( KEEP_ROLLBACK == 0 )); then
    rm -rf -- "$ROLLBACK_DIR"
  fi
  exit "$status"
}
trap cleanup EXIT

[[ ! -e "$INSTALL_ROLLBACK" && ! -L "$INSTALL_ROLLBACK" && ! -e "$STATE_ROLLBACK" && ! -L "$STATE_ROLLBACK" && ! -e "$BACKUP_STATE_ROLLBACK" && ! -L "$BACKUP_STATE_ROLLBACK" && ! -e "$ENV_ROLLBACK" && ! -L "$ENV_ROLLBACK" ]] \
  || die "A previous uninstall rollback path exists; inspect it before continuing."
if (( NO_BACKUP == 0 )); then
  [[ ! -L "$BACKUP_ROOT" ]] || die "The Manager backup directory must not be a symlink."
  if [[ ! -e "$BACKUP_ROOT" ]]; then
    install -d -o root -g root -m 0700 "$BACKUP_ROOT"
  fi
  [[ -d "$BACKUP_ROOT" && "$(stat -c '%u:%a' "$BACKUP_ROOT")" == "0:700" ]] \
    || die "The Manager backup directory must be root-owned with mode 0700."
  if (( PURGE_BACKUPS == 1 )); then
    shopt -s nullglob dotglob
    for archive in "$BACKUP_ROOT"/*; do
      [[ -f "$archive" && ! -L "$archive" ]] || die "Unexpected backup entry; refusing backup purge."
      case "$(basename "$archive")" in
        pre-uninstall-*.tar.gz|pre-uninstall-core-*.tar.gz) ;;
        *) die "Unexpected backup entry $(basename "$archive"); refusing backup purge." ;;
      esac
      read -r archive_owner archive_mode < <(stat -c '%u %a' "$archive")
      [[ "$archive_owner" == "0" ]] || die "A backup archive is not root-owned; refusing backup purge."
      (( (8#$archive_mode & 077) == 0 )) || die "A backup archive is not private; refusing backup purge."
      tar -tzf "$archive" >/dev/null || die "A backup archive failed integrity listing; refusing backup purge."
    done
    shopt -u nullglob dotglob
  fi
  [[ ! -e "$BACKUP_FILE" && ! -L "$BACKUP_FILE" ]] || die "The pre-uninstall backup path already exists."
fi

if (( PARTIAL_INSTALL == 0 )); then
  cp -a "$SERVICE_FILE" "$ROLLBACK_DIR/waterwall-manager.service"
fi
if (( AGENT_SERVICE_PRESENT == 1 )); then
  cp -a "$AGENT_SERVICE_FILE" "$ROLLBACK_DIR/waterwall-manager-agent.service"
  cp -a "$AGENT_SERVICE_STAMP" "$ROLLBACK_DIR/waterwall-manager-agent.service.sha256"
fi

if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then
  log "Stopping only $AGENT_SERVICE_NAME."
  if ! systemctl stop "$AGENT_SERVICE_NAME"; then
    systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    die "Could not stop the Manager-owned Agent listener; no files were changed."
  fi
fi
if (( PARTIAL_INSTALL == 0 && WAS_ACTIVE == 1 )); then
  log "Stopping only $SERVICE_NAME."
  if ! systemctl stop "$SERVICE_NAME"; then
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then
      systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    die "Could not stop $SERVICE_NAME; no installation files were changed."
  fi
fi

# Older interrupted installs may have inherited the host's HOME_MODE=0750.
# Secure that exact Manager-owned directory and its known useradd skeleton files
# for compatibility with the already-installed private backup utility. The
# original modes are restored on any failure (and for --keep-state after backup).
if (( PARTIAL_INSTALL == 1 )); then
  state_dir_mode="$(stat -c '%a' "$STATE_DIR")"
  STATE_DIR_ORIGINAL_MODE="$state_dir_mode"
  if [[ "$state_dir_mode" == "750" ]]; then
    if ! chmod 0700 "$STATE_DIR"; then
      die "Could not secure the verified Manager state directory for backup; no files were removed."
    fi
    STATE_DIR_MODE_CHANGED=1
    [[ "$(stat -c '%u:%g:%a' "$STATE_DIR")" == "$wm_uid:$wm_gid:700" ]] \
      || die "The Manager state directory changed unexpectedly while securing it for backup."
    log "Restricted the verified Manager state directory to mode 0700 for the private backup."
  fi

  for name in .bash_logout .bashrc .cloud-locale-test.skip .profile; do
    path="$STATE_DIR/$name"
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" ]] \
        || die "A Manager home skeleton path is not a regular file: $path."
      file_identity="$(stat -c '%u:%g:%a:%h' "$path")"
      if [[ "$file_identity" == "$wm_uid:$wm_gid:644:1" ]]; then
        STATE_HOME_SKELETON_FILES_CHANGED+=( "$name" )
        chmod 0600 "$path" \
          || die "Could not restrict the verified Manager home file for backup: $path."
        [[ "$(stat -c '%u:%g:%a:%h' "$path")" == "$wm_uid:$wm_gid:600:1" ]] \
          || die "The Manager home file changed unexpectedly while securing it for backup: $path."
        log "Restricted default Manager home file $name to mode 0600 for the private backup."
      elif [[ "$file_identity" != "$wm_uid:$wm_gid:600:1" ]]; then
        die "A Manager home skeleton file has unexpected ownership, permissions or link count: $path."
      fi
    fi
  done
fi

if (( NO_BACKUP == 0 )); then
  log "Creating and verifying the Manager-only backup."
  if ! "$VENV_DIR/bin/waterwall-manager-backup" create \
    --output "$BACKUP_FILE" --state-dir "$STATE_DIR" --env-file "$ENV_FILE"; then
    if (( WAS_ACTIVE == 1 )); then systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true; fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true; fi
    die "Pre-uninstall backup creation failed; the installation was not removed."
  fi
  if ! "$VENV_DIR/bin/waterwall-manager-backup" verify "$BACKUP_FILE"; then
    if (( WAS_ACTIVE == 1 )); then systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true; fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true; fi
    die "Pre-uninstall backup verification failed; the installation was not removed."
  fi
else
  log "Skipping Manager-state backup because --no-backup was explicitly confirmed."
fi
if (( PARTIAL_INSTALL == 1 )) && [[ "$MODE" == "keep" ]] \
  && (( STATE_DIR_MODE_CHANGED == 1 || ${#STATE_HOME_SKELETON_FILES_CHANGED[@]} > 0 )); then
  log "Restoring original Manager state permissions because --keep-state was selected."
  restore_partial_state_permissions "$STATE_DIR" \
    || die "Could not restore the original Manager state permissions after backup verification."
fi

CHANGES_STARTED=1
if (( PARTIAL_INSTALL == 0 )); then
  log "Disabling only $SERVICE_NAME."
  if ! systemctl disable "$SERVICE_NAME" >/dev/null; then
    if (( WAS_ACTIVE == 1 )); then
      systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
      systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true; fi
    die "Could not disable $SERVICE_NAME; no installation files were removed."
  fi
fi

if (( AGENT_SERVICE_PRESENT == 1 )); then
  if (( AGENT_SERVICE_WAS_ENABLED == 1 )); then
    log "Disabling only the verified Manager-owned Agent listener unit."
    systemctl disable "$AGENT_SERVICE_NAME" >/dev/null
  fi
fi

if [[ -f "$CORE_HELPER_SOCKET_UNIT" ]]; then
  log "Disabling only the Manager-owned Core helper socket."
  if ! systemctl disable --now "$CORE_HELPER_SOCKET_NAME" >/dev/null; then
    if (( WAS_ACTIVE == 1 )); then systemctl start "$SERVICE_NAME" >/dev/null 2>&1 || true; fi
    if (( AGENT_SERVICE_PRESENT == 1 && AGENT_SERVICE_WAS_ENABLED == 1 )); then
      systemctl enable "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if (( AGENT_SERVICE_WAS_ACTIVE == 1 )); then
      systemctl start "$AGENT_SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    die "Could not disable the Manager Core helper socket; no installation files were removed."
  fi
fi

mv "$INSTALL_ROOT" "$INSTALL_ROLLBACK"
if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
  mv "$STATE_DIR" "$STATE_ROLLBACK"
  if (( BACKUP_STATE_PRESENT == 1 )); then
    mv "$BACKUP_STATE_DIR" "$BACKUP_STATE_ROLLBACK"
  fi
  mv "$ENV_DIR" "$ENV_ROLLBACK"
fi
rm -f -- "$SERVICE_FILE"
if (( AGENT_SERVICE_PRESENT == 1 )); then
  rm -f -- "$AGENT_SERVICE_FILE" "$AGENT_SERVICE_STAMP"
fi
systemctl daemon-reload

if [[ "$MODE" == "full" && "$CORE_RUNTIME_PRESENT" -eq 1 ]]; then
  log "Removing only the Core runtime verified by this Manager's ownership record."
  if (( NO_BACKUP == 1 )); then
    "$CORE_HELPER" uninstall --no-backup >/dev/null \
      || die "Manager-owned Core removal failed safely; the Manager application rollback is retained."
  else
    "$CORE_HELPER" uninstall >/dev/null \
      || die "Manager-owned Core removal failed safely; the Manager application rollback is retained."
  fi
fi

if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
  log "Removing only the dedicated Manager service account."
  userdel waterwall-manager
  USER_REMOVED=1
  if getent group waterwall-manager >/dev/null 2>&1; then
    if ! groupdel waterwall-manager; then
      log "WARNING: the now-unused waterwall-manager group could not be removed; review it manually before considering full removal complete."
    fi
  fi
fi

# The temporary in-progress rollback copy is no longer needed after removal succeeds.
rm -rf -- "$INSTALL_ROLLBACK"
if [[ "$MODE" == "remove" || "$MODE" == "full" ]]; then
  rm -rf -- "$STATE_ROLLBACK" "$ENV_ROLLBACK"
  if (( BACKUP_STATE_PRESENT == 1 )); then
    rm -rf -- "$BACKUP_STATE_ROLLBACK"
  fi
fi
CHANGES_STARTED=0

# Remove the Manager-specific legacy sudoers permission. The local helper
# socket was disabled before application removal. Preserve its root-owned
# bridge assets only while a Manager-owned Core runtime remains for recovery.
rm -f -- "$CORE_SUDOERS"
if [[ "$MODE" == "full" || "$CORE_RUNTIME_PRESENT" -eq 0 ]]; then
  rm -f -- "$CORE_HELPER" "$CORE_HELPER_STAMP" "$CORE_BRIDGE" "$CORE_BRIDGE_STAMP"
  rm -f -- "$CORE_HELPER_SOCKET_UNIT" "$CORE_HELPER_SERVICE_UNIT" "$CORE_HELPER_SOCKET_STAMP" "$CORE_HELPER_SERVICE_STAMP"
  systemctl daemon-reload || log "WARNING: systemd could not reload after removing the unused Core helper bridge units."
fi

log "WaterWall Manager application removal completed."
if (( PURGE_BACKUPS == 1 )); then
  log "Permanently deleting the Manager backup archives as explicitly requested."
  shopt -s nullglob dotglob
  for archive in "$BACKUP_ROOT"/*; do
    [[ -f "$archive" && ! -L "$archive" ]] || die "Unexpected backup entry appeared; refusing backup purge."
    case "$(basename "$archive")" in
      pre-uninstall-*.tar.gz|pre-uninstall-core-*.tar.gz) ;;
      *) die "Unexpected backup entry appeared; refusing backup purge." ;;
    esac
    read -r archive_owner archive_mode < <(stat -c '%u %a' "$archive")
    [[ "$archive_owner" == "0" ]] || die "A backup archive is not root-owned; refusing backup purge."
    (( (8#$archive_mode & 077) == 0 )) || die "A backup archive is not private; refusing backup purge."
    tar -tzf "$archive" >/dev/null || die "A backup archive failed integrity listing; refusing backup purge."
  done
  rm -f -- "$BACKUP_ROOT"/*
  shopt -u nullglob dotglob
  rmdir -- "$BACKUP_ROOT"
elif (( NO_BACKUP == 1 )); then
  log "No Manager or Core uninstall archive was created; any pre-existing archive files were left untouched."
else
  log "Verified pre-uninstall backup retained under: $BACKUP_ROOT"
  if [[ "$MODE" == "full" && "$CORE_RUNTIME_PRESENT" -eq 1 ]]; then
    log "A separate ownership-verified Core archive was also retained under $BACKUP_ROOT."
  fi
  log "Backup archives are not encrypted and may contain secrets/private keys."
fi
if [[ "$MODE" == "keep" ]]; then
  log "Manager environment, state, private backup store, account and group were preserved for later recovery/reinstallation."
elif [[ "$MODE" == "remove" ]]; then
  log "Active Manager state, settings, private backup store, account and group were removed; a Manager-owned Core runtime was preserved."
else
  log "The Manager application, active Manager data/private backup store/account, and verified Manager-owned Core runtime were removed."
fi
log "The optional Manager-owned Agent listener service/unit was removed; kept state remains available in --keep-state mode."
log "No unmanaged WaterWall service/configuration, unrelated systemd unit, UFW rule, shared package or other host component was modified."
