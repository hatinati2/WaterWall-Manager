#!/usr/bin/env bash
# Install or verify the disabled Manager-owned Agent listener unit.
# This script never enables/starts the listener or changes firewall rules.
set -Eeuo pipefail
set +x
umask 077

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly UNIT_SOURCE="$REPOSITORY_ROOT/deploy/systemd/waterwall-manager-agent.service"
readonly UNIT_NAME="waterwall-manager-agent.service"
readonly UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
readonly UNIT_DROPINS="$UNIT_PATH.d"
readonly UNIT_STAMP="/usr/local/libexec/waterwall-manager-agent.service.sha256"

die() { printf '[WaterWall Manager Agent listener] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "Run as root."
MODE="${1:-install}"
[[ "$#" -le 1 ]] || die "Unexpected arguments."
case "$MODE" in
  install|--check) ;;
  *) die "Use install or --check." ;;
esac
[[ -f "$UNIT_SOURCE" && ! -L "$UNIT_SOURCE" ]] || die "The source Agent listener unit is missing or unsafe."
for command_name in install stat sha256sum cmp mktemp mv systemctl awk rm cp chown chmod; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done

assert_root_directory() {
  local directory="$1" owner mode
  [[ -d "$directory" && ! -L "$directory" ]] || die "$directory is missing or is not a real directory."
  read -r owner mode < <(stat -c '%u %a' "$directory")
  [[ "$owner" == "0" ]] || die "$directory is not root-owned."
  (( (8#$mode & 022) == 0 )) || die "$directory is writable by a non-root account."
}

assert_root_directory /usr
assert_root_directory /usr/local
assert_root_directory /etc
assert_root_directory /etc/systemd
assert_root_directory /etc/systemd/system

if [[ -e /usr/local/libexec || -L /usr/local/libexec ]]; then
  assert_root_directory /usr/local/libexec
elif [[ "$MODE" == "install" ]]; then
  install -d -o root -g root -m 0755 /usr/local/libexec
  assert_root_directory /usr/local/libexec
fi

if [[ -e "$UNIT_DROPINS" || -L "$UNIT_DROPINS" ]]; then
  die "Agent listener systemd drop-ins exist; review them manually before refreshing the unit."
fi

UNIT_PRESENT=0
if [[ -e "$UNIT_PATH" || -L "$UNIT_PATH" ]]; then
  [[ -f "$UNIT_PATH" && ! -L "$UNIT_PATH" ]] || die "An unexpected file occupies $UNIT_PATH."
  [[ -f "$UNIT_STAMP" && ! -L "$UNIT_STAMP" ]] \
    || die "The Agent listener ownership stamp is missing or unsafe."
  [[ "$(stat -c '%u:%a' "$UNIT_PATH")" == "0:644" ]] \
    || die "The Agent listener unit ownership or mode is unexpected."
  [[ "$(stat -c '%u:%a' "$UNIT_STAMP")" == "0:644" ]] \
    || die "The Agent listener stamp ownership or mode is unexpected."
  installed_hash="$(sha256sum "$UNIT_PATH" | awk '{print $1}')"
  IFS= read -r recorded_hash < "$UNIT_STAMP"
  [[ "$installed_hash" == "$recorded_hash" ]] \
    || die "The installed Agent listener unit differs from its ownership stamp."
  UNIT_PRESENT=1
elif [[ -e "$UNIT_STAMP" || -L "$UNIT_STAMP" ]]; then
  [[ -f "$UNIT_STAMP" && ! -L "$UNIT_STAMP" ]] \
    || die "An orphan Agent listener ownership stamp is unsafe."
  [[ "$(stat -c '%u:%a' "$UNIT_STAMP")" == "0:644" ]] \
    || die "An orphan Agent listener ownership stamp has unexpected ownership or mode."
  expected_hash="$(sha256sum "$UNIT_SOURCE" | awk '{print $1}')"
  IFS= read -r recorded_hash < "$UNIT_STAMP" || recorded_hash=""
  [[ "$recorded_hash" == "$expected_hash" ]] \
    || die "The orphan Agent listener ownership stamp does not match the current source."
fi

if [[ "$MODE" == "--check" ]]; then
  if (( UNIT_PRESENT == 1 )); then
    fragment_path="$(systemctl show -p FragmentPath --value "$UNIT_NAME" 2>/dev/null)" \
      || die "Cannot determine the Agent listener systemd unit path."
    [[ "$fragment_path" == "$UNIT_PATH" ]] \
      || die "systemd resolves the Agent listener from an unexpected unit path."
    dropin_paths="$(systemctl show -p DropInPaths --value "$UNIT_NAME" 2>/dev/null )" \
      || die "Cannot determine Agent listener systemd drop-in paths."
    [[ -z "$dropin_paths" ]] \
      || die "Agent listener systemd drop-ins exist; review them manually before upgrade."
  fi
  printf '[WaterWall Manager Agent listener] Existing unit ownership is safe to refresh.\n'
  exit 0
fi

temporary_unit=""
temporary_stamp=""
backup_unit=""
backup_stamp=""
unit_replaced=0
stamp_replaced=0
install_complete=0

cleanup() {
  local status=$?
  trap - EXIT
  if (( install_complete == 0 )); then
    if (( UNIT_PRESENT == 1 )); then
      if (( unit_replaced == 1 )) && [[ -f "$backup_unit" ]]; then
        mv -f -- "$backup_unit" "$UNIT_PATH" || status=1
        backup_unit=""
      fi
      if (( stamp_replaced == 1 )) && [[ -f "$backup_stamp" ]]; then
        mv -f -- "$backup_stamp" "$UNIT_STAMP" || status=1
        backup_stamp=""
      fi
    else
      if (( unit_replaced == 1 )); then rm -f -- "$UNIT_PATH" || status=1; fi
      if (( stamp_replaced == 1 )); then rm -f -- "$UNIT_STAMP" || status=1; fi
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  [[ -z "$temporary_unit" || ! -e "$temporary_unit" ]] || rm -f -- "$temporary_unit"
  [[ -z "$temporary_stamp" || ! -e "$temporary_stamp" ]] || rm -f -- "$temporary_stamp"
  [[ -z "$backup_unit" || ! -e "$backup_unit" ]] || rm -f -- "$backup_unit"
  [[ -z "$backup_stamp" || ! -e "$backup_stamp" ]] || rm -f -- "$backup_stamp"
  exit "$status"
}
trap cleanup EXIT

temporary_unit="$(mktemp /etc/systemd/system/.waterwall-manager-agent.XXXXXX)"
temporary_stamp="$(mktemp /usr/local/libexec/.waterwall-manager-agent-stamp.XXXXXX)"
if (( UNIT_PRESENT == 1 )); then
  backup_unit="$(mktemp /etc/systemd/system/.waterwall-manager-agent-backup.XXXXXX)"
  backup_stamp="$(mktemp /usr/local/libexec/.waterwall-manager-agent-backup.XXXXXX)"
  cp -a -- "$UNIT_PATH" "$backup_unit"
  cp -a -- "$UNIT_STAMP" "$backup_stamp"
fi

install -o root -g root -m 0644 "$UNIT_SOURCE" "$temporary_unit"
source_hash="$(sha256sum "$temporary_unit" | awk '{print $1}')"
printf '%s\n' "$source_hash" > "$temporary_stamp"
chown root:root "$temporary_stamp"
chmod 0644 "$temporary_stamp"

mv -f -- "$temporary_unit" "$UNIT_PATH"
temporary_unit=""
unit_replaced=1
mv -f -- "$temporary_stamp" "$UNIT_STAMP"
temporary_stamp=""
stamp_replaced=1

systemctl daemon-reload
install_complete=1
printf '[WaterWall Manager Agent listener] Unit installed and verified; it remains disabled and inactive.\n'
printf '[WaterWall Manager Agent listener] No listener was started and no firewall rules were changed.\n'
