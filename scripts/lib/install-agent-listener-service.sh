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
for command_name in install stat sha256sum cmp mktemp mv systemctl awk rm; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done

assert_root_directory() {
  local directory="$1" owner mode
  [[ -d "$directory" && ! -L "$directory" ]] || die "$directory is missing or is not a real directory."
  read -r owner mode < <(stat -c '%u %a' "$directory")
  [[ "$owner" == "0" ]] || die "$directory is not root-owned."
  (( (8#$mode & 022) == 0 )) || die "$directory is writable by a non-root account."
}
assert_root_directory /etc
assert_root_directory /etc/systemd
assert_root_directory /etc/systemd/system

if [[ -e "$UNIT_PATH" || -L "$UNIT_PATH" ]]; then
  [[ -f "$UNIT_PATH" && ! -L "$UNIT_PATH" ]] || die "An unexpected file occupies $UNIT_PATH."
  [[ "$(stat -c '%u:%a' "$UNIT_PATH")" == "0:644" ]]     || die "The Agent listener unit ownership or mode is unexpected."
  if [[ -e "$UNIT_STAMP" || -L "$UNIT_STAMP" ]]; then
    [[ -f "$UNIT_STAMP" && ! -L "$UNIT_STAMP" ]] || die "The Agent listener ownership stamp is unsafe."
    [[ "$(stat -c '%u:%a' "$UNIT_STAMP")" == "0:644" ]]       || die "The Agent listener stamp ownership or mode is unexpected."
    installed_hash="$(sha256sum "$UNIT_PATH" | awk '{print $1}')"
    IFS= read -r recorded_hash < "$UNIT_STAMP"
    [[ "$installed_hash" == "$recorded_hash" ]]       || die "The installed Agent listener unit differs from its ownership stamp."
  else
    # Bootstrap only an exact canonical copy; never overwrite a custom unit.
    cmp -s "$UNIT_SOURCE" "$UNIT_PATH"       || die "The existing Agent listener unit has no trusted ownership stamp."
  fi
elif [[ -e "$UNIT_STAMP" || -L "$UNIT_STAMP" ]]; then
  die "An Agent listener ownership stamp exists without its unit."
fi

if [[ "$MODE" == "--check" ]]; then
  printf '[WaterWall Manager Agent listener] Existing unit ownership is safe to refresh.\n'
  exit 0
fi

if [[ ! -e /usr/local/libexec && ! -L /usr/local/libexec ]]; then
  install -d -o root -g root -m 0755 /usr/local/libexec
fi
assert_root_directory /usr/local
assert_root_directory /usr/local/libexec

temporary="$(mktemp /etc/systemd/system/.waterwall-manager-agent.XXXXXX)"
stamp_temporary=""
cleanup() {
  [[ -z "$temporary" || ! -e "$temporary" ]] || rm -f -- "$temporary"
  [[ -z "$stamp_temporary" || ! -e "$stamp_temporary" ]] || rm -f -- "$stamp_temporary"
}
trap cleanup EXIT

install -o root -g root -m 0644 "$UNIT_SOURCE" "$temporary"
source_hash="$(sha256sum "$temporary" | awk '{print $1}')"
mv -f -- "$temporary" "$UNIT_PATH"
temporary=""

stamp_temporary="$(mktemp /usr/local/libexec/.waterwall-manager-agent-stamp.XXXXXX)"
printf '%s\n' "$source_hash" > "$stamp_temporary"
chown root:root "$stamp_temporary"
chmod 0644 "$stamp_temporary"
mv -f -- "$stamp_temporary" "$UNIT_STAMP"
stamp_temporary=""

systemctl daemon-reload
printf '[WaterWall Manager Agent listener] Unit installed and verified; it remains disabled and inactive.\n'
printf '[WaterWall Manager Agent listener] No listener was started and no firewall rules were changed.\n'
