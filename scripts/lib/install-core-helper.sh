#!/usr/bin/env bash
# Install/refresh the root-owned, fixed-command Core helper and its sudoers rule.
set -Eeuo pipefail
set +x

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly HELPER_SOURCE="${REPOSITORY_ROOT}/scripts/libexec/waterwall-manager-core"
readonly HELPER_PATH="/usr/local/libexec/waterwall-manager-core"
readonly SUDOERS_PATH="/etc/sudoers.d/waterwall-manager-core"
readonly STAMP_PATH="/usr/local/libexec/waterwall-manager-core.sha256"
readonly SUDOERS_RULE="waterwall-manager ALL=(root) NOPASSWD: /usr/local/libexec/waterwall-manager-core *"

die() { printf '[WaterWall Manager Core helper] ERROR: %s\n' "$*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "Run as root."
getent passwd waterwall-manager >/dev/null 2>&1 || die "The Manager service account does not exist."
[[ -f "$HELPER_SOURCE" && ! -L "$HELPER_SOURCE" ]] || die "The Core helper source is missing or unsafe."
command -v visudo >/dev/null 2>&1 || die "visudo is required to validate the restricted sudoers rule."
[[ -d /usr/local && ! -L /usr/local && -d /etc/sudoers.d && ! -L /etc/sudoers.d ]] || die "Expected system directories are unavailable."

install -d -o root -g root -m 0755 /usr/local/libexec

if [[ -e "$SUDOERS_PATH" || -L "$SUDOERS_PATH" ]]; then
  [[ -f "$SUDOERS_PATH" && ! -L "$SUDOERS_PATH" ]] || die "An unexpected sudoers file already occupies $SUDOERS_PATH."
  [[ "$(stat -c '%u:%a' "$SUDOERS_PATH")" == "0:440" ]] || die "The Core sudoers file ownership or mode is unexpected."
  [[ "$(cat "$SUDOERS_PATH")" == "$SUDOERS_RULE" ]] || die "The Core sudoers file contains an unexpected rule."
  visudo -c -f "$SUDOERS_PATH" >/dev/null || die "The existing Core sudoers rule is invalid."
fi

if [[ -e "$HELPER_PATH" || -L "$HELPER_PATH" ]]; then
  [[ -f "$HELPER_PATH" && ! -L "$HELPER_PATH" ]] || die "An unexpected Core helper already occupies $HELPER_PATH."
  [[ -f "$STAMP_PATH" && ! -L "$STAMP_PATH" ]] || die "The existing Core helper has no trusted ownership stamp."
  [[ "$(stat -c '%u:%a' "$HELPER_PATH")" == "0:750" ]] || die "The existing Core helper ownership or mode is unexpected."
  [[ "$(stat -c '%u:%a' "$STAMP_PATH")" == "0:644" ]] || die "The Core helper ownership stamp is unsafe."
  installed_hash="$(sha256sum "$HELPER_PATH" | awk '{print $1}')"
  recorded_hash="$(cat "$STAMP_PATH")"
  [[ "$installed_hash" == "$recorded_hash" ]] || die "The existing Core helper differs from its ownership stamp."
elif [[ -e "$STAMP_PATH" || -L "$STAMP_PATH" ]]; then
  die "A Core helper ownership stamp exists without its helper binary."
fi

helper_tmp="$(mktemp /usr/local/libexec/.waterwall-manager-core.XXXXXX)"
stamp_tmp=""
sudoers_tmp=""
cleanup() {
  [[ -z "$helper_tmp" || ! -e "$helper_tmp" ]] || rm -f -- "$helper_tmp"
  [[ -z "$stamp_tmp" || ! -e "$stamp_tmp" ]] || rm -f -- "$stamp_tmp"
  [[ -z "$sudoers_tmp" || ! -e "$sudoers_tmp" ]] || rm -f -- "$sudoers_tmp"
}
trap cleanup EXIT

install -o root -g root -m 0750 "$HELPER_SOURCE" "$helper_tmp"
source_hash="$(sha256sum "$helper_tmp" | awk '{print $1}')"
mv -f -- "$helper_tmp" "$HELPER_PATH"
helper_tmp=""

stamp_tmp="$(mktemp /usr/local/libexec/.waterwall-manager-core.sha256.XXXXXX)"
printf '%s\n' "$source_hash" > "$stamp_tmp"
chown root:root "$stamp_tmp"
chmod 0644 "$stamp_tmp"
mv -f -- "$stamp_tmp" "$STAMP_PATH"
stamp_tmp=""

if [[ -e "$SUDOERS_PATH" || -L "$SUDOERS_PATH" ]]; then
  [[ -f "$SUDOERS_PATH" && ! -L "$SUDOERS_PATH" ]] || die "An unexpected sudoers file already occupies $SUDOERS_PATH."
  [[ "$(stat -c '%u:%a' "$SUDOERS_PATH")" == "0:440" ]] || die "The Core sudoers file ownership or mode is unexpected."
  [[ "$(cat "$SUDOERS_PATH")" == "$SUDOERS_RULE" ]] || die "The Core sudoers file contains an unexpected rule."
else
  sudoers_tmp="$(mktemp /etc/sudoers.d/.waterwall-manager-core.XXXXXX)"
  printf '%s\n' "$SUDOERS_RULE" > "$sudoers_tmp"
  chown root:root "$sudoers_tmp"
  chmod 0440 "$sudoers_tmp"
  visudo -cf "$sudoers_tmp" >/dev/null || die "The restricted Core sudoers rule did not pass visudo validation."
  mv -f -- "$sudoers_tmp" "$SUDOERS_PATH"
  sudoers_tmp=""
fi

visudo -c -f "$SUDOERS_PATH" >/dev/null || die "The installed Core sudoers rule is invalid."
trap - EXIT
printf '[WaterWall Manager Core helper] Installed restricted helper and sudoers rule.\n'
