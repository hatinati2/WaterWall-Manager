#!/usr/bin/env bash
# Install the root-owned Core lifecycle helper behind a local, peer-checked
# systemd socket. The unprivileged panel never receives direct sudo permission.
set -Eeuo pipefail
set +x
umask 077

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPOSITORY_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly HELPER_SOURCE="${REPOSITORY_ROOT}/scripts/libexec/waterwall-manager-core"
readonly HELPER_PATH="/usr/local/libexec/waterwall-manager-core"
readonly HELPER_STAMP="/usr/local/libexec/waterwall-manager-core.sha256"
readonly BRIDGE_SOURCE="${REPOSITORY_ROOT}/scripts/libexec/waterwall-manager-core-bridge"
readonly BRIDGE_PATH="/usr/local/libexec/waterwall-manager-core-bridge"
readonly BRIDGE_STAMP="/usr/local/libexec/waterwall-manager-core-bridge.sha256"
readonly SOCKET_UNIT_SOURCE="${REPOSITORY_ROOT}/deploy/systemd/waterwall-manager-core-helper.socket"
readonly SOCKET_UNIT="/etc/systemd/system/waterwall-manager-core-helper.socket"
readonly SERVICE_UNIT_SOURCE="${REPOSITORY_ROOT}/deploy/systemd/waterwall-manager-core-helper@.service"
readonly SERVICE_UNIT="/etc/systemd/system/waterwall-manager-core-helper@.service"
readonly SOCKET_NAME="waterwall-manager-core-helper.socket"
readonly SOCKET_UNIT_STAMP="/usr/local/libexec/waterwall-manager-core-helper.socket.sha256"
readonly SERVICE_UNIT_STAMP="/usr/local/libexec/waterwall-manager-core-helper@.service.sha256"
readonly LEGACY_SUDOERS="/etc/sudoers.d/waterwall-manager-core"
readonly LEGACY_SUDOERS_RULE="waterwall-manager ALL=(root) NOPASSWD: /usr/local/libexec/waterwall-manager-core *"

die() { printf '[WaterWall Manager Core helper] ERROR: %s\n' "$*" >&2; exit 1; }

HELPER_ONLY=0
if [[ "$#" -eq 1 && "$1" == "--helper-only" ]]; then
  HELPER_ONLY=1
elif [[ "$#" -ne 0 ]]; then
  die "Unexpected argument. Use --helper-only to refresh only the restricted Core helper."
fi

[[ "$(id -u)" -eq 0 ]] || die "Run as root."
getent passwd waterwall-manager >/dev/null 2>&1 || die "The Manager service account does not exist."
for command_name in install stat sha256sum mktemp getent; do
  command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
done
if (( HELPER_ONLY == 0 )); then
  for command_name in visudo systemctl cmp; do
    command -v "$command_name" >/dev/null 2>&1 || die "$command_name is required."
  done
fi
source_files=("$HELPER_SOURCE")
if (( HELPER_ONLY == 0 )); then
  source_files+=("$BRIDGE_SOURCE" "$SOCKET_UNIT_SOURCE" "$SERVICE_UNIT_SOURCE")
fi
for source_file in "${source_files[@]}"; do
  [[ -f "$source_file" && ! -L "$source_file" ]] || die "A Core helper source or unit file is missing or unsafe: $source_file"
done
assert_root_directory() {
  local directory="$1" owner mode
  [[ -d "$directory" && ! -L "$directory" ]] || die "$directory is missing or is not a real directory."
  read -r owner mode < <(stat -c '%u %a' "$directory")
  [[ "$owner" == "0" ]] || die "$directory is not root-owned."
  [[ "$mode" =~ ^[0-7]{3,4}$ ]] || die "$directory has an invalid permission mode."
  (( (8#$mode & 022) == 0 )) || die "$directory is writable by a non-root account."
}

assert_root_directory /usr/local
if (( HELPER_ONLY == 0 )); then
  assert_root_directory /etc/systemd/system
fi

if [[ -e /usr/local/libexec || -L /usr/local/libexec ]]; then
  assert_root_directory /usr/local/libexec
else
  install -d -o root -g root -m 0755 /usr/local/libexec
  assert_root_directory /usr/local/libexec
fi

install_verified_executable() {
  local source_file="$1" destination="$2" stamp="$3"
  local temporary stamp_temporary source_hash
  if [[ -e "$destination" || -L "$destination" ]]; then
    [[ -f "$destination" && ! -L "$destination" ]] || die "An unexpected file occupies $destination."
    [[ -f "$stamp" && ! -L "$stamp" ]] || die "The existing executable has no trusted ownership stamp: $destination"
    [[ "$(stat -c '%u:%a' "$destination")" == "0:750" ]] || die "The executable ownership or mode is unexpected: $destination"
    [[ "$(stat -c '%u:%a' "$stamp")" == "0:644" ]] || die "The executable stamp ownership or mode is unexpected: $stamp"
    [[ "$(sha256sum "$destination" | awk '{print $1}')" == "$(cat "$stamp")" ]] \
      || die "The existing executable differs from its ownership stamp: $destination"
  elif [[ -e "$stamp" || -L "$stamp" ]]; then
    [[ -f "$stamp" && ! -L "$stamp" ]] || die "An orphan executable ownership stamp is unsafe: $stamp"
    [[ "$(stat -c '%u:%a' "$stamp")" == "0:644" ]] || die "An orphan executable ownership stamp has unexpected ownership or mode: $stamp"
    source_hash="$(sha256sum "$source_file" | awk '{print $1}')"
    recorded_hash="$(cat "$stamp")"
    [[ "$recorded_hash" == "$source_hash" ]] \
      || die "An orphan executable ownership stamp does not match the current source: $stamp"
  fi

  temporary="$(mktemp /usr/local/libexec/.waterwall-manager-helper.XXXXXX)"
  stamp_temporary=""
  install -o root -g root -m 0750 "$source_file" "$temporary"
  source_hash="$(sha256sum "$temporary" | awk '{print $1}')"
  mv -f -- "$temporary" "$destination"

  stamp_temporary="$(mktemp /usr/local/libexec/.waterwall-manager-helper-stamp.XXXXXX)"
  printf '%s\n' "$source_hash" > "$stamp_temporary"
  chown root:root "$stamp_temporary"
  chmod 0644 "$stamp_temporary"
  mv -f -- "$stamp_temporary" "$stamp"
}

install_verified_unit() {
  local source_file="$1" destination="$2" stamp="$3"
  local temporary stamp_temporary source_hash installed_hash recorded_hash
  if [[ -e "$destination" || -L "$destination" ]]; then
    [[ -f "$destination" && ! -L "$destination" ]] || die "An unexpected systemd unit occupies $destination."
    [[ "$(stat -c '%u:%a' "$destination")" == "0:644" ]] || die "The systemd unit ownership or mode is unexpected: $destination"
    if [[ -e "$stamp" || -L "$stamp" ]]; then
      [[ -f "$stamp" && ! -L "$stamp" ]] || die "The systemd unit ownership stamp is unexpected: $stamp"
      [[ "$(stat -c '%u:%a' "$stamp")" == "0:644" ]] || die "The systemd unit stamp ownership or mode is unexpected: $stamp"
      installed_hash="$(sha256sum "$destination" | awk '{print $1}')"
      recorded_hash="$(cat "$stamp")"
      [[ "$installed_hash" == "$recorded_hash" ]] || die "The installed systemd unit differs from its ownership stamp: $destination"
    else
      # Bootstrap only an exact canonical unit from the pre-stamp installer.
      cmp -s "$source_file" "$destination" || die "The existing systemd unit has no trusted ownership stamp: $destination"
    fi
  elif [[ -e "$stamp" || -L "$stamp" ]]; then
    [[ -f "$stamp" && ! -L "$stamp" ]] || die "An orphan systemd unit ownership stamp is unsafe: $stamp"
    [[ "$(stat -c '%u:%a' "$stamp")" == "0:644" ]] || die "An orphan systemd unit ownership stamp has unexpected ownership or mode: $stamp"
    source_hash="$(sha256sum "$source_file" | awk '{print $1}')"
    recorded_hash="$(cat "$stamp")"
    [[ "$recorded_hash" == "$source_hash" ]] \
      || die "An orphan systemd unit ownership stamp does not match the current source: $stamp"
  fi

  temporary="$(mktemp /etc/systemd/system/.waterwall-manager-core-helper.XXXXXX)"
  install -o root -g root -m 0644 "$source_file" "$temporary"
  source_hash="$(sha256sum "$temporary" | awk '{print $1}')"
  mv -f -- "$temporary" "$destination"

  stamp_temporary="$(mktemp /usr/local/libexec/.waterwall-manager-core-unit-stamp.XXXXXX)"
  printf '%s\n' "$source_hash" > "$stamp_temporary"
  chown root:root "$stamp_temporary"
  chmod 0644 "$stamp_temporary"
  mv -f -- "$stamp_temporary" "$stamp"
}

printf '[WaterWall Manager Core helper] Installing the verified root-owned helper.\n'
install_verified_executable "$HELPER_SOURCE" "$HELPER_PATH" "$HELPER_STAMP"

if (( HELPER_ONLY == 1 )); then
  printf '[WaterWall Manager Core helper] Helper-only refresh completed; no Core service, systemd unit, socket, bridge or sudoers rule was changed.\n'
  exit 0
fi

printf '[WaterWall Manager Core helper] Installing the peer-checked bridge and systemd units.\n'
install_verified_executable "$BRIDGE_SOURCE" "$BRIDGE_PATH" "$BRIDGE_STAMP"
install_verified_unit "$SOCKET_UNIT_SOURCE" "$SOCKET_UNIT" "$SOCKET_UNIT_STAMP"
install_verified_unit "$SERVICE_UNIT_SOURCE" "$SERVICE_UNIT" "$SERVICE_UNIT_STAMP"

# Remove only the exact legacy permission previously created by this Manager.
# Never alter another sudoers file or a locally customized rule.
if [[ -e "$LEGACY_SUDOERS" || -L "$LEGACY_SUDOERS" ]]; then
  [[ -f "$LEGACY_SUDOERS" && ! -L "$LEGACY_SUDOERS" ]] || die "The legacy Manager sudoers path is unexpected."
  [[ "$(stat -c '%u:%a' "$LEGACY_SUDOERS")" == "0:440" ]] || die "The legacy Manager sudoers file ownership or mode is unexpected."
  [[ "$(cat "$LEGACY_SUDOERS")" == "$LEGACY_SUDOERS_RULE" ]] || die "The legacy Manager sudoers file contains an unexpected rule."
  visudo -c -f "$LEGACY_SUDOERS" >/dev/null || die "The legacy Manager sudoers rule is invalid."
fi
# This installer does not modify global sudoers configuration.
# Validate only the exact legacy Manager rule above, when present.
# Unrelated host entries (for example, a pre-existing Hiddify sudoers file)
# must not block Manager systemd setup.

systemctl daemon-reload
systemctl enable --now "$SOCKET_NAME" || die "The Manager Core helper socket could not be enabled."
systemctl is-active --quiet "$SOCKET_NAME" || die "The Manager Core helper socket is not active."

# Migrate only the exact legacy Manager-owned Core unit. This updates its
# executable path to match the current symlink and never restarts the service.
printf '[WaterWall Manager Core helper] Checking the Manager-owned Core unit path.\\n'
"$HELPER_PATH" migrate-unit

# Removing an already-validated include cannot invalidate the remaining sudoers
# syntax. Do not run a failing global check after deleting the rollback path.
if [[ -e "$LEGACY_SUDOERS" ]]; then
  rm -f -- "$LEGACY_SUDOERS"
fi

printf '[WaterWall Manager Core helper] The restricted local Core helper socket is active.\n'
