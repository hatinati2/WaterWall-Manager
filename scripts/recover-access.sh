#!/usr/bin/env bash
# Show panel access details or securely reset the single administrator password.

set -Eeuo pipefail
set +x
umask 077

readonly ENV_DIR="/etc/waterwall-manager"
readonly ENV_FILE="$ENV_DIR/manager.env"
readonly SERVICE_NAME="waterwall-manager.service"
readonly LOCK_FILE="/run/lock/waterwall-manager-maintenance.lock"

log() { printf '[WaterWall Manager access] %s\n' "$*"; }
die() { printf '[WaterWall Manager access] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Recover WaterWall Manager panel access.

Show the current panel address and administrator username:
  sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh show

Set a new administrator password (the old password cannot be recovered):
  sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh reset-password

The password is stored only as a scrypt hash. Resetting it also rotates the
session signing secret, which logs out existing panel sessions. The panel URL,
secret path, port and administrator username are preserved.

This command never prints the password hash or session signing secret.
It does not change WaterWall services, tunnel configs, firewall rules or ports.
EOF
}

[[ "$(id -u)" -eq 0 ]] || die "Run this command as root (sudo)."
[[ "$#" -eq 1 ]] || { usage >&2; exit 2; }

case "$1" in
  show|reset-password) ACTION="$1" ;;
  --help|-h) usage; exit 0 ;;
  *) usage >&2; die "Choose show or reset-password." ;;
esac

for name in python3 systemctl stat getent flock mktemp cp chmod chown mv hostname install rm cat; do
  command -v "$name" >/dev/null 2>&1 || die "$name is required."
done

[[ -d /run/lock && ! -L /run/lock ]] || die "The system lock directory is unavailable."
if [[ ! -e "$LOCK_FILE" ]]; then
  install -o root -g root -m 0600 /dev/null "$LOCK_FILE"
fi
[[ -f "$LOCK_FILE" && ! -L "$LOCK_FILE" ]] || die "The Manager maintenance lock is unsafe."
[[ "$(stat -c '%u:%a' "$LOCK_FILE")" == "0:600" ]] || die "The Manager maintenance lock must be root-owned with mode 0600."
exec 9>>"$LOCK_FILE"
flock -n 9 || die "Another Manager install, upgrade, uninstall or recovery operation is running."

[[ -d "$ENV_DIR" && ! -L "$ENV_DIR" ]] || die "The Manager settings directory is missing or unsafe."
[[ -f "$ENV_FILE" && ! -L "$ENV_FILE" ]] || die "The Manager environment file is missing or unsafe."
[[ "$(stat -c '%u' "$ENV_DIR")" == "0" ]] || die "The Manager settings directory is not root-owned."
[[ "$(stat -c '%u' "$ENV_FILE")" == "0" ]] || die "The Manager environment file is not root-owned."

group_record="$(getent group waterwall-manager)" || die "The waterwall-manager service group is missing."
IFS=: read -r group_name _ group_gid _ <<<"$group_record"
[[ "$group_name" == "waterwall-manager" && "$group_gid" =~ ^[0-9]+$ ]] || die "The Manager service group is invalid."
[[ "$(stat -c '%g:%a' "$ENV_DIR")" == "$group_gid:750" ]] || die "The Manager settings directory has unexpected group ownership or permissions."

ENV_MODE="$(stat -c '%a' "$ENV_FILE")"
ENV_GID="$(stat -c '%g' "$ENV_FILE")"
[[ "$ENV_MODE" == "600" || "$ENV_MODE" == "640" ]] || die "The Manager environment file must have mode 0600 or 0640."
if [[ "$ENV_MODE" == "640" ]]; then
  [[ "$ENV_GID" == "$group_gid" ]] || die "The Manager environment file has unexpected group ownership."
fi

settings="$(python3 - "$ENV_FILE" <<'PY'
import re
import stat
import sys
from pathlib import Path

path = Path(sys.argv[1])
try:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise ValueError
    text = path.read_text(encoding="utf-8")
except (OSError, UnicodeError, ValueError):
    raise SystemExit("The Manager environment file is not a readable regular file.")

wanted = {
    "WATERWALL_MANAGER_PORT",
    "WATERWALL_MANAGER_ADMIN_USERNAME",
    "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH",
    "WATERWALL_MANAGER_BASE_PATH",
    "WATERWALL_MANAGER_SESSION_SECRET",
}
values = {}
for line in text.splitlines():
    key, separator, value = line.partition("=")
    if separator and key in wanted:
        if key in values:
            raise SystemExit("The Manager environment file contains duplicate settings.")
        values[key] = value

port = values.get("WATERWALL_MANAGER_PORT", "")
username = values.get("WATERWALL_MANAGER_ADMIN_USERNAME", "")
password_hash = values.get("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", "")
base_path = values.get("WATERWALL_MANAGER_BASE_PATH", "")
session_secret = values.get("WATERWALL_MANAGER_SESSION_SECRET", "")

if not port.isascii() or not port.isdigit() or not 1024 <= int(port) <= 65535:
    raise SystemExit("The configured panel port is invalid.")
if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
    raise SystemExit("The configured administrator username is invalid.")
if not re.fullmatch(r"/[A-Za-z0-9_-]{32,100}", base_path):
    raise SystemExit("The configured panel URL path is invalid.")
if not password_hash.startswith("scrypt$16384$8$1$"):
    raise SystemExit("The configured administrator password hash is missing or unsupported.")
try:
    import base64
    decoded_secret = base64.urlsafe_b64decode(session_secret.encode("ascii"))
except (ValueError, UnicodeError):
    raise SystemExit("The configured session signing secret is invalid.")
if len(decoded_secret) < 32:
    raise SystemExit("The configured session signing secret is invalid.")

print(f"{int(port)}\t{username}\t{base_path}")
PY
)" || die "Could not read valid panel access settings."
IFS=$'\t' read -r PANEL_PORT ADMIN_USERNAME PANEL_BASE_PATH <<<"$settings"

case "$ACTION" in
  show)
    printf 'Panel URL: http://SERVER_IP:%s%s\n' "$PANEL_PORT" "$PANEL_BASE_PATH"
    printf 'Admin username: %s\n' "$ADMIN_USERNAME"
    printf 'Panel TCP port: %s\n' "$PANEL_PORT"
    local_addresses="$(hostname -I 2>/dev/null || true)"
    if [[ -n "$local_addresses" ]]; then
      printf 'Detected server IP addresses: %s\n' "$local_addresses"
    else
      printf 'Server IP address: not detected; use the public or VPN IP of this server.\n'
    fi
    printf 'Replace SERVER_IP with the public IP, VPN IP or DNS name used to reach this server.\n'
    printf 'Password: not retrievable (only a secure hash is stored).\n'
    printf 'To set a new password: sudo bash /opt/waterwall-manager/source/scripts/recover-access.sh reset-password\n'
    printf 'Security: the URL path is a secret; do not share it publicly.\n'
    ;;

  reset-password)
    [[ -f "/etc/systemd/system/$SERVICE_NAME" && ! -L "/etc/systemd/system/$SERVICE_NAME" ]] \
      || die "The Manager systemd service unit is missing or unsafe."
    tty_fd=""
    password=""
    confirmation=""
    password_hash=""
    new_session_secret=""
    backup_file=""
    if ! exec {tty_fd}<>/dev/tty 2>/dev/null; then
      die "Password reset requires an interactive terminal."
    fi

    while true; do
      printf '%s' "New panel admin password (at least 12 characters): " >&"$tty_fd"
      IFS= read -r -s password <&"$tty_fd" || {
        exec {tty_fd}>&-
        die "Could not read the new password."
      }
      printf '\n' >&"$tty_fd"
      if (( ${#password} < 12 || ${#password} > 1024 )); then
        printf '%s\n' "Password must contain 12-1024 characters." >&"$tty_fd"
        unset password
        continue
      fi

      printf '%s' "Repeat new panel admin password: " >&"$tty_fd"
      IFS= read -r -s confirmation <&"$tty_fd" || {
        exec {tty_fd}>&-
        unset password
        die "Could not read the password confirmation."
      }
      printf '\n' >&"$tty_fd"
      if [[ "$password" == "$confirmation" ]]; then
        break
      fi
      printf '%s\n' "Passwords do not match. Try again." >&"$tty_fd"
      unset password confirmation
    done
    exec {tty_fd}>&-
    unset confirmation

    password_hash="$(printf '%s' "$password" | python3 -c '
import base64, hashlib, secrets, sys
password = sys.stdin.buffer.read()
salt = secrets.token_bytes(16)
digest = hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)
encode = lambda value: base64.urlsafe_b64encode(value).decode("ascii")
print("scrypt$16384$8$1$" + encode(salt) + "$" + encode(digest))
')" || die "Could not hash the new password."
    unset password
    [[ "$password_hash" == scrypt\$16384\$8\$1\$* ]] || die "The new password hash could not be created."

    new_session_secret="$(python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(48)).decode("ascii"))')" \
      || die "Could not generate a new session signing secret."
    backup_file="$(mktemp /run/waterwall-manager-access-recovery.XXXXXX)"
    cp -- "$ENV_FILE" "$backup_file"
    chmod 0600 "$backup_file"

    printf '%s\n%s\n' "$password_hash" "$new_session_secret" | python3 -c '
import os
import stat
import sys
import tempfile
from pathlib import Path

path = Path(sys.argv[1])
replacement_lines = sys.stdin.buffer.read().splitlines()
if len(replacement_lines) != 2:
    raise SystemExit("Invalid recovery input.")
try:
    password_hash, session_secret = (item.decode("ascii") for item in replacement_lines)
except UnicodeError:
    raise SystemExit("Invalid recovery input.")
if not password_hash.startswith("scrypt$16384$8$1$") or len(session_secret) < 40:
    raise SystemExit("Invalid recovery input.")

flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
descriptor = os.open(path, flags)
temporary = None
try:
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise SystemExit("The Manager environment file metadata changed.")
    with os.fdopen(descriptor, "rb", closefd=False) as handle:
        original = handle.read(64 * 1024 + 1)
    if len(original) > 64 * 1024:
        raise SystemExit("The Manager environment file is unexpectedly large.")
    text = original.decode("utf-8")
    replacements = {
        "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH": password_hash,
        "WATERWALL_MANAGER_SESSION_SECRET": session_secret,
    }
    found = {key: 0 for key in replacements}
    output = []
    for line in text.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        key, separator, _ = content.partition("=")
        if separator and key in replacements:
            found[key] += 1
            ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
            output.append(f"{key}={replacements[key]}{ending}")
        else:
            output.append(line)
    if any(count != 1 for count in found.values()):
        raise SystemExit("Expected authentication settings are missing or duplicated.")

    parent_info = path.parent.stat()
    if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0:
        raise SystemExit("The Manager settings directory is not safe.")
    fd, temporary = tempfile.mkstemp(prefix=".manager.env.recovery.", dir=path.parent)
    os.fchown(fd, info.st_uid, info.st_gid)
    os.fchmod(fd, stat.S_IMODE(info.st_mode))
    with os.fdopen(fd, "wb") as handle:
        handle.write("".join(output).encode("utf-8"))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    temporary = None
    directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
finally:
    os.close(descriptor)
    if temporary is not None:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
' "$ENV_FILE" || {
      rm -f -- "$backup_file"
      die "Could not safely update the Manager authentication settings."
    }

    if systemctl is-active --quiet "$SERVICE_NAME"; then
      if systemctl restart "$SERVICE_NAME" && systemctl is-active --quiet "$SERVICE_NAME"; then
        rm -f -- "$backup_file"
        log "Administrator password was reset successfully."
        log "The session signing secret was rotated; existing panel sessions are invalid."
        log "Admin username remains: $ADMIN_USERNAME"
        log "Panel URL remains: http://SERVER_IP:$PANEL_PORT$PANEL_BASE_PATH"
      else
        log "Manager service restart failed; restoring the previous authentication settings."
        restore_file="$(mktemp "$ENV_DIR/.manager.env.restore.XXXXXX")"
        cat "$backup_file" >"$restore_file"
        chown "root:$ENV_GID" "$restore_file"
        chmod "$ENV_MODE" "$restore_file"
        mv -f -- "$restore_file" "$ENV_FILE"
        if systemctl restart "$SERVICE_NAME" && systemctl is-active --quiet "$SERVICE_NAME"; then
          rm -f -- "$backup_file"
          die "Password reset was rolled back because the Manager service could not restart."
        fi
        printf '[WaterWall Manager access] CRITICAL: restore could not be verified. Preserve %s and inspect the Manager service.\n' "$backup_file" >&2
        exit 1
      fi
    else
      rm -f -- "$backup_file"
      log "New administrator password was saved."
      log "The Manager service was inactive, so it was not started automatically."
      log "Start it after checking the service configuration: sudo systemctl start $SERVICE_NAME"
      log "Admin username remains: $ADMIN_USERNAME"
      log "Panel URL remains: http://SERVER_IP:$PANEL_PORT$PANEL_BASE_PATH"
    fi
    ;;
esac
