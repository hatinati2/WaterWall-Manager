#!/usr/bin/env bash
# Sourced by the WaterWall Manager installer.
# Prompts for the one administrator and creates an HTTP panel secret path.

wm_prompt_admin_settings() {
  local tty_fd username password confirmation
  set +x

  if ! exec {tty_fd}<>/dev/tty 2>/dev/null; then
    printf '%s\n' "Cannot ask for admin credentials: no controlling terminal is available." >&2
    return 2
  fi

  while true; do
    printf '%s' "Panel admin username (3-32 letters, numbers, . _ -): " >&"$tty_fd"
    IFS= read -r username <&"$tty_fd" || {
      exec {tty_fd}>&-
        return 2
    }
    if [[ "$username" =~ ^[A-Za-z0-9_.-]{3,32}$ ]]; then
      break
    fi
    printf '%s\n' "Use 3-32 letters, numbers, dots, underscores or hyphens." >&"$tty_fd"
  done

  while true; do
    printf '%s' "Panel admin password (at least 12 characters): " >&"$tty_fd"
    IFS= read -r -s password <&"$tty_fd" || {
      exec {tty_fd}>&-
        return 2
    }
    printf '\n' >&"$tty_fd"
    if (( ${#password} < 12 )); then
      printf '%s\n' "Password must contain at least 12 characters." >&"$tty_fd"
      continue
    fi
    printf '%s' "Repeat panel admin password: " >&"$tty_fd"
    IFS= read -r -s confirmation <&"$tty_fd" || {
      exec {tty_fd}>&-
        return 2
    }
    printf '\n' >&"$tty_fd"
    if [[ "$password" == "$confirmation" ]]; then
      break
    fi
    printf '%s\n' "Passwords do not match. Try again." >&"$tty_fd"
  done

  WM_ADMIN_USERNAME="$username"
  WM_ADMIN_PASSWORD_HASH="$(
    printf '%s' "$password" | python3 -c '
import base64, hashlib, secrets, sys
password = sys.stdin.buffer.read()
salt = secrets.token_bytes(16)
digest = hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)
enc = lambda value: base64.urlsafe_b64encode(value).decode("ascii")
print("scrypt$16384$8$1$" + enc(salt) + "$" + enc(digest))
'
  )"
  unset password confirmation
  if [[ -z "$WM_ADMIN_PASSWORD_HASH" ]]; then
    exec {tty_fd}>&-
    printf '%s\n' "Could not hash the admin password." >&2
    return 2
  fi

  WM_PANEL_BASE_PATH="/$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
  WM_PANEL_SESSION_SECRET="$(python3 -c 'import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(48)).decode("ascii"))')"
  if [[ -z "$WM_PANEL_BASE_PATH" || -z "$WM_PANEL_SESSION_SECRET" ]]; then
    exec {tty_fd}>&-
    printf '%s\n' "Could not generate panel secrets." >&2
    return 2
  fi

  exec {tty_fd}>&-
  export WM_ADMIN_USERNAME WM_ADMIN_PASSWORD_HASH WM_PANEL_BASE_PATH WM_PANEL_SESSION_SECRET
}

wm_write_admin_environment() {
  set +x
  local destination="$1" directory temporary
  [[ -n "$destination" ]] || return 2
  directory="$(dirname "$destination")"
  install -d -m 700 "$directory"
  umask 077
  temporary="$(mktemp "${destination}.tmp.XXXXXX")" || return 1
  {
    printf 'WATERWALL_MANAGER_PORT=%s\n' "$WM_PANEL_HTTP_PORT"
    printf 'WATERWALL_MANAGER_ADMIN_USERNAME=%s\n' "$WM_ADMIN_USERNAME"
    printf 'WATERWALL_MANAGER_ADMIN_PASSWORD_HASH=%s\n' "$WM_ADMIN_PASSWORD_HASH"
    printf 'WATERWALL_MANAGER_BASE_PATH=%s\n' "$WM_PANEL_BASE_PATH"
    printf 'WATERWALL_MANAGER_SESSION_SECRET=%s\n' "$WM_PANEL_SESSION_SECRET"
  } >"$temporary" || {
    rm -f "$temporary"
    return 1
  }
  chmod 600 "$temporary"
  mv -f "$temporary" "$destination"
}


# Call this after sourcing scripts/lib/panel-port.sh.
wm_prompt_panel_install_settings() {
  if ! declare -F wm_prompt_panel_http_port >/dev/null 2>&1; then
    printf '%s\n' "Source scripts/lib/panel-port.sh before requesting panel settings." >&2
    return 2
  fi

  # Keep the interactive prompt in the current shell. Command substitution
  # would run it in a background subshell and may stop terminal reads with
  # SIGTTIN.
  wm_prompt_panel_http_port || return $?
  if [[ -z "${WM_PANEL_HTTP_PORT:-}" ]]; then
    printf '%s\n' "The panel port prompt did not set a port." >&2
    return 2
  fi

  wm_prompt_admin_settings || return $?
  export WM_PANEL_HTTP_PORT
}


wm_print_panel_access_details() {
  printf '\n'
  printf 'Panel URL: http://SERVER_IP:%s%s\n' "$WM_PANEL_HTTP_PORT" "$WM_PANEL_BASE_PATH"
  printf 'Replace SERVER_IP with this server public or VPN address.\n'
  printf 'Admin username: %s\n' "$WM_ADMIN_USERNAME"
  printf 'The password is the one entered during installation.\n'
}
