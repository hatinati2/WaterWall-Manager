#!/usr/bin/env python3
"""Destructive uninstall acceptance tests, restricted to disposable GitHub runners."""

from __future__ import annotations

import hashlib
import os
import pty
import select
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UNINSTALL = ROOT / "scripts" / "uninstall.sh"
ACCOUNT = "waterwall-manager"
GROUP = "waterwall-manager"
REPOSITORY = "https://github.com/hatinati2/WaterWall-Manager.git"

INSTALL_ROOT = Path("/opt/waterwall-manager")
SOURCE_DIR = INSTALL_ROOT / "source"
VENV_DIR = INSTALL_ROOT / "venv"
ENV_DIR = Path("/etc/waterwall-manager")
ENV_FILE = ENV_DIR / "manager.env"
STATE_DIR = Path("/var/lib/waterwall-manager")
BACKUP_STATE_DIR = Path("/var/lib/waterwall-manager-backups")
SERVICE_FILE = Path("/etc/systemd/system/waterwall-manager.service")
AGENT_SERVICE_FILE = Path("/etc/systemd/system/waterwall-manager-agent.service")
AGENT_SERVICE_STAMP = Path("/usr/local/libexec/waterwall-manager-agent.service.sha256")
AGENT_UNIT_CONTENT = (ROOT / "deploy/systemd/waterwall-manager-agent.service").read_bytes()
BACKUP_ROOT = Path("/var/backups/waterwall-manager")
CORE_HELPER = Path("/usr/local/libexec/waterwall-manager-core")
CORE_HELPER_STAMP = Path("/usr/local/libexec/waterwall-manager-core.sha256")
CORE_BRIDGE = Path("/usr/local/libexec/waterwall-manager-core-bridge")
CORE_BRIDGE_STAMP = Path("/usr/local/libexec/waterwall-manager-core-bridge.sha256")
CORE_HELPER_SOCKET_UNIT = Path("/etc/systemd/system/waterwall-manager-core-helper.socket")
CORE_HELPER_SOCKET_STAMP = Path("/usr/local/libexec/waterwall-manager-core-helper.socket.sha256")
CORE_HELPER_SERVICE_UNIT = Path("/etc/systemd/system/waterwall-manager-core-helper@.service")
CORE_HELPER_SERVICE_STAMP = Path("/usr/local/libexec/waterwall-manager-core-helper@.service.sha256")
CORE_HELPER_SOCKET_SOURCE = (ROOT / "deploy/systemd/waterwall-manager-core-helper.socket").read_bytes()
CORE_HELPER_SERVICE_SOURCE = (ROOT / "deploy/systemd/waterwall-manager-core-helper@.service").read_bytes()
CORE_BRIDGE_SOURCE = (ROOT / "scripts/libexec/waterwall-manager-core-bridge").read_bytes()
CORE_SUDOERS = Path("/etc/sudoers.d/waterwall-manager-core")
HIDDIFY_SUDOERS = Path("/etc/sudoers.d/hiddify")
MANUAL_TUNNEL_UNIT = Path("/etc/systemd/system/waterwall-telegram-proxy-manual.service")
CORE_RUNTIME_ROOT = Path("/var/lib/waterwall-manager-core")
CORE_RUNTIME_UNIT = Path("/etc/systemd/system/waterwall-manager-core.service")
CORE_INSTALL_ROOT = Path("/opt/waterwall-manager-core")
CORE_CONFIG_ROOT = Path("/etc/waterwall-manager-core")
CORE_LOG_ROOT = Path("/var/log/waterwall-manager-core")
UNRELATED_OPT = Path("/opt/waterwall-unmanaged-fixture")
UNRELATED_STATE = Path("/var/lib/waterwall-unmanaged-fixture")
UNRELATED_UNIT = Path("/etc/systemd/system/unrelated-tunnel-fixture.service")
LOCK_FILE = Path("/run/lock/waterwall-manager-maintenance.lock")

MANAGER_UNIT = f"""[Unit]
Description=WaterWall Manager fixture
After=network.target

[Service]
Type=simple
User={ACCOUNT}
Group={GROUP}
WorkingDirectory={SOURCE_DIR}/backend
EnvironmentFile={ENV_FILE}
Environment=WATERWALL_MANAGER_FRONTEND_DIR={SOURCE_DIR}/frontend/dist
Environment=WATERWALL_MANAGER_STATE_DIR={STATE_DIR}
Environment=WATERWALL_MANAGER_BACKUP_DIR=/var/lib/waterwall-manager-backups
ExecStart={VENV_DIR}/bin/python -m waterwall_manager.server
StateDirectory=waterwall-manager waterwall-manager-backups

[Install]
WantedBy=multi-user.target
""".encode()


def run(command: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, check=False,
                          timeout=40, env=env)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def account_exists() -> bool:
    return run(["getent", "passwd", ACCOUNT]).returncode == 0


def group_exists() -> bool:
    return run(["getent", "group", GROUP]).returncode == 0


class HostFixture:
    def __init__(self, *, with_core_runtime: bool, with_agent_listener: bool = False,
                 partial_install: bool = False) -> None:
        self.with_core_runtime = with_core_runtime
        self.with_agent_listener = with_agent_listener
        self.partial_install = partial_install
        self.temp_root = Path(tempfile.mkdtemp(prefix="wm-uninstall-acceptance-", dir="/tmp"))
        self.mock_bin = self.temp_root / "bin"
        self.test_state = self.temp_root / "state"
        self.created_dirs: list[Path] = []
        self.original_path = os.environ["PATH"]

    def _mkdir(self, path: Path, mode: int = 0o755) -> None:
        missing: list[Path] = []
        current = path
        while not current.exists():
            missing.append(current)
            current = current.parent
        path.mkdir(parents=True, exist_ok=True, mode=mode)
        for directory in reversed(missing):
            if directory not in self.created_dirs:
                self.created_dirs.append(directory)

    def _write(self, path: Path, content: bytes, mode: int = 0o644) -> None:
        self._mkdir(path.parent)
        path.write_bytes(content)
        path.chmod(mode)

    def __enter__(self) -> "HostFixture":
        self._preflight()
        self._mkdir(self.mock_bin)
        self._mkdir(self.test_state)
        self._install_systemctl_double()
        self._create_manager_account()
        self._create_manager_installation()
        self._create_core_integration()
        self._create_unmanaged_sentinels()
        return self

    def _preflight(self) -> None:
        require(os.geteuid() == 0, "Run this integration test as root.")
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_OS") == "Linux",
                "Refusing destructive tests outside a disposable Linux GitHub Actions runner.")
        require(UNINSTALL.is_file(), f"Uninstaller not found: {UNINSTALL}")
        require(not account_exists(), f"Refusing to reuse existing {ACCOUNT} account.")
        require(not group_exists(), f"Refusing to reuse existing {GROUP} group.")

        targets = [
            INSTALL_ROOT, ENV_DIR, STATE_DIR, BACKUP_STATE_DIR, SERVICE_FILE, Path(str(SERVICE_FILE) + ".d"),
            AGENT_SERVICE_FILE, Path(str(AGENT_SERVICE_FILE) + ".d"), AGENT_SERVICE_STAMP,
            BACKUP_ROOT, CORE_HELPER, CORE_HELPER_STAMP, CORE_BRIDGE, CORE_BRIDGE_STAMP,
            CORE_HELPER_SOCKET_UNIT, CORE_HELPER_SOCKET_STAMP, CORE_HELPER_SERVICE_UNIT,
            CORE_HELPER_SERVICE_STAMP, CORE_SUDOERS, HIDDIFY_SUDOERS, MANUAL_TUNNEL_UNIT,
            CORE_RUNTIME_ROOT, CORE_RUNTIME_UNIT, CORE_INSTALL_ROOT, CORE_CONFIG_ROOT, CORE_LOG_ROOT,
            UNRELATED_OPT, UNRELATED_STATE, UNRELATED_UNIT, LOCK_FILE,
        ]
        for target in targets:
            require(not target.exists() and not target.is_symlink(),
                    f"Refusing to overwrite pre-existing fixture path: {target}")

        for parent in (Path("/opt"), Path("/etc"), Path("/var"), Path("/var/lib"),
                       Path("/var/backups"), Path("/run"), Path("/run/lock")):
            require(parent.is_dir() and not parent.is_symlink(), f"Unsafe system directory: {parent}")
            require(parent.stat().st_uid == 0, f"System directory is not root-owned: {parent}")

    def _install_systemctl_double(self) -> None:
        mock = self.mock_bin / "systemctl"
        script = r"""#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$WM_SYSTEMCTL_LOG"
if [[ "$1" == "__wm-test-probe" ]]; then
  printf 'fixture-systemctl-shim\n'
  exit 0
fi
case "$1" in
  show)
    case "$5" in
      waterwall-manager.service)
        [[ "$WM_PARTIAL_INSTALL" == "1" ]] && exit 90
        case "$3" in
          FragmentPath) printf '%s\n' "$WM_MANAGER_UNIT";;
          DropInPaths) printf '\n';;
          *) exit 91;;
        esac
        ;;
      waterwall-manager-agent.service)
        case "$3" in
          FragmentPath) printf '%s\n' "$WM_AGENT_UNIT";;
          DropInPaths) printf '\n';;
          *) exit 91;;
        esac
        ;;
      *) exit 94;;
    esac
    ;;
  is-active)
    case "$3" in
      waterwall-manager.service) [[ "$(cat "$WM_ACTIVE_FILE")" == active ]];;
      waterwall-manager-agent.service) [[ "$(cat "$WM_AGENT_ACTIVE_FILE")" == active ]];;
      waterwall-manager-core-helper.socket) [[ "$(cat "$WM_CORE_SOCKET_ACTIVE_FILE")" == active ]];;
      *) exit 95;;
    esac
    ;;
  is-enabled)
    case "$3" in
      waterwall-manager.service) [[ "$(cat "$WM_ENABLED_FILE")" == enabled ]];;
      waterwall-manager-agent.service) [[ "$(cat "$WM_AGENT_ENABLED_FILE")" == enabled ]];;
      waterwall-manager-core-helper.socket) [[ "$(cat "$WM_CORE_SOCKET_ENABLED_FILE")" == enabled ]];;
      *) exit 96;;
    esac
    ;;
  stop)
    case "$2" in
      waterwall-manager.service) printf inactive > "$WM_ACTIVE_FILE";;
      waterwall-manager-agent.service) printf inactive > "$WM_AGENT_ACTIVE_FILE";;
      waterwall-manager-core-helper.socket) printf inactive > "$WM_CORE_SOCKET_ACTIVE_FILE";;
      *) exit 97;;
    esac
    ;;
  start)
    case "$2" in
      waterwall-manager.service) printf active > "$WM_ACTIVE_FILE";;
      waterwall-manager-agent.service) printf active > "$WM_AGENT_ACTIVE_FILE";;
      waterwall-manager-core-helper.socket) printf active > "$WM_CORE_SOCKET_ACTIVE_FILE";;
      *) exit 98;;
    esac
    ;;
  disable)
    target="${@: -1}"
    case "$target" in
      waterwall-manager.service) printf disabled > "$WM_ENABLED_FILE";;
      waterwall-manager-agent.service) printf disabled > "$WM_AGENT_ENABLED_FILE";;
      waterwall-manager-core-helper.socket)
        printf disabled > "$WM_CORE_SOCKET_ENABLED_FILE"
        [[ " $* " == *" --now "* ]] && printf inactive > "$WM_CORE_SOCKET_ACTIVE_FILE"
        ;;
      *) exit 99;;
    esac
    ;;
  enable)
    case "$2" in
      waterwall-manager.service) printf enabled > "$WM_ENABLED_FILE";;
      waterwall-manager-agent.service) printf enabled > "$WM_AGENT_ENABLED_FILE";;
      waterwall-manager-core-helper.socket) printf enabled > "$WM_CORE_SOCKET_ENABLED_FILE";;
      *) exit 100;;
    esac
    ;;
  daemon-reload)
    if [[ -n "$WM_FAIL_RELOAD_ONCE" && -f "$WM_FAIL_RELOAD_ONCE" ]]; then
      rm -f -- "$WM_FAIL_RELOAD_ONCE"
      exit 92
    fi
    ;;
  *) printf 'Unexpected systemctl invocation: %s\n' "$*" >&2; exit 93;;
esac
"""
        self._write(mock, script.encode(), 0o755)
        self._write(self.test_state / "active", b"active")
        self._write(self.test_state / "enabled", b"enabled")
        self._write(
            self.test_state / "agent-active",
            b"active" if self.with_agent_listener else b"inactive",
        )
        self._write(
            self.test_state / "agent-enabled",
            b"enabled" if self.with_agent_listener else b"disabled",
        )
        self._write(self.test_state / "systemctl.log", b"")
        self._write(self.test_state / "core-socket-active", b"inactive")
        self._write(self.test_state / "core-socket-enabled", b"disabled")
        self._write(self.temp_root / "bash-env",
                    b'systemctl() { "$WM_SYSTEMCTL_BINARY" "$@"; }; export -f systemctl')

    def _create_manager_account(self) -> None:
        result = run([
            "useradd", "--system", "--no-create-home", "--home-dir", str(STATE_DIR),
            "--shell", "/usr/sbin/nologin", "--user-group", ACCOUNT,
        ])
        require(result.returncode == 0, f"Could not create fixture service account: {result.stderr}")
        record = run(["getent", "passwd", ACCOUNT]).stdout.strip().split(":")
        require(len(record) >= 7 and int(record[2]) < 1000, "Fixture account is not a system account.")

    def _create_manager_installation(self) -> None:
        self._mkdir(INSTALL_ROOT)
        self._mkdir(SOURCE_DIR / "backend")
        self._mkdir(SOURCE_DIR / "deploy" / "systemd")
        self._mkdir(VENV_DIR / "bin")
        self._mkdir(ENV_DIR, 0o700 if self.partial_install else 0o750)
        self._mkdir(STATE_DIR, 0o750 if self.partial_install else 0o700)

        self._write(SOURCE_DIR / "deploy" / "systemd" / "waterwall-manager.service", MANAGER_UNIT)
        if self.partial_install:
            self._write(SOURCE_DIR / "deploy" / "systemd" / "waterwall-manager-core-helper.socket",
                        CORE_HELPER_SOCKET_SOURCE)
            self._write(SOURCE_DIR / "deploy" / "systemd" / "waterwall-manager-core-helper@.service",
                        CORE_HELPER_SERVICE_SOURCE)
            self._write(SOURCE_DIR / "scripts" / "libexec" / "waterwall-manager-core-bridge",
                        CORE_BRIDGE_SOURCE, 0o755)
        self._write(
            SOURCE_DIR / "deploy" / "systemd" / "waterwall-manager-agent.service",
            AGENT_UNIT_CONTENT,
        )
        self._write(SOURCE_DIR / "backend" / "fixture.py", b"# disposable fixture\n")
        self._write(VENV_DIR / "bin" / "python", b"#!/bin/sh\nexit 0\n", 0o755)
        backup_cli = r"""#!/usr/bin/env bash
set -Eeuo pipefail
action="$1"
shift
if [[ "$action" == create ]]; then
  state_dir="/var/lib/waterwall-manager"
  state_identity="$(stat -c '%u:%g:%a' "$state_dir")"
  manager_identity="$(id -u waterwall-manager):$(id -g waterwall-manager):700"
  [[ "$state_identity" == "$manager_identity" ]] || {
    printf 'fixture backup rejected unsafe state directory metadata: %s\\n' "$state_identity" >&2
    exit 34
  }
  for name in .bash_logout .bashrc .cloud-locale-test.skip .profile; do
    path="$state_dir/$name"
    if [[ -e "$path" || -L "$path" ]]; then
      [[ -f "$path" && ! -L "$path" ]] || {
        printf 'fixture backup rejected unexpected home skeleton entry: %s\\n' "$path" >&2
        exit 35
      }
      file_identity="$(stat -c '%u:%g:%a' "$path")"
      expected_file_identity="$(id -u waterwall-manager):$(id -g waterwall-manager):600"
      [[ "$file_identity" == "$expected_file_identity" ]] || {
        printf 'fixture backup rejected unsafe home skeleton metadata: %s\\n' "$file_identity" >&2
        exit 36
      }
    fi
  done
  output=""
  while (($#)); do
    case "$1" in
      --output) output="$2"; shift 2;;
      *) shift;;
    esac
  done
  [[ "$WM_BACKUP_FAIL_CREATE" == 0 ]] || exit 31
  [[ -n "$output" ]]
  if [[ "$WM_BACKUP_TAR_OUTPUT" == 1 ]]; then
    tar -czf "$output" -T /dev/null
  else
    printf 'fixture-manager-backup\n' > "$output"
  fi
elif [[ "$action" == verify ]]; then
  [[ "$WM_BACKUP_FAIL_VERIFY" == 0 ]] || exit 32
  [[ $# -ge 1 && -s "$1" ]]
else
  exit 33
fi
"""
        self._write(VENV_DIR / "bin" / "waterwall-manager-backup", backup_cli.encode(), 0o755)
        self._write(ENV_FILE, b"WATERWALL_MANAGER_FIXTURE=true\n",
                    0o600 if self.partial_install else 0o640)
        if not self.partial_install:
            self._write(SERVICE_FILE, MANAGER_UNIT)
        if self.with_agent_listener:
            self._write(AGENT_SERVICE_FILE, AGENT_UNIT_CONTENT)
            agent_digest = hashlib.sha256(AGENT_UNIT_CONTENT).hexdigest().encode() + b"\n"
            self._write(AGENT_SERVICE_STAMP, agent_digest, 0o644)

        record = run(["getent", "passwd", ACCOUNT]).stdout.strip().split(":")
        uid, gid = int(record[2]), int(record[3])
        if not self.partial_install:
            self._mkdir(BACKUP_STATE_DIR, 0o700)
            manager_archive = BACKUP_STATE_DIR / "manager-20261211T180000Z-012345abcdef.tar.gz"
            self._write(manager_archive, b"fixture-private-manager-backup\n", 0o600)
            os.chown(manager_archive, uid, gid)
            os.chown(BACKUP_STATE_DIR, uid, gid)
            os.chmod(BACKUP_STATE_DIR, 0o700)
        if self.partial_install:
            for name in (".bash_logout", ".bashrc", ".cloud-locale-test.skip", ".profile"):
                skeleton = STATE_DIR / name
                self._write(skeleton, f"default {name}\\n".encode(), 0o644)
                os.chown(skeleton, uid, gid)
        os.chown(STATE_DIR, uid, gid)
        # Match the 0750 HOME_MODE default observed on affected Ubuntu hosts.
        os.chmod(STATE_DIR, 0o750 if self.partial_install else 0o700)
        if self.partial_install:
            os.chown(ENV_DIR, 0, 0)
            os.chown(ENV_FILE, 0, 0)
            os.chmod(ENV_DIR, 0o700)
            os.chmod(ENV_FILE, 0o600)
        else:
            os.chown(ENV_DIR, 0, gid)
            os.chown(ENV_FILE, 0, gid)
            os.chmod(ENV_DIR, 0o750)
            os.chmod(ENV_FILE, 0o640)

        init = run(["git", "init", "-q", "--initial-branch=main", str(SOURCE_DIR)])
        require(init.returncode == 0, f"git init failed: {init.stderr}")
        run(["git", "-C", str(SOURCE_DIR), "config", "user.name", "Uninstall Fixture"])
        run(["git", "-C", str(SOURCE_DIR), "config", "user.email", "fixture@example.invalid"])
        remote = run(["git", "-C", str(SOURCE_DIR), "remote", "add", "origin", REPOSITORY])
        require(remote.returncode == 0, f"git remote setup failed: {remote.stderr}")
        run(["git", "-C", str(SOURCE_DIR), "add", "."])
        commit = run(["git", "-C", str(SOURCE_DIR), "commit", "-qm", "fixture installation"])
        require(commit.returncode == 0, f"git fixture commit failed: {commit.stderr}")
        if not self.partial_install:
            compare = run(["cmp", "-s", str(SERVICE_FILE),
                           str(SOURCE_DIR / "deploy/systemd/waterwall-manager.service")])
            require(compare.returncode == 0, "Fixture systemd unit does not match installed source.")

    def _create_core_integration(self) -> None:
        helper_script = r"""#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$WM_CORE_HELPER_LOG"
case "$1" in
  verify-uninstall)
    [[ "$WM_CORE_PREFLIGHT_FAIL" == 0 ]] || exit 44
    printf '{"ok":true,"result":{"uninstall":{"installed":true}}}\n'
    ;;
  uninstall)
    [[ "$WM_CORE_UNINSTALL_FAIL" == 0 ]] || exit 45
    if [[ "${2:-}" == "--no-backup" ]]; then
      [[ "$#" == 2 ]] || exit 47
    else
      [[ "$#" == 1 ]] || exit 47
      tar -czf "$WM_CORE_BACKUP_FILE" -T /dev/null
      chmod 0600 "$WM_CORE_BACKUP_FILE"
    fi
    rm -rf -- /opt/waterwall-manager-core /etc/waterwall-manager-core
    rm -rf -- /var/lib/waterwall-manager-core /var/log/waterwall-manager-core
    rm -f -- /etc/systemd/system/waterwall-manager-core.service
    printf '{"ok":true,"result":{"uninstall":{"removed":true}}}\n'
    ;;
  *) exit 46 ;;
esac
"""
        helper_content = helper_script.encode()
        self._write(CORE_HELPER, helper_content, 0o750)
        digest = hashlib.sha256(helper_content).hexdigest().encode() + b"\n"
        self._write(CORE_HELPER_STAMP, digest, 0o644)
        sudoers_rule = (b"waterwall-manager ALL=(root) NOPASSWD: "
                        b"/usr/local/libexec/waterwall-manager-core *")
        if self.partial_install:
            bridge_digest = hashlib.sha256(CORE_BRIDGE_SOURCE).hexdigest().encode() + b"\n"
            socket_digest = hashlib.sha256(CORE_HELPER_SOCKET_SOURCE).hexdigest().encode() + b"\n"
            service_digest = hashlib.sha256(CORE_HELPER_SERVICE_SOURCE).hexdigest().encode() + b"\n"
            self._write(CORE_BRIDGE, CORE_BRIDGE_SOURCE, 0o750)
            self._write(CORE_BRIDGE_STAMP, bridge_digest, 0o644)
            self._write(CORE_HELPER_SOCKET_UNIT, CORE_HELPER_SOCKET_SOURCE, 0o644)
            self._write(CORE_HELPER_SOCKET_STAMP, socket_digest, 0o644)
            self._write(CORE_HELPER_SERVICE_UNIT, CORE_HELPER_SERVICE_SOURCE, 0o644)
            self._write(CORE_HELPER_SERVICE_STAMP, service_digest, 0o644)
        else:
            self._write(CORE_SUDOERS, sudoers_rule, 0o440)

        if self.with_core_runtime:
            self._mkdir(CORE_RUNTIME_ROOT)
            self._write(CORE_RUNTIME_ROOT / "ownership.json", b'{"fixture":true}\n')
            self._mkdir(CORE_INSTALL_ROOT)
            self._write(CORE_INSTALL_ROOT / "waterwall-core", b"manager-owned-core-fixture\n", 0o755)
            self._mkdir(CORE_CONFIG_ROOT, 0o750)
            self._write(CORE_CONFIG_ROOT / "core.json", b'{"configs":["nodes.json"]}\n', 0o600)
            self._mkdir(CORE_LOG_ROOT, 0o750)
            self._write(CORE_LOG_ROOT / "core.log", b"core fixture log\n", 0o600)
            self._write(CORE_RUNTIME_UNIT, b"[Unit]\nDescription=Manager-owned Core fixture\n")

    def _create_unmanaged_sentinels(self) -> None:
        self._mkdir(HIDDIFY_SUDOERS.parent)
        self._write(HIDDIFY_SUDOERS, b"# hiddify fixture; deliberately mode 0644\n", 0o644)
        self._write(
            MANUAL_TUNNEL_UNIT,
            b"[Unit]\nDescription=Manual Telegram WaterWall tunnel on 7590 and 7591\n",
        )
        self._mkdir(UNRELATED_OPT)
        self._write(UNRELATED_OPT / "marker.txt", b"unmanaged-opt-must-survive\n")
        self._mkdir(UNRELATED_STATE)
        self._write(UNRELATED_STATE / "marker.txt", b"unmanaged-state-must-survive\n")
        self._write(UNRELATED_UNIT,
                    b"[Unit]\nDescription=Unrelated tunnel fixture; must survive uninstall\n")

    def env(self, **overrides: str) -> dict[str, str]:
        result = os.environ.copy()
        result["PATH"] = f"{self.mock_bin}:{self.original_path}"
        result["WM_SYSTEMCTL_LOG"] = str(self.test_state / "systemctl.log")
        result["WM_ACTIVE_FILE"] = str(self.test_state / "active")
        result["WM_ENABLED_FILE"] = str(self.test_state / "enabled")
        result["WM_MANAGER_UNIT"] = str(SERVICE_FILE)
        result["WM_AGENT_UNIT"] = str(AGENT_SERVICE_FILE)
        result["WM_PARTIAL_INSTALL"] = "1" if self.partial_install else "0"
        result["WM_CORE_SOCKET_ACTIVE_FILE"] = str(self.test_state / "core-socket-active")
        result["WM_CORE_SOCKET_ENABLED_FILE"] = str(self.test_state / "core-socket-enabled")
        result["WM_AGENT_ACTIVE_FILE"] = str(self.test_state / "agent-active")
        result["WM_AGENT_ENABLED_FILE"] = str(self.test_state / "agent-enabled")
        result["WM_BACKUP_FAIL_CREATE"] = "0"
        result["WM_BACKUP_FAIL_VERIFY"] = "0"
        result["WM_BACKUP_TAR_OUTPUT"] = "0"
        result["WM_CORE_HELPER_LOG"] = str(self.test_state / "core-helper.log")
        result["WM_CORE_PREFLIGHT_FAIL"] = "0"
        result["WM_CORE_UNINSTALL_FAIL"] = "0"
        result["WM_CORE_BACKUP_FILE"] = str(BACKUP_ROOT / "pre-uninstall-core-fixture.tar.gz")
        result["WM_FAIL_RELOAD_ONCE"] = ""
        result.update(overrides)
        return result

    def uninstall(self, *args: str, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = self.env(**overrides)
        env["WM_SYSTEMCTL_BINARY"] = str(self.mock_bin / "systemctl")
        env["BASH_ENV"] = str(self.temp_root / "bash-env")
        fail_marker = overrides.get("WM_FAIL_RELOAD_ONCE")
        if fail_marker:
            Path(fail_marker).write_text("fail once\n", encoding="utf-8")
        # Verify the environment hook before invoking any destructive mode.
        # This ensures the actual systemctl binary can never be reached by the test.
        probe = run(
            ["bash", "-c", 'type systemctl >/dev/null && systemctl __wm-test-probe'],
            env=env,
        )
        require(
            probe.returncode == 0 and probe.stdout.strip() == "fixture-systemctl-shim",
            "Disposable systemctl shim is not active; refusing to run uninstaller. "
            f"stdout={probe.stdout!r} stderr={probe.stderr!r}",
        )
        # BASH_ENV defines systemctl as a function before the real script starts.
        return run(["bash", str(UNINSTALL), *args], env=env)


    def uninstall_interactive(self, *answers: str, **overrides: str) -> subprocess.CompletedProcess[str]:
        env = self.env(**overrides)
        env["WM_SYSTEMCTL_BINARY"] = str(self.mock_bin / "systemctl")
        env["BASH_ENV"] = str(self.temp_root / "bash-env")
        probe = run(
            ["bash", "-c", 'type systemctl >/dev/null && systemctl __wm-test-probe'],
            env=env,
        )
        require(
            probe.returncode == 0 and probe.stdout.strip() == "fixture-systemctl-shim",
            "Disposable systemctl shim is not active; refusing interactive uninstall.",
        )
        master_fd, slave_fd = pty.openpty()
        command = ["bash", str(UNINSTALL), "--interactive"]
        process = subprocess.Popen(
            command, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
            env=env, close_fds=True,
        )
        os.close(slave_fd)
        output = bytearray()
        try:
            for answer in answers:
                os.write(master_fd, answer.encode("utf-8") + b"\n")
            deadline = time.monotonic() + 40
            while True:
                readable, _, _ = select.select([master_fd], [], [], 0.1)
                if readable:
                    try:
                        chunk = os.read(master_fd, 65536)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                elif process.poll() is not None:
                    break
                if time.monotonic() >= deadline:
                    process.kill()
                    raise AssertionError("Interactive uninstall did not finish within the test timeout.")
            return_code = process.wait(timeout=5)
        finally:
            os.close(master_fd)
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        return subprocess.CompletedProcess(
            command, return_code, output.decode("utf-8", errors="replace"), "",
        )

    def systemctl_log(self) -> str:
        return (self.test_state / "systemctl.log").read_text(encoding="utf-8")

    def assert_unmanaged_untouched(self) -> None:
        require((UNRELATED_OPT / "marker.txt").read_bytes() == b"unmanaged-opt-must-survive\n",
                "Unmanaged /opt sentinel was modified.")
        require((UNRELATED_STATE / "marker.txt").read_bytes() == b"unmanaged-state-must-survive\n",
                "Unmanaged state sentinel was modified.")
        require(UNRELATED_UNIT.read_bytes().startswith(b"[Unit]"),
                "Unrelated systemd unit was modified or removed.")
        require(HIDDIFY_SUDOERS.read_bytes().startswith(b"# hiddify fixture"),
                "Hiddify sudoers content was modified or removed.")
        require(stat.S_IMODE(HIDDIFY_SUDOERS.stat().st_mode) == 0o644,
                "Hiddify sudoers permissions were changed.")
        require(MANUAL_TUNNEL_UNIT.read_bytes().startswith(b"[Unit]"),
                "The manually managed Telegram tunnel unit was modified or removed.")
        require("unrelated-tunnel-fixture.service" not in self.systemctl_log()
                and "waterwall-telegram-proxy-manual.service" not in self.systemctl_log(),
                "Uninstaller attempted to control an unrelated systemd unit.")

    def cleanup(self) -> None:
        if account_exists():
            run(["userdel", ACCOUNT])
        if group_exists():
            run(["groupdel", GROUP])

        for path in (
            INSTALL_ROOT, ENV_DIR, STATE_DIR, BACKUP_STATE_DIR, SERVICE_FILE, Path(str(SERVICE_FILE) + ".d"),
            AGENT_SERVICE_FILE, Path(str(AGENT_SERVICE_FILE) + ".d"), AGENT_SERVICE_STAMP,
            BACKUP_ROOT, CORE_HELPER, CORE_HELPER_STAMP, CORE_BRIDGE, CORE_BRIDGE_STAMP,
            CORE_HELPER_SOCKET_UNIT, CORE_HELPER_SOCKET_STAMP, CORE_HELPER_SERVICE_UNIT,
            CORE_HELPER_SERVICE_STAMP, CORE_SUDOERS, HIDDIFY_SUDOERS, MANUAL_TUNNEL_UNIT,
            CORE_RUNTIME_ROOT, CORE_RUNTIME_UNIT, CORE_INSTALL_ROOT, CORE_CONFIG_ROOT, CORE_LOG_ROOT,
            UNRELATED_OPT, UNRELATED_STATE, UNRELATED_UNIT, LOCK_FILE,
        ):
            try:
                if path.is_symlink() or path.is_file():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path)
            except FileNotFoundError:
                pass

        for directory in reversed(self.created_dirs):
            try:
                directory.rmdir()
            except OSError:
                pass
        shutil.rmtree(self.temp_root, ignore_errors=True)

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.cleanup()


def test_dry_runs_are_read_only() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        before_unit = SERVICE_FILE.read_bytes()
        for args in ((), ("--dry-run", "--remove-state")):
            result = fixture.uninstall(*args)
            require(result.returncode == 0, f"Dry run failed:\n{result.stdout}\n{result.stderr}")
            require("Dry run only. No service, file, account, firewall or systemd setting was changed."
                    in result.stdout, "Dry run did not clearly report read-only behavior.")
            require(INSTALL_ROOT.is_dir() and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                    "Dry run removed Manager files.")
            require(SERVICE_FILE.read_bytes() == before_unit, "Dry run changed the Manager unit.")
            require(not BACKUP_ROOT.exists(), "Dry run created a backup directory.")
            require((fixture.test_state / "active").read_text() == "active",
                    "Dry run changed service active state.")
            require((fixture.test_state / "enabled").read_text() == "enabled",
                    "Dry run changed service enabled state.")
        fixture.assert_unmanaged_untouched()



def test_dry_run_preserves_optional_agent_listener_unit_and_state() -> None:
    with HostFixture(with_core_runtime=False, with_agent_listener=True) as fixture:
        before_unit = AGENT_SERVICE_FILE.read_bytes()
        before_stamp = AGENT_SERVICE_STAMP.read_bytes()
        result = fixture.uninstall("--dry-run", "--remove-state")
        require(result.returncode == 0,
                f"Agent listener dry run failed:\\n{result.stdout}\\n{result.stderr}")
        require(AGENT_SERVICE_FILE.read_bytes() == before_unit,
                "Dry run changed the Manager-owned Agent listener unit.")
        require(AGENT_SERVICE_STAMP.read_bytes() == before_stamp,
                "Dry run changed the Agent listener ownership stamp.")
        require((fixture.test_state / "agent-active").read_text() == "active",
                "Dry run stopped the Agent listener.")
        require((fixture.test_state / "agent-enabled").read_text() == "enabled",
                "Dry run disabled the Agent listener.")
        require("Agent listener: waterwall-manager-agent.service (active=1, enabled=1)"
                in result.stdout, "Dry run did not report the Agent listener state.")
        fixture.assert_unmanaged_untouched()


def test_keep_state_uninstall_stops_removes_only_agent_unit_and_preserves_agent_state() -> None:
    with HostFixture(with_core_runtime=False, with_agent_listener=True) as fixture:
        listener_config = STATE_DIR / "agent-listener.json"
        listener_config.write_text(
            '{"version":1,"listen_host":"10.20.0.2","listen_port":24786,'
            '"dns_names":[],"ip_addresses":["203.0.113.20"]}\\n',
            encoding="utf-8",
        )
        listener_config.chmod(0o600)
        result = fixture.uninstall("--apply", "--keep-state", "--confirm-manager-only")
        require(result.returncode == 0,
                f"Agent listener keep-state uninstall failed:\\n{result.stdout}\\n{result.stderr}")
        require(not AGENT_SERVICE_FILE.exists() and not AGENT_SERVICE_STAMP.exists(),
                "The Manager-owned Agent unit or stamp remains after uninstall.")
        require(listener_config.is_file() and listener_config.stat().st_mode & 0o777 == 0o600,
                "keep-state uninstall removed or changed the private Agent listener config.")
        require((fixture.test_state / "agent-active").read_text() == "inactive",
                "The Agent listener was not stopped.")
        require((fixture.test_state / "agent-enabled").read_text() == "disabled",
                "The Agent listener was not disabled.")
        log = fixture.systemctl_log()
        require("stop waterwall-manager-agent.service" in log
                and "disable waterwall-manager-agent.service" in log,
                "Uninstaller did not control only the Manager-owned Agent listener.")
        fixture.assert_unmanaged_untouched()


def test_uninstall_rollback_restores_agent_unit_and_previous_active_enabled_state() -> None:
    with HostFixture(with_core_runtime=False, with_agent_listener=True) as fixture:
        original_unit = AGENT_SERVICE_FILE.read_bytes()
        original_stamp = AGENT_SERVICE_STAMP.read_bytes()
        fail_marker = fixture.test_state / "fail-first-daemon-reload"
        result = fixture.uninstall(
            "--apply",
            "--keep-state",
            "--confirm-manager-only",
            WM_FAIL_RELOAD_ONCE=str(fail_marker),
        )
        require(result.returncode != 0,
                "Injected Agent listener uninstall failure was not surfaced.")
        require(AGENT_SERVICE_FILE.read_bytes() == original_unit,
                "Rollback did not restore the exact Agent listener unit.")
        require(AGENT_SERVICE_STAMP.read_bytes() == original_stamp,
                "Rollback did not restore the Agent listener ownership stamp.")
        require((fixture.test_state / "agent-active").read_text() == "active"
                and (fixture.test_state / "agent-enabled").read_text() == "enabled",
                "Rollback did not restore Agent listener active/enabled state.")
        require("The previous Manager installation and service state were restored."
                in result.stdout, "Uninstaller did not report successful rollback.")
        fixture.assert_unmanaged_untouched()


def test_uninstall_rejects_modified_agent_listener_unit_without_touching_it() -> None:
    with HostFixture(with_core_runtime=False, with_agent_listener=True) as fixture:
        original_stamp = AGENT_SERVICE_STAMP.read_bytes()
        AGENT_SERVICE_FILE.write_bytes(AGENT_UNIT_CONTENT + b"\\n# operator change\\n")
        result = fixture.uninstall("--dry-run")
        require(result.returncode != 0,
                "Uninstaller accepted an Agent listener unit outside its ownership stamp.")
        require("differs from its ownership stamp" in result.stderr,
                "Modified Agent listener unit did not fail at the ownership boundary.")
        require(AGENT_SERVICE_FILE.read_bytes().endswith(b"# operator change\\n"),
                "Uninstaller modified an operator-edited Agent listener unit.")
        require(AGENT_SERVICE_STAMP.read_bytes() == original_stamp,
                "Uninstaller changed the Agent listener stamp after detecting drift.")
        fixture.assert_unmanaged_untouched()


def test_dry_run_accepts_supported_legacy_installed_unit() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        legacy_unit = SERVICE_FILE.read_text(encoding="utf-8")
        legacy_unit = legacy_unit.replace(
            "Environment=WATERWALL_MANAGER_BACKUP_DIR=/var/lib/waterwall-manager-backups\\n", ""
        )
        legacy_unit = legacy_unit.replace(
            "StateDirectory=waterwall-manager waterwall-manager-backups\\n",
            "StateDirectory=waterwall-manager\\n",
        )
        SERVICE_FILE.write_text(legacy_unit, encoding="utf-8")
        result = fixture.uninstall("--dry-run", "--remove-state")
        require(result.returncode == 0,
                f"Supported legacy Manager unit was rejected:\\n{result.stdout}\\n{result.stderr}")
        require("Dry run only." in result.stdout, "Legacy unit did not reach read-only dry-run completion.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir(),
                "Legacy-unit dry run changed Manager files.")
        fixture.assert_unmanaged_untouched()


def test_dry_run_rejects_unexpected_state_directory() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        unit = SERVICE_FILE.read_text(encoding="utf-8").replace(
            "StateDirectory=waterwall-manager waterwall-manager-backups",
            "StateDirectory=unmanaged-waterwall-state",
        )
        SERVICE_FILE.write_text(unit, encoding="utf-8")
        result = fixture.uninstall("--dry-run", "--remove-state")
        require(result.returncode != 0, "Uninstaller accepted an unrecognized StateDirectory.")
        require("Unexpected systemd StateDirectory." in result.stderr,
                "Unrecognized StateDirectory did not fail at the ownership boundary.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir(),
                "Rejected StateDirectory changed Manager files.")
        fixture.assert_unmanaged_untouched()


def test_remove_state_rejects_unexpected_private_backup_store_entries() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        unexpected = BACKUP_STATE_DIR / "operator-data.txt"
        unexpected.write_text("must remain untouched\n", encoding="utf-8")
        result = fixture.uninstall("--dry-run", "--remove-state")
        require(result.returncode != 0,
                "Uninstaller accepted an unrecognized file in the private Manager backup store.")
        require("unrecognized file" in result.stderr,
                f"Unexpected backup-store rejection reason: {result.stderr}")
        require(unexpected.read_text(encoding="utf-8") == "must remain untouched\n",
                "Rejected backup-store preflight changed operator data.")
        require(INSTALL_ROOT.is_dir() and ENV_FILE.is_file() and STATE_DIR.is_dir()
                and BACKUP_STATE_DIR.is_dir(),
                "Rejected backup-store preflight changed Manager data.")
        fixture.assert_unmanaged_untouched()


def test_dry_run_rejects_other_systemd_unit_drift() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        unit = SERVICE_FILE.read_text(encoding="utf-8").replace(
            "[Install]", "ReadWritePaths=/unrelated\\n\\n[Install]"
        )
        SERVICE_FILE.write_text(unit, encoding="utf-8")
        result = fixture.uninstall("--dry-run", "--remove-state")
        require(result.returncode != 0, "Uninstaller accepted an unrelated systemd unit modification.")
        require("supported Manager unit layouts" in result.stderr,
                "Unrelated unit drift did not fail exact normalized comparison.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir(),
                "Rejected systemd unit drift changed Manager files.")
        fixture.assert_unmanaged_untouched()



def test_apply_keep_state_preserves_core_runtime_and_unmanaged_resources() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall("--apply", "--keep-state", "--confirm-manager-only")
        require(result.returncode == 0, f"keep-state uninstall failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not SERVICE_FILE.exists(),
                "Application directory or Manager unit remains after successful uninstall.")
        require(ENV_FILE.is_file() and STATE_DIR.is_dir()
                and BACKUP_STATE_DIR.is_dir()
                and (BACKUP_STATE_DIR / "manager-20261211T180000Z-012345abcdef.tar.gz").is_file(),
                "keep-state mode removed Manager settings, state or private backup store.")
        require(account_exists() and group_exists(),
                "keep-state mode removed the Manager service account or group.")
        archives = list(BACKUP_ROOT.glob("pre-uninstall-*.tar.gz"))
        require(len(archives) == 1 and archives[0].read_bytes() == b"fixture-manager-backup\n",
                "Verified pre-uninstall backup was not retained.")
        require(stat.S_IMODE(BACKUP_ROOT.stat().st_mode) == 0o700,
                "Backup directory is not private (0700).")
        require(CORE_RUNTIME_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file()
                and CORE_INSTALL_ROOT.is_dir() and CORE_HELPER.is_file()
                and CORE_HELPER_STAMP.is_file(),
                "Manager-owned Core runtime was not preserved.")
        require(not CORE_SUDOERS.exists(),
                "Manager's restricted Core sudoers permission was not removed.")
        active_state = (fixture.test_state / "active").read_text()
        enabled_state = (fixture.test_state / "enabled").read_text()
        require(active_state == "inactive" and enabled_state == "disabled",
                f"Manager service was not stopped/disabled: active={active_state!r}, "
                f"enabled={enabled_state!r}, systemctl={fixture.systemctl_log()!r}")
        require("stop waterwall-manager.service" in fixture.systemctl_log()
                and "disable waterwall-manager.service" in fixture.systemctl_log(),
                "Uninstaller did not target the Manager service.")
        fixture.assert_unmanaged_untouched()


def test_apply_remove_state_deletes_only_manager_state_and_owned_helper() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        result = fixture.uninstall("--apply", "--remove-state",
                                   "--confirm-manager-only", "--confirm-remove-state")
        require(result.returncode == 0, f"remove-state uninstall failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not SERVICE_FILE.exists()
                and not ENV_DIR.exists() and not STATE_DIR.exists() and not BACKUP_STATE_DIR.exists(),
                "remove-state mode left active Manager application/state/backup paths.")
        require(not account_exists() and not group_exists(),
                "remove-state mode left the dedicated Manager account or group.")
        require(not CORE_HELPER.exists() and not CORE_HELPER_STAMP.exists()
                and not CORE_SUDOERS.exists(),
                "Unused Manager-only Core integration was not removed.")
        archives = list(BACKUP_ROOT.glob("pre-uninstall-*.tar.gz"))
        require(len(archives) == 1, "Pre-uninstall backup was not retained after state removal.")
        fixture.assert_unmanaged_untouched()


def test_backup_creation_failure_leaves_installation_intact() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        result = fixture.uninstall("--apply", "--keep-state", "--confirm-manager-only",
                                   WM_BACKUP_FAIL_CREATE="1")
        require(result.returncode != 0, "Uninstaller unexpectedly accepted a failed backup.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file()
                and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                "Backup creation failure damaged the Manager installation.")
        require((fixture.test_state / "active").read_text() == "active",
                "Manager service was not restarted after backup creation failure.")
        require((fixture.test_state / "enabled").read_text() == "enabled",
                "Backup creation failure changed the Manager enabled state.")
        require("disable waterwall-manager.service" not in fixture.systemctl_log(),
                "Uninstaller disabled service before backup verification.")
        fixture.assert_unmanaged_untouched()


def test_backup_verification_failure_leaves_installation_intact() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        result = fixture.uninstall("--apply", "--keep-state", "--confirm-manager-only",
                                   WM_BACKUP_FAIL_VERIFY="1")
        require(result.returncode != 0, "Uninstaller unexpectedly accepted an invalid backup.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file()
                and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                "Backup verification failure damaged the Manager installation.")
        require((fixture.test_state / "active").read_text() == "active",
                "Manager service was not restarted after backup verification failure.")
        require("disable waterwall-manager.service" not in fixture.systemctl_log(),
                "Uninstaller disabled service before backup verification.")
        fixture.assert_unmanaged_untouched()


def test_mid_uninstall_failure_rolls_back_application_and_service_state() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        fail_marker = fixture.test_state / "fail-first-daemon-reload"
        result = fixture.uninstall("--apply", "--keep-state", "--confirm-manager-only",
                                   WM_FAIL_RELOAD_ONCE=str(fail_marker))
        require(result.returncode != 0, "Injected systemd reload failure was not surfaced.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file()
                and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                "Rollback failed to restore Manager files.")
        require((fixture.test_state / "active").read_text() == "active"
                and (fixture.test_state / "enabled").read_text() == "enabled",
                "Rollback failed to restore the previous Manager service state.")
        require("The previous Manager installation and service state were restored."
                in result.stdout, "Uninstaller did not report successful rollback.")
        fixture.assert_unmanaged_untouched()


def test_unexpected_install_content_fails_closed() -> None:
    with HostFixture(with_core_runtime=False) as fixture:
        unexpected = INSTALL_ROOT / "operator-data.txt"
        unexpected.write_text("must not be deleted\n", encoding="utf-8")
        result = fixture.uninstall("--dry-run")
        require(result.returncode != 0, "Uninstaller accepted an unexpected install-root entry.")
        require(unexpected.read_text(encoding="utf-8") == "must not be deleted\n",
                "Fail-closed validation deleted unexpected operator data.")
        require(SERVICE_FILE.is_file() and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                "Fail-closed validation changed the installation.")
        fixture.assert_unmanaged_untouched()



def test_full_uninstall_removes_only_verified_manager_owned_core() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        preview = fixture.uninstall("--dry-run", "--remove-all")
        require(preview.returncode == 0,
                f"Full-removal dry run failed:\n{preview.stdout}\n{preview.stderr}")
        require(CORE_RUNTIME_ROOT.is_dir() and CORE_CONFIG_ROOT.is_dir()
                and CORE_LOG_ROOT.is_dir() and CORE_INSTALL_ROOT.is_dir()
                and CORE_RUNTIME_UNIT.is_file(),
                "Full-removal dry run changed Manager-owned Core paths.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir(),
                "Full-removal dry run changed Manager application paths.")
        require("verify-uninstall" in (fixture.test_state / "core-helper.log").read_text(),
                "Full-removal dry run did not invoke the Core ownership preflight.")

        result = fixture.uninstall(
            "--apply", "--remove-all", "--confirm-manager-only", "--confirm-remove-all"
        )
        require(result.returncode == 0, f"Full uninstall failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not SERVICE_FILE.exists()
                and not ENV_DIR.exists() and not STATE_DIR.exists() and not BACKUP_STATE_DIR.exists(),
                "Full uninstall left active Manager application/state/backup paths.")
        require(not account_exists() and not group_exists(),
                "Full uninstall left the dedicated Manager account or group.")
        require(not CORE_RUNTIME_ROOT.exists() and not CORE_CONFIG_ROOT.exists()
                and not CORE_LOG_ROOT.exists() and not CORE_INSTALL_ROOT.exists()
                and not CORE_RUNTIME_UNIT.exists(),
                "Full uninstall left Manager-owned Core runtime paths.")
        require(not CORE_HELPER.exists() and not CORE_HELPER_STAMP.exists()
                and not CORE_SUDOERS.exists(),
                "Full uninstall left the Manager helper or sudoers permission.")
        archives = list(BACKUP_ROOT.glob("*.tar.gz"))
        require(len(archives) == 2,
                f"Full uninstall did not retain both Manager and Core archives: {archives!r}")
        require(any(path.name.startswith("pre-uninstall-core-") for path in archives),
                "Full uninstall did not retain the Core archive.")
        helper_calls = (fixture.test_state / "core-helper.log").read_text()
        require("verify-uninstall" in helper_calls and "uninstall" in helper_calls,
                "Full uninstall did not run both Core preflight and uninstall actions.")
        fixture.assert_unmanaged_untouched()


def test_full_uninstall_can_skip_new_archives_when_explicitly_confirmed() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--remove-all", "--confirm-manager-only", "--confirm-remove-all",
            "--no-backup", "--confirm-no-backup",
        )
        require(result.returncode == 0,
                f"Full no-backup uninstall failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not SERVICE_FILE.exists()
                and not ENV_DIR.exists() and not STATE_DIR.exists() and not BACKUP_STATE_DIR.exists(),
                "No-backup full uninstall left active Manager application/state paths.")
        require(not CORE_RUNTIME_ROOT.exists() and not CORE_CONFIG_ROOT.exists()
                and not CORE_LOG_ROOT.exists() and not CORE_INSTALL_ROOT.exists()
                and not CORE_RUNTIME_UNIT.exists(),
                "No-backup full uninstall left Manager-owned Core runtime paths.")
        require(not BACKUP_ROOT.exists(),
                "No-backup full uninstall created an uninstall archive directory.")
        helper_calls = (fixture.test_state / "core-helper.log").read_text()
        require("uninstall --no-backup" in helper_calls,
                "No-backup full uninstall did not pass the explicit opt-out to the Core helper.")
        fixture.assert_unmanaged_untouched()


def test_interactive_uninstall_choices_apply_expected_scope() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall_interactive("1", "DELETE")
        require(result.returncode == 0,
                f"Interactive full uninstall with backup failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not CORE_INSTALL_ROOT.exists()
                and not SERVICE_FILE.exists() and not CORE_RUNTIME_UNIT.exists(),
                "Interactive full uninstall with backup left Manager/Core application files.")
        archives = list(BACKUP_ROOT.glob("*.tar.gz"))
        require(len(archives) == 2,
                "Interactive default choice did not retain both Manager and Core archives.")
        fixture.assert_unmanaged_untouched()

    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall_interactive("2", "DELETE WITHOUT BACKUP")
        require(result.returncode == 0,
                f"Interactive full uninstall without backup failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not CORE_INSTALL_ROOT.exists()
                and not SERVICE_FILE.exists() and not CORE_RUNTIME_UNIT.exists(),
                "Interactive no-backup choice left Manager/Core application files.")
        require(not BACKUP_ROOT.exists(),
                "Interactive no-backup choice created an uninstall archive.")
        fixture.assert_unmanaged_untouched()

    with HostFixture(with_core_runtime=True, with_agent_listener=True) as fixture:
        result = fixture.uninstall_interactive("3", "REMOVE PANEL")
        require(result.returncode == 0,
                f"Interactive panel-only removal failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not SERVICE_FILE.exists(),
                "Interactive panel-only choice left the application or panel unit.")
        require(ENV_DIR.is_dir() and ENV_FILE.is_file() and STATE_DIR.is_dir()
                and BACKUP_STATE_DIR.is_dir() and account_exists() and group_exists(),
                "Interactive panel-only choice did not preserve Manager settings/state/account.")
        require(CORE_INSTALL_ROOT.is_dir() and CORE_CONFIG_ROOT.is_dir()
                and CORE_RUNTIME_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file(),
                "Interactive panel-only choice changed the Manager-owned Core runtime.")
        require(not AGENT_SERVICE_FILE.exists() and not AGENT_SERVICE_STAMP.exists(),
                "Interactive panel-only choice left the Agent listener systemd unit.")
        fixture.assert_unmanaged_untouched()

    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall_interactive("4")
        require(result.returncode == 0 and "Uninstall cancelled" in result.stdout,
                f"Interactive cancel did not exit cleanly:\n{result.stdout}\n{result.stderr}")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir()
                and CORE_INSTALL_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file(),
                "Interactive cancel changed Manager/Core resources.")
        require("stop waterwall-manager.service" not in fixture.systemctl_log()
                and "disable waterwall-manager.service" not in fixture.systemctl_log(),
                "Interactive cancel stopped or disabled the Manager service.")
        fixture.assert_unmanaged_untouched()


def test_interactive_uninstall_requires_a_terminal() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall("--interactive")
        require(result.returncode != 0 and "requires an interactive terminal" in result.stderr,
                "Interactive mode did not fail closed without a terminal.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and STATE_DIR.is_dir()
                and CORE_INSTALL_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file(),
                "Non-terminal interactive invocation changed Manager/Core resources.")
        fixture.assert_unmanaged_untouched()
def test_full_uninstall_core_preflight_failure_is_non_destructive() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall("--dry-run", "--remove-all", WM_CORE_PREFLIGHT_FAIL="1")
        require(result.returncode != 0, "Full uninstall accepted failed Core ownership verification.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and ENV_FILE.is_file()
                and STATE_DIR.is_dir(),
                "Failed Core preflight changed Manager application data.")
        require(CORE_RUNTIME_ROOT.is_dir() and CORE_INSTALL_ROOT.is_dir()
                and CORE_CONFIG_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file(),
                "Failed Core preflight changed Core data.")
        require((fixture.test_state / "active").read_text() == "active"
                and (fixture.test_state / "enabled").read_text() == "enabled",
                "Failed Core preflight changed Manager service state.")
        fixture.assert_unmanaged_untouched()


def test_full_uninstall_core_failure_restores_manager_application() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--remove-all", "--confirm-manager-only", "--confirm-remove-all",
            WM_CORE_UNINSTALL_FAIL="1",
        )
        require(result.returncode != 0, "Full uninstall accepted a failed Core uninstall.")
        require(INSTALL_ROOT.is_dir() and SERVICE_FILE.is_file() and ENV_FILE.is_file()
                and STATE_DIR.is_dir(),
                "Core uninstall failure did not restore the Manager application.")
        require(account_exists() and group_exists(),
                "Core uninstall failure removed the Manager service account or group.")
        require(CORE_RUNTIME_ROOT.is_dir() and CORE_INSTALL_ROOT.is_dir()
                and CORE_CONFIG_ROOT.is_dir() and CORE_RUNTIME_UNIT.is_file(),
                "Core uninstall failure changed the Manager-owned Core runtime.")
        require((fixture.test_state / "active").read_text() == "active"
                and (fixture.test_state / "enabled").read_text() == "enabled",
                "Core uninstall failure did not restore Manager service state.")
        fixture.assert_unmanaged_untouched()


def test_full_uninstall_backup_purge_requires_second_confirmation() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--remove-all", "--confirm-manager-only", "--confirm-remove-all",
            "--purge-backups",
        )
        require(result.returncode != 0, "Backup purge did not require its separate confirmation.")
        require(INSTALL_ROOT.is_dir() and CORE_INSTALL_ROOT.is_dir(),
                "Rejected backup purge changed application files.")
        require(not BACKUP_ROOT.exists(), "Rejected backup purge created backup files.")
        fixture.assert_unmanaged_untouched()


def test_full_uninstall_can_purge_only_manager_archives_when_explicitly_confirmed() -> None:
    with HostFixture(with_core_runtime=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--remove-all", "--confirm-manager-only", "--confirm-remove-all",
            "--purge-backups", "--confirm-purge-backups", WM_BACKUP_TAR_OUTPUT="1",
        )
        require(result.returncode == 0, f"Confirmed full uninstall/purge failed:\n{result.stdout}\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not CORE_INSTALL_ROOT.exists()
                and not SERVICE_FILE.exists() and not CORE_RUNTIME_UNIT.exists(),
                "Confirmed full uninstall left Manager/Core application files.")
        require(not BACKUP_ROOT.exists(),
                "Confirmed backup purge left the Manager uninstall archive directory.")
        require(not BACKUP_STATE_DIR.exists(),
                "Confirmed full uninstall left the private panel backup store.")
        fixture.assert_unmanaged_untouched()



def test_partial_install_recovery_requires_explicit_mode_and_dry_run_is_read_only() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        default = fixture.uninstall()
        require(default.returncode != 0,
                "Uninstaller accepted an unregistered partial install without explicit recovery mode.")
        require("--recover-partial-install" in default.stderr,
                "Unregistered installation did not direct the operator to explicit recovery mode.")

        before_env = ENV_FILE.read_bytes()
        before_socket_unit = CORE_HELPER_SOCKET_UNIT.read_bytes()
        before_state_mode = stat.S_IMODE(STATE_DIR.stat().st_mode)
        require(before_state_mode == 0o750,
                "Partial-install fixture does not model useradd's 0750 home mode.")
        before_hiddify = HIDDIFY_SUDOERS.read_bytes()
        before_manual_tunnel = MANUAL_TUNNEL_UNIT.read_bytes()
        result = fixture.uninstall("--dry-run", "--recover-partial-install")
        require(result.returncode == 0,
                f"Partial-install dry run failed:\\n{result.stdout}\\n{result.stderr}")
        require("Validated interrupted Manager installation" in result.stdout,
                "Dry run did not identify the partial installation.")
        require("Dry run only." in result.stdout,
                "Partial-install recovery dry run did not remain read-only.")
        require(INSTALL_ROOT.is_dir() and ENV_DIR.is_dir() and STATE_DIR.is_dir(),
                "Partial-install dry run removed Manager application or state.")
        require(not SERVICE_FILE.exists(),
                "Partial-install dry run created a missing Manager service unit.")
        require(ENV_FILE.read_bytes() == before_env,
                "Partial-install dry run changed Manager settings.")
        require(stat.S_IMODE(STATE_DIR.stat().st_mode) == before_state_mode,
                "Partial-install dry run changed the Manager state directory mode.")
        require(CORE_HELPER_SOCKET_UNIT.read_bytes() == before_socket_unit,
                "Partial-install dry run changed the Core helper socket unit.")
        require(HIDDIFY_SUDOERS.read_bytes() == before_hiddify
                and MANUAL_TUNNEL_UNIT.read_bytes() == before_manual_tunnel,
                "Partial-install dry run changed an unrelated host file.")
        require(not BACKUP_ROOT.exists(),
                "Partial-install dry run unexpectedly created a backup.")
        log = fixture.systemctl_log()
        require("stop waterwall-manager.service" not in log
                and "disable waterwall-manager.service" not in log,
                "Partial-install recovery attempted to stop or disable a nonexistent Manager service.")
        fixture.assert_unmanaged_untouched()


def test_partial_install_recovery_rejects_other_state_directory_modes() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        STATE_DIR.chmod(0o755)
        result = fixture.uninstall("--dry-run", "--recover-partial-install")
        require(result.returncode != 0,
                "Partial-install recovery accepted an unsafe 0755 state directory.")
        require("state directory ownership or permissions are unexpected" in result.stderr,
                f"Unexpected rejection reason: {result.stderr}")
        require(INSTALL_ROOT.is_dir() and ENV_FILE.is_file() and STATE_DIR.is_dir(),
                "Rejected recovery changed Manager application or state paths.")
        require(not SERVICE_FILE.exists(),
                "Rejected recovery created a missing Manager service unit.")
        fixture.assert_unmanaged_untouched()


def test_partial_install_backup_failure_restores_original_state_directory_mode() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--recover-partial-install", "--remove-state",
            "--confirm-manager-only", "--confirm-remove-state",
            WM_BACKUP_FAIL_CREATE="1",
        )
        require(result.returncode != 0,
                "Partial recovery unexpectedly continued after a failed backup.")
        require(INSTALL_ROOT.is_dir() and ENV_DIR.is_dir() and ENV_FILE.is_file()
                and STATE_DIR.is_dir(),
                "Failed partial backup changed Manager application or state paths.")
        require(stat.S_IMODE(STATE_DIR.stat().st_mode) == 0o750,
                "Failed partial backup did not restore the original 0750 state directory mode.")
        state_owner = STATE_DIR.stat()
        for name in (".bash_logout", ".bashrc", ".cloud-locale-test.skip", ".profile"):
            skeleton = STATE_DIR / name
            require(skeleton.is_file() and not skeleton.is_symlink(),
                    f"Failed partial backup removed a default home file: {name}")
            skeleton_info = skeleton.stat()
            require((skeleton_info.st_uid, skeleton_info.st_gid, stat.S_IMODE(skeleton_info.st_mode))
                    == (state_owner.st_uid, state_owner.st_gid, 0o644),
                    f"Failed partial backup changed default home file metadata: {name}")
            require(skeleton.read_bytes() == f"default {name}\\n".encode(),
                    f"Failed partial backup changed default home file contents: {name}")
        require(account_exists() and group_exists(),
                "Failed partial backup removed the Manager service account or group.")
        require(not SERVICE_FILE.exists(),
                "Failed partial backup created or retained the missing Manager service unit.")
        require(CORE_HELPER_SOCKET_UNIT.is_file(),
                "Failed partial backup unexpectedly removed the Manager Core helper socket.")
        log = fixture.systemctl_log()
        require("disable --now waterwall-manager-core-helper.socket" not in log,
                "Failed partial backup disabled the Manager Core helper socket.")
        require(not list(BACKUP_ROOT.glob("pre-uninstall-*.tar.gz")),
                "Failed partial backup left an unverified archive.")
        fixture.assert_unmanaged_untouched()


def test_partial_install_recovery_restores_skeleton_modes_when_later_file_is_unsafe() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        unsafe_skeleton = STATE_DIR / ".bashrc"
        unsafe_skeleton.chmod(0o640)
        result = fixture.uninstall(
            "--apply", "--recover-partial-install", "--remove-state",
            "--confirm-manager-only", "--confirm-remove-state",
        )
        require(result.returncode != 0,
                "Partial recovery unexpectedly accepted an unsafe home skeleton file mode.")
        require(STATE_DIR.is_dir() and stat.S_IMODE(STATE_DIR.stat().st_mode) == 0o750,
                "Failed skeleton preflight did not restore the original state directory mode.")
        for name in (".bash_logout", ".cloud-locale-test.skip", ".profile"):
            path = STATE_DIR / name
            require(path.is_file() and stat.S_IMODE(path.stat().st_mode) == 0o644,
                    f"Failed skeleton preflight did not restore a previous file mode: {name}")
        require(stat.S_IMODE(unsafe_skeleton.stat().st_mode) == 0o640,
                "Failed skeleton preflight changed the unsafe file mode.")
        require(not list(BACKUP_ROOT.glob("pre-uninstall-*.tar.gz")),
                "Failed skeleton preflight unexpectedly created a backup.")
        require(INSTALL_ROOT.is_dir() and ENV_DIR.is_dir() and ENV_FILE.is_file(),
                "Failed skeleton preflight changed Manager application or settings.")
        require(account_exists() and group_exists(),
                "Failed skeleton preflight removed the Manager service account or group.")
        require(CORE_HELPER_SOCKET_UNIT.is_file(),
                "Failed skeleton preflight unexpectedly removed the Core helper socket.")
        fixture.assert_unmanaged_untouched()


def test_partial_install_recovery_removes_only_manager_owned_files() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        result = fixture.uninstall(
            "--apply", "--recover-partial-install", "--remove-state",
            "--confirm-manager-only", "--confirm-remove-state",
        )
        require(result.returncode == 0,
                f"Partial-install recovery failed:\\n{result.stdout}\\n{result.stderr}")
        require(not INSTALL_ROOT.exists() and not ENV_DIR.exists() and not STATE_DIR.exists(),
                "Partial-install recovery left Manager application or requested state behind.")
        require(not SERVICE_FILE.exists(),
                "Partial-install recovery unexpectedly created or retained the Manager service unit.")
        require(not account_exists() and not group_exists(),
                "Partial-install recovery left the dedicated Manager account or group.")
        require(not CORE_HELPER.exists() and not CORE_HELPER_STAMP.exists()
                and not CORE_BRIDGE.exists() and not CORE_BRIDGE_STAMP.exists(),
                "Partial-install recovery left the verified Manager-only helper binaries.")
        require(not CORE_HELPER_SOCKET_UNIT.exists() and not CORE_HELPER_SOCKET_STAMP.exists()
                and not CORE_HELPER_SERVICE_UNIT.exists() and not CORE_HELPER_SERVICE_STAMP.exists(),
                "Partial-install recovery left the verified Manager-only helper units.")
        archives = list(BACKUP_ROOT.glob("pre-uninstall-*.tar.gz"))
        require(len(archives) == 1 and archives[0].is_file(),
                "Partial-install recovery did not retain its verified Manager backup.")
        log = fixture.systemctl_log()
        require("stop waterwall-manager.service" not in log
                and "disable waterwall-manager.service" not in log,
                "Partial-install recovery attempted to stop or disable a nonexistent Manager service.")
        require("disable --now waterwall-manager-core-helper.socket" in log,
                "Partial-install recovery did not disable only its verified Core helper socket.")
        fixture.assert_unmanaged_untouched()


def test_partial_install_recovery_fails_closed_on_unexpected_install_content() -> None:
    with HostFixture(with_core_runtime=False, partial_install=True) as fixture:
        unexpected = INSTALL_ROOT / "operator-data.txt"
        unexpected.write_text("must remain untouched\\n", encoding="utf-8")
        result = fixture.uninstall("--dry-run", "--recover-partial-install")
        require(result.returncode != 0,
                "Partial-install recovery accepted an unexpected file in the install root.")
        require(unexpected.read_text(encoding="utf-8") == "must remain untouched\\n",
                "Rejected partial-install recovery changed unexpected operator data.")
        require(ENV_FILE.is_file() and STATE_DIR.is_dir()
                and CORE_HELPER_SOCKET_UNIT.is_file(),
                "Rejected partial-install recovery modified Manager state or helper files.")
        fixture.assert_unmanaged_untouched()


def test_uninstall_rollback_paths_are_process_unique() -> None:
    script = UNINSTALL.read_text(encoding="utf-8")
    require(
        'STATE_ROLLBACK="/var/lib/.waterwall-manager-uninstall-${BASHPID}"' in script,
        "State rollback path is not unique to the uninstall process.",
    )
    require(
        'BACKUP_STATE_ROLLBACK="/var/lib/.waterwall-manager-backups-uninstall-${BASHPID}"'
        in script,
        "Private backup-store rollback path is not unique to the uninstall process.",
    )


def main() -> None:
    tests = [
        ("uninstall rollback paths are process-unique", test_uninstall_rollback_paths_are_process_unique),
        ("dry runs are read-only", test_dry_runs_are_read_only),
        ("dry run preserves optional Agent listener state",
         test_dry_run_preserves_optional_agent_listener_unit_and_state),
        ("keep-state uninstall removes only the Agent unit and preserves its config",
         test_keep_state_uninstall_stops_removes_only_agent_unit_and_preserves_agent_state),
        ("Agent listener uninstall rollback restores unit and state",
         test_uninstall_rollback_restores_agent_unit_and_previous_active_enabled_state),
        ("modified Agent unit fails closed",
         test_uninstall_rejects_modified_agent_listener_unit_without_touching_it),
        ("supported legacy systemd unit remains uninstallable", test_dry_run_accepts_supported_legacy_installed_unit),
        ("unexpected StateDirectory fails closed", test_dry_run_rejects_unexpected_state_directory),
        ("remove-state rejects unexpected private backup-store entries",
         test_remove_state_rejects_unexpected_private_backup_store_entries),
        ("other systemd unit drift fails closed", test_dry_run_rejects_other_systemd_unit_drift),
        ("keep-state uninstall preserves Core runtime and unmanaged resources",
         test_apply_keep_state_preserves_core_runtime_and_unmanaged_resources),
        ("remove-state uninstall removes only Manager state",
         test_apply_remove_state_deletes_only_manager_state_and_owned_helper),
        ("backup creation failure is non-destructive",
         test_backup_creation_failure_leaves_installation_intact),
        ("backup verification failure is non-destructive",
         test_backup_verification_failure_leaves_installation_intact),
        ("mid-uninstall failure restores previous application/service state",
         test_mid_uninstall_failure_rolls_back_application_and_service_state),
        ("unexpected install content is preserved (fail closed)",
         test_unexpected_install_content_fails_closed),
        ("full uninstall removes only verified Manager-owned Core",
         test_full_uninstall_removes_only_verified_manager_owned_core),
        ("full uninstall can skip new archives when explicitly confirmed",
         test_full_uninstall_can_skip_new_archives_when_explicitly_confirmed),
        ("interactive uninstall choices apply the expected scope",
         test_interactive_uninstall_choices_apply_expected_scope),
        ("interactive uninstall requires a terminal",
         test_interactive_uninstall_requires_a_terminal),
        ("full uninstall fails closed on Core ownership preflight errors",
         test_full_uninstall_core_preflight_failure_is_non_destructive),
        ("full uninstall restores Manager application when Core removal fails",
         test_full_uninstall_core_failure_restores_manager_application),
        ("backup purge requires separate confirmation",
         test_full_uninstall_backup_purge_requires_second_confirmation),
        ("confirmed full uninstall can purge only Manager archives",
         test_full_uninstall_can_purge_only_manager_archives_when_explicitly_confirmed),
        ("partial-install recovery dry run is explicit and read-only",
         test_partial_install_recovery_requires_explicit_mode_and_dry_run_is_read_only),
        ("partial-install recovery rejects unsafe state directory modes",
         test_partial_install_recovery_rejects_other_state_directory_modes),
        ("partial-install backup failure restores original state directory mode",
         test_partial_install_backup_failure_restores_original_state_directory_mode),
        ("partial-install unsafe home skeleton restores previous modes",
         test_partial_install_recovery_restores_skeleton_modes_when_later_file_is_unsafe),
        ("partial-install recovery removes only Manager-owned files",
         test_partial_install_recovery_removes_only_manager_owned_files),
        ("partial-install recovery fails closed on unexpected content",
         test_partial_install_recovery_fails_closed_on_unexpected_install_content),
    ]
    for label, test in tests:
        test()
        print(f"PASS: {label}", flush=True)
    print("All disposable-host uninstaller acceptance tests passed.", flush=True)


if __name__ == "__main__":
    main()
