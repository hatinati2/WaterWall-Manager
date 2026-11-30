import base64
import os
import pty
import re
import select
import subprocess
import time
from pathlib import Path

from waterwall_manager.auth import verify_password

SCRIPT = Path(__file__).parents[2] / "scripts" / "lib" / "admin-setup.sh"
PORT_SCRIPT = Path(__file__).parents[2] / "scripts" / "lib" / "panel-port.sh"
PASSWORD = "correct horse battery"


def test_installer_prompts_for_port_username_and_password(tmp_path):
    env_file = tmp_path / "waterwall-manager.env"
    pid, master_fd = pty.fork()
    if pid == 0:
        os.close(0)
        os.open(os.devnull, os.O_RDONLY)
        os.execv(
            "/bin/bash",
            [
                "/bin/bash",
                "-c",
                'source "$1"; source "$2"; wm_panel_http_port_available() { return 0; }; wm_prompt_panel_install_settings && wm_write_admin_environment "$3" && printf "\nPROMPT_OK:%s:%s:%s\n" "$WM_PANEL_HTTP_PORT" "$WM_ADMIN_USERNAME" "$WM_PANEL_BASE_PATH"',
                "admin-setup-pty-test",
                str(PORT_SCRIPT),
                str(SCRIPT),
                str(env_file),
            ],
        )

    transcript = bytearray()
    sent_port = False
    sent_username = False
    password_prompts = 0
    completed = False
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master_fd], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                transcript.extend(chunk)
                visible = transcript.decode(errors="replace")
                if "HTTP panel TCP port" in visible and not sent_port:
                    os.write(master_fd, b"23145\n")
                    sent_port = True
                if "Panel admin username" in visible and not sent_username:
                    os.write(master_fd, b"admin_user\n")
                    sent_username = True
                if "Panel admin password" in visible and password_prompts == 0:
                    os.write(master_fd, PASSWORD.encode() + b"\n")
                    password_prompts = 1
                if "Repeat panel admin password" in visible and password_prompts == 1:
                    os.write(master_fd, PASSWORD.encode() + b"\n")
                    password_prompts = 2

            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                pid = -1
                assert os.waitstatus_to_exitcode(status) == 0
                completed = True
                break
        assert completed, "combined panel setup prompt did not finish"
    finally:
        if pid > 0:
            try:
                os.kill(pid, 9)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
        os.close(master_fd)

    output = transcript.decode(errors="replace")
    assert sent_port and sent_username
    assert password_prompts == 2
    assert "PROMPT_OK:23145:admin_user:" in output
    assert PASSWORD not in output
    assert env_file.exists()
    assert env_file.stat().st_mode & 0o777 == 0o600

    values = dict(
        line.split("=", 1)
        for line in env_file.read_text(encoding="utf-8").splitlines()
    )
    assert values["WATERWALL_MANAGER_PORT"] == "23145"
    assert values["WATERWALL_MANAGER_ADMIN_USERNAME"] == "admin_user"
    assert verify_password(PASSWORD, values["WATERWALL_MANAGER_ADMIN_PASSWORD_HASH"])
    assert re.fullmatch(r"/[A-Za-z0-9_-]{32,100}", values["WATERWALL_MANAGER_BASE_PATH"])
    assert len(base64.urlsafe_b64decode(values["WATERWALL_MANAGER_SESSION_SECRET"])) >= 32


def test_installer_fails_without_controlling_terminal():
    result = subprocess.run(
        ["bash", "-c", f'source "{SCRIPT}"; wm_prompt_admin_settings'],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    assert result.returncode == 2
    assert "no controlling terminal" in result.stderr
