import os
import pty
import select
import socket
import subprocess
import time
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "lib" / "panel-port.sh"


def bash_result(command: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", f'source "$1"; shift; {command}', "panel-port-test", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def test_panel_port_validation_enforces_unprivileged_range_and_digits() -> None:
    for value in ("1024", "18765", "65535", "01876"):
        result = bash_result('wm_valid_panel_http_port "$1"', value)
        assert result.returncode == 0

    for value in ("", "80", "443", "1023", "65536", "123456", "abc", "18 765", "-1"):
        result = bash_result('wm_valid_panel_http_port "$1"', value)
        assert result.returncode != 0


def test_port_availability_detects_an_existing_wildcard_listener() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0", 0))
        port = listener.getsockname()[1]
        result = bash_result('wm_panel_http_port_available "$1"', str(port))

    assert result.returncode != 0


def test_port_availability_accepts_an_unused_port() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    result = bash_result('wm_panel_http_port_available "$1"', str(port))

    assert result.returncode == 0


def test_existing_tunnel_listeners_do_not_block_a_different_panel_port() -> None:
    listeners: list[socket.socket] = []
    try:
        for _ in range(2):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("0.0.0.0", 0))
            listener.listen(1)
            listeners.append(listener)

        occupied_ports = {listener.getsockname()[1] for listener in listeners}
        panel_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        panel_probe.bind(("127.0.0.1", 0))
        panel_port = panel_probe.getsockname()[1]
        panel_probe.close()

        assert panel_port not in occupied_ports
        for port in occupied_ports:
            result = bash_result('wm_panel_http_port_available "$1"', str(port))
            assert result.returncode != 0

        result = bash_result('wm_panel_http_port_available "$1"', str(panel_port))
        assert result.returncode == 0
    finally:
        for listener in listeners:
            listener.close()


def test_prompt_reads_from_controlling_terminal_and_retries_invalid_values() -> None:
    pid, master_fd = pty.fork()
    if pid == 0:
        # Simulate a piped installer: stdin is not the terminal, while /dev/tty
        # remains available for interactive input.
        os.close(0)
        os.open(os.devnull, os.O_RDONLY)
        os.execv(
            "/bin/bash",
            [
                "/bin/bash",
                "-c",
                (
                    'source "$1"; '
                    'wm_panel_http_port_available() { [[ "$1" == "23145" ]]; }; '
                    "wm_prompt_panel_http_port"
                ),
                "panel-port-pty-test",
                str(SCRIPT),
            ],
        )

    transcript = bytearray()
    sent = False
    try:
        deadline = time.monotonic() + 5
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
                if b"HTTP panel TCP port" in transcript and not sent:
                    os.write(master_fd, b"80\n99999\n23145\n")
                    sent = True

            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                pid = -1
                assert os.waitstatus_to_exitcode(status) == 0
                break
        else:
            raise AssertionError("The interactive port prompt timed out")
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
    assert sent is True
    assert "Enter a whole TCP port" in output
    assert "23145" in output


def test_prompt_fails_closed_without_a_controlling_terminal() -> None:
    result = bash_result("wm_prompt_panel_http_port")

    assert result.returncode == 2
    assert "no controlling terminal" in result.stderr



def run_prompt_pty(input_bytes: bytes, availability_check: str) -> str:
    pid, master_fd = pty.fork()
    if pid == 0:
        os.close(0)
        os.open(os.devnull, os.O_RDONLY)
        os.execv(
            "/bin/bash",
            [
                "/bin/bash",
                "-c",
                (
                    'source "$1"; '
                    f"wm_panel_http_port_available() {{ {availability_check}; }}; "
                    "wm_prompt_panel_http_port"
                ),
                "panel-port-pty-default-test",
                str(SCRIPT),
            ],
        )

    transcript = bytearray()
    sent = False
    try:
        deadline = time.monotonic() + 5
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
                if b"HTTP panel TCP port" in transcript and not sent:
                    os.write(master_fd, input_bytes)
                    sent = True

            waited, status = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                pid = -1
                assert os.waitstatus_to_exitcode(status) == 0
                break
        else:
            raise AssertionError("The interactive port prompt timed out")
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

    assert sent is True
    return transcript.decode(errors="replace")


def test_empty_port_prompt_uses_documented_default_18765() -> None:
    output = run_prompt_pty(b"\n", '[[ "$1" == "18765" ]]')
    assert "HTTP panel TCP port [18765]" in output
    assert "18765" in output


def test_busy_default_port_prompts_for_an_available_override() -> None:
    output = run_prompt_pty(b"\n23145\n", '[[ "$1" == "23145" ]]')
    assert "HTTP panel TCP port [18765]" in output
    assert "That port is not available" in output
    assert "23145" in output
