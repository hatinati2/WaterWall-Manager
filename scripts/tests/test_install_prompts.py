#!/usr/bin/env python3
"""Exercise the interactive installer prompts through a real pseudo-terminal."""

from __future__ import annotations

import os
import pty
import select
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMAND = r"""
set -e
source "$1/scripts/lib/panel-port.sh"
source "$1/scripts/lib/admin-setup.sh"
wm_panel_http_port_available() { return 0; }
wm_prompt_panel_install_settings
[[ "$WM_ADMIN_PASSWORD_HASH" == scrypt\$16384\$8\$1\$* ]]
printf '\nPROMPT_RESULT=%s|%s|hash-ok\n' "$WM_PANEL_HTTP_PORT" "$WM_ADMIN_USERNAME"
"""


def read_until(fd: int, marker: bytes, timeout: float = 8.0) -> bytes:
    output = bytearray()
    deadline = time.monotonic() + timeout
    while marker not in output:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(
                f"Timed out waiting for {marker.decode(errors='replace')!r}; "
                f"terminal output: {output.decode(errors='replace')}"
            )
        readable, _, _ = select.select([fd], [], [], remaining)
        if not readable:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            raise RuntimeError(
                f"Terminal closed before {marker!r}; "
                f"output: {output.decode(errors='replace')}"
            )
        output.extend(chunk)
    return bytes(output)


def main() -> int:
    pid, master_fd = pty.fork()
    if pid == 0:
        os.execl("/bin/bash", "bash", "-c", COMMAND, "bash", str(ROOT))

    transcript = bytearray()
    try:
        transcript.extend(read_until(master_fd, b"HTTP panel TCP port"))
        os.write(master_fd, b"28457\n")

        transcript.extend(read_until(master_fd, b"Panel admin username"))
        os.write(master_fd, b"test-admin\n")

        transcript.extend(read_until(master_fd, b"Panel admin password"))
        os.write(master_fd, b"Test-Only-Password-24\n")

        transcript.extend(read_until(master_fd, b"Repeat panel admin password"))
        os.write(master_fd, b"Test-Only-Password-24\n")

        transcript.extend(read_until(master_fd, b"PROMPT_RESULT=28457|test-admin|hash-ok"))
        _, status = os.waitpid(pid, 0)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise RuntimeError(f"Prompt test exited unexpectedly: status={status}")
    except Exception as exc:  # noqa: BLE001 - report the PTY failure clearly
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        print(f"Installer prompt regression test failed: {exc}", file=sys.stderr)
        print(transcript.decode(errors="replace"), file=sys.stderr)
        return 1
    finally:
        os.close(master_fd)

    print("Interactive installer prompt regression test passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
