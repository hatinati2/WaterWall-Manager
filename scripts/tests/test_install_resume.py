#!/usr/bin/env python3
"""Regression checks for the narrowly scoped interrupted-install recovery."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "resume-install.sh"


def main() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)

    required = (
        'BASE_SOURCE_COMMIT="dd8d151b8f461f666c1940d2cbe98e2e9bf7fc98"',
        'CORE_HELPER_FIX_COMMIT="6b3ea65072124898e60df2fae5a96442c02a23f6"',
        'git -C "$SOURCE_DIR" merge --ff-only origin/main',
        'diff --quiet HEAD origin/main -- backend/build backend frontend',
        'source "$SOURCE_DIR/scripts/lib/ensure-core.sh"',
        'bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"',
        'bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"',
        'systemctl enable --now "$MANAGER_SERVICE"',
        'curl --silent --show-error --fail --max-time 2 "$health_url"',
        'chown root:waterwall-manager "$ENV_DIR" "$ENV_FILE"',
        'WM_PANEL_BASE_PATH',
        'WM_PANEL_SESSION_SECRET',
    )
    for item in required:
        assert item in text, f"recovery script is missing required guard/action: {item}"

    forbidden = (
        "apt-get ",
        "npm install",
        "git reset",
        "git clean",
        "rm -rf",
        "systemctl stop ",
        "systemctl disable ",
        'systemctl enable --now "$AGENT_SERVICE"',
        'source "$ENV_FILE"',
    )
    for item in forbidden:
        assert item not in text, f"recovery script contains a forbidden operation: {item}"
    assert re.search(r"(?m)^[ \\t]*visudo -c >/dev/null", text) is None

    assert '[[ ! -e "$MANAGER_UNIT" && ! -L "$MANAGER_UNIT" ]]' in text
    assert '[[ ! -e "$MANAGER_DROPINS" && ! -L "$MANAGER_DROPINS" ]]' in text
    assert '[[ ! -e "/etc/systemd/system/$AGENT_SERVICE"' in text
    assert 'git status --porcelain --untracked-files=no' in text
    assert 'git diff --name-only HEAD origin/main' in text
    assert 'ufw allow "$WM_PANEL_PORT/tcp"' in text
    print("Interrupted-install recovery regression checks passed.")


if __name__ == "__main__":
    main()
