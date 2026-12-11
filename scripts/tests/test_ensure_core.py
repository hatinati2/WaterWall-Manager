#!/usr/bin/env python3
"""Disposable tests for the Core bootstrap helper and explicit setup boundaries."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIBRARY = ROOT / "scripts" / "lib" / "ensure-core.sh"
INSTALL_SCRIPT = ROOT / "scripts" / "install.sh"
UPGRADE_SCRIPT = ROOT / "scripts" / "upgrade.sh"


def run_bootstrap(status_payload: str, *, install_exit: int = 0) -> tuple[subprocess.CompletedProcess[str], str]:
    with tempfile.TemporaryDirectory(prefix="wm-core-bootstrap-") as temporary:
        root = Path(temporary)
        helper = root / "helper"
        status_file = root / "status.json"
        calls_file = root / "calls.log"
        helper.write_text(
            """#!/usr/bin/env bash
set -eu
case "${1:-}" in
  status)
    cat "$WM_TEST_STATUS_FILE"
    ;;
  install)
    printf '%s\n' "$*" >> "$WM_TEST_CALLS_FILE"
    [[ "${2:-}" == "--version" && "${3:-}" == "latest" ]] || exit 91
    exit "${WM_TEST_INSTALL_EXIT:-0}"
    ;;
  *)
    exit 92
    ;;
esac
""",
            encoding="utf-8",
        )
        helper.chmod(0o750)
        status_file.write_text(status_payload, encoding="utf-8")
        env = os.environ.copy()
        env.update({
            "WM_TEST_STATUS_FILE": str(status_file),
            "WM_TEST_CALLS_FILE": str(calls_file),
            "WM_TEST_INSTALL_EXIT": str(install_exit),
        })
        command = (
            'source "$1"; '
            'wm_ensure_manager_owned_core "$2" "Core bootstrap test"'
        )
        result = subprocess.run(
            ["bash", "-c", command, "core-bootstrap-test", str(LIBRARY), str(helper)],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )
        calls = calls_file.read_text(encoding="utf-8") if calls_file.exists() else ""
        return result, calls


def test_missing_core_installs_latest_once() -> None:
    result, calls = run_bootstrap(
        '{"ok":true,"result":{"status":{"installed":false,"ownership":"not_installed"}}}'
    )
    assert result.returncode == 0, result.stderr
    assert calls == "install --version latest\n"
    assert "installed" in result.stdout.lower()


def test_existing_manager_owned_core_is_not_updated_or_restarted() -> None:
    result, calls = run_bootstrap(
        '{"ok":true,"result":{"status":{"installed":true,"ownership":"manager_owned"}}}'
    )
    assert result.returncode == 0, result.stderr
    assert calls == ""
    assert "already installed" in result.stdout.lower()


def test_invalid_status_fails_closed_without_installing() -> None:
    result, calls = run_bootstrap('{"ok":false,"code":"ownership_conflict"}')
    assert result.returncode != 0
    assert calls == ""
    assert "core status response was invalid" in result.stderr.lower()


def test_failed_core_download_is_nonzero_but_does_not_run_other_actions() -> None:
    result, calls = run_bootstrap(
        '{"ok":true,"result":{"status":{"installed":false,"ownership":"not_installed"}}}',
        install_exit=45,
    )
    assert result.returncode != 0
    assert calls == "install --version latest\n"
    assert "retry from waterwall core" in result.stderr.lower()


def test_panel_install_skips_core_bootstrap_but_upgrade_retains_its_guard() -> None:
    install_script = INSTALL_SCRIPT.read_text(encoding="utf-8")
    upgrade_script = UPGRADE_SCRIPT.read_text(encoding="utf-8")

    assert 'source "$SOURCE_DIR/scripts/lib/ensure-core.sh"' not in install_script
    assert "wm_ensure_manager_owned_core" not in install_script
    assert "Skipping automatic WaterWall Core installation" in install_script
    assert 'source "$SOURCE_DIR/scripts/lib/ensure-core.sh"' in upgrade_script
    assert 'wm_ensure_manager_owned_core "/usr/local/libexec/waterwall-manager-core"' in upgrade_script


def main() -> None:
    test_missing_core_installs_latest_once()
    test_existing_manager_owned_core_is_not_updated_or_restarted()
    test_invalid_status_fails_closed_without_installing()
    test_failed_core_download_is_nonzero_but_does_not_run_other_actions()
    test_panel_install_skips_core_bootstrap_but_upgrade_retains_its_guard()
    print("Core bootstrap helper and setup-boundary tests passed.")


if __name__ == "__main__":
    main()
