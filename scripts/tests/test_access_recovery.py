#!/usr/bin/env python3
"""Check the panel access recovery command's safe CLI and password-reset contract."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "recover-access.sh"


def test_recovery_script_has_valid_shell_syntax() -> None:
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)


def test_help_is_available_without_root_and_documents_both_actions() -> None:
    result = subprocess.run(
        ["bash", str(SCRIPT), "--help"],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert "recover-access.sh show" in result.stdout
    assert "recover-access.sh reset-password" in result.stdout
    assert "old password cannot be recovered" in result.stdout


def test_recovery_does_not_source_or_print_manager_secrets() -> None:
    script = SCRIPT.read_text(encoding="utf-8")
    assert "source " not in script
    assert "eval " not in script
    assert 'read -r -s password' in script
    assert 'read -r -s confirmation' in script
    assert "hashlib.scrypt" in script
    assert "n=2**14, r=8, p=1" in script
    assert "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH" in script
    assert "WATERWALL_MANAGER_SESSION_SECRET" in script
    assert "os.replace(temporary, path)" in script
    assert "O_NOFOLLOW" in script
    assert "secrets.token_bytes(48)" in script
    assert "existing panel sessions are invalid" in script
    assert "Password:" in script
    assert "not retrievable" in script


if __name__ == "__main__":
    test_recovery_script_has_valid_shell_syntax()
    test_help_is_available_without_root_and_documents_both_actions()
    test_recovery_does_not_source_or_print_manager_secrets()
    print("Access recovery command checks passed.")
