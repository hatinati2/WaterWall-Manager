import subprocess
from pathlib import Path

SCRIPT = Path(__file__).parents[2] / "scripts" / "lib" / "admin-setup.sh"


def test_admin_setup_script_has_valid_shell_syntax():
    subprocess.run(["bash", "-n", str(SCRIPT)], check=True, timeout=5)


def test_installer_prompts_for_single_admin_and_persists_only_hash():
    script = SCRIPT.read_text(encoding="utf-8")
    assert "Panel admin username" in script
    assert "Panel admin password" in script
    assert "read -r -s password" in script
    assert "read -r -s confirmation" in script
    assert "hashlib.scrypt" in script
    assert "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH" in script
    assert "WATERWALL_MANAGER_BASE_PATH" in script
    assert "secrets.token_urlsafe(32)" in script
    assert "chmod 600" in script
    assert "wm_prompt_panel_http_port" in script
    assert "wm_print_panel_access_details" in script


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
