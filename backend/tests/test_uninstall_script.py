import subprocess
from pathlib import Path


def run_uninstaller(*args):
    repository_root = Path(__file__).resolve().parents[2]
    script = repository_root / "scripts" / "uninstall.sh"
    return subprocess.run(
        ["bash", str(script), *args],
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
    )


def test_uninstaller_help_describes_manager_only_scope():
    result = run_uninstaller("--help")

    assert result.returncode == 0
    assert "Dry run (default; no changes)" in result.stdout
    assert "waterwall-manager.service" in result.stdout
    assert "UFW/cloud firewall rules" in result.stdout
    assert "NOT encrypted" in result.stdout


def test_uninstaller_rejects_apply_without_manager_confirmation():
    result = run_uninstaller("--apply", "--keep-state")

    assert result.returncode != 0
    assert "--confirm-manager-only" in result.stderr


def test_uninstaller_requires_separate_state_removal_confirmation():
    result = run_uninstaller("--apply", "--remove-state", "--confirm-manager-only")

    assert result.returncode != 0
    assert "--confirm-remove-state" in result.stderr


def test_uninstaller_rejects_conflicting_dry_run_and_apply():
    result = run_uninstaller("--dry-run", "--apply", "--keep-state")

    assert result.returncode != 0
    assert "cannot be combined" in result.stderr


def test_uninstaller_rejects_unknown_options_before_host_checks():
    result = run_uninstaller("--unexpected")

    assert result.returncode != 0
    assert "Unexpected argument" in result.stderr



def test_uninstall_removes_only_the_core_helper_permission_and_preserves_core_runtime() -> None:
    script = (Path(__file__).parents[2] / "scripts" / "uninstall.sh").read_text(
        encoding="utf-8"
    )

    assert 'readonly CORE_HELPER="/usr/local/libexec/waterwall-manager-core"' in script
    assert 'readonly CORE_SUDOERS="/etc/sudoers.d/waterwall-manager-core"' in script
    assert 'rm -f -- "$CORE_SUDOERS"' in script
    assert 'if (( CORE_RUNTIME_PRESENT == 0 )); then' in script
    assert 'rm -f -- "$CORE_HELPER" "$CORE_HELPER_STAMP"' in script
    # The helper is removed only when no Manager-owned Core runtime remains.
    assert 'if (( CORE_RUNTIME_PRESENT == 0 )); then' in script
    assert "Core binary and service remain untouched" in script
    assert "its binary, dedicated systemd unit, config and running state are preserved" in script
    assert 'rm -rf -- "/opt/waterwall-manager-core"' not in script
    assert 'systemctl stop waterwall-manager-core.service' not in script
