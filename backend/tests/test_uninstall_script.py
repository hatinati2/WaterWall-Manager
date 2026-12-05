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
    assert "Default operation is a read-only dry run" in result.stdout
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



def test_uninstaller_full_mode_uses_manager_owned_core_helper_only() -> None:
    script = (Path(__file__).parents[2] / "scripts" / "uninstall.sh").read_text(
        encoding="utf-8"
    )

    assert 'readonly CORE_HELPER="/usr/local/libexec/waterwall-manager-core"' in script
    assert 'readonly CORE_SUDOERS="/etc/sudoers.d/waterwall-manager-core"' in script
    assert 'rm -f -- "$CORE_SUDOERS"' in script
    assert 'if (( CORE_RUNTIME_PRESENT == 0 )); then' in script
    assert 'if [[ "$MODE" == "full" || "$CORE_RUNTIME_PRESENT" -eq 0 ]]; then' in script
    assert '"$CORE_HELPER" verify-uninstall' in script
    assert '"$CORE_HELPER" uninstall' in script
    assert '--confirm-remove-all' in script
    assert '--purge-backups' in script
    assert "unrelated WaterWall services, binaries, configs, listeners and tunnels" in script
    # Core files and the Core unit are removed only inside the fixed, ownership-verifying helper.
    assert 'rm -rf -- "/opt/waterwall-manager-core"' not in script
    assert 'systemctl stop waterwall-manager-core.service' not in script
