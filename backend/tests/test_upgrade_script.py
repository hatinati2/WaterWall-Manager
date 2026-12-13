import subprocess
from pathlib import Path


def test_upgrade_help_describes_manager_only_scope():
    repository_root = Path(__file__).resolve().parents[2]
    script = repository_root / "scripts" / "upgrade.sh"

    result = subprocess.run(
        ["bash", str(script), "--help"],
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert "selected branch (feat/beginner-first-multiprotocol-setup by default in staging)" in result.stdout
    assert "WATERWALL_MANAGER_UPGRADE_BRANCH=feat/beginner-first-multiprotocol-setup" in result.stdout
    assert "Only waterwall-manager.service" in result.stdout
    assert "waterwall-manager-agent.service" in result.stdout
    assert "preserving its prior enabled/active state" in result.stdout
    assert "No WaterWall Core, tunnel, Hiddify, HAProxy" in result.stdout
    assert "not encrypted" in result.stdout


def test_upgrade_rejects_unknown_options_before_host_checks():
    repository_root = Path(__file__).resolve().parents[2]
    script = repository_root / "scripts" / "upgrade.sh"

    result = subprocess.run(
        ["bash", str(script), "--unexpected"],
        cwd=repository_root,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "Unexpected argument" in result.stderr
