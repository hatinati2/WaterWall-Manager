#!/usr/bin/env python3
"""Regression tests for staged upgrade permissions under the private maintenance umask."""

from __future__ import annotations

import stat
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UPGRADE_SCRIPT = ROOT / "scripts" / "upgrade.sh"

EXPECTED_CLONE_BLOCK = """(
  # The staging directory stays private under umask 077; the installed
  # checkout must be traversable by the unprivileged systemd service user.
  umask 022
  git clone --depth 1 --branch "$REPOSITORY_BRANCH" "$REPOSITORY_URL" "$STAGE_SOURCE"
)"""

EXPECTED_VENV_BLOCK = """(
  # Keep the outer maintenance process private, but make the root-owned
  # runtime readable/traversable by the unprivileged systemd service account.
  umask 022
  python3 -m venv "$VENV_DIR"
  "$VENV_DIR/bin/python" -m pip install --no-cache-dir "$SOURCE_DIR/backend"
)"""

EXPECTED_FRONTEND_PERMISSIONS = """find "$STAGE_SOURCE/frontend/dist" -type d -exec chmod 0755 {} +
find "$STAGE_SOURCE/frontend/dist" -type f -exec chmod 0644 {} +"""


def test_upgrade_script_normalizes_all_service_runtime_permissions() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert EXPECTED_CLONE_BLOCK in script
    assert EXPECTED_VENV_BLOCK in script
    assert EXPECTED_FRONTEND_PERMISSIONS in script
    assert 'runuser -u waterwall-manager -- "$VENV_DIR/bin/python" -c' in script



def test_upgrade_reports_local_changes_without_modifying_them() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert "local_changes_to_review=()" in script
    assert "Local changes detected; no files have been modified. Review these paths first:" in script
    assert "preserve or review them before upgrading" in script
    assert '"?? frontend/package-lock.json"' in script



def test_upgrade_preserves_generated_backend_build_directory() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "/backend/build/" in ignore
    assert '"?? backend/build/"' in script
    assert "PRESERVE_BACKEND_BUILD=1" in script
    assert 'cp -a -- "$SOURCE_DIR/backend/build" "$STAGE_SOURCE/backend/build"' in script
    assert "contains a symlink or special file" in script
    assert "contains non-root-owned files" in script


def test_gitignores_future_backend_build_artifacts() -> None:
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="wm-build-ignore-") as temporary:
        root = Path(temporary)
        subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=10)
        (root / ".gitignore").write_text(ignore, encoding="utf-8")
        (root / "backend" / "build").mkdir(parents=True)
        (root / "backend" / "build" / "artifact.txt").write_text("generated\n", encoding="utf-8")
        status = subprocess.run(
            ["git", "-C", str(root), "status", "--short", "--untracked-files=normal"],
            text=True, capture_output=True, check=True, timeout=10,
        )
        assert "backend/build" not in status.stdout




def test_upgrade_clone_restores_runtime_read_and_traverse_permissions() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-upgrade-permissions-") as temporary:
        root = Path(temporary)
        repository = root / "repository"
        repository.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(repository)], check=True, timeout=10)
        subprocess.run(
            ["git", "-C", str(repository), "config", "user.name", "Upgrade Permission Test"],
            check=True,
            timeout=10,
        )
        subprocess.run(
            ["git", "-C", str(repository), "config", "user.email", "upgrade-test@example.invalid"],
            check=True,
            timeout=10,
        )

        backend = repository / "backend"
        scripts = repository / "scripts"
        backend.mkdir()
        scripts.mkdir()
        (backend / "__init__.py").write_text("VALUE = 1\n", encoding="utf-8")
        executable = scripts / "run.sh"
        executable.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        executable.chmod(0o755)
        subprocess.run(["git", "-C", str(repository), "add", "."], check=True, timeout=10)
        subprocess.run(
            ["git", "-C", str(repository), "commit", "-m", "fixture"],
            check=True,
            timeout=10,
        )

        stage_parent = root / "private-stage"
        stage_parent.mkdir(mode=0o700)
        stage_source = stage_parent / "source"
        installed_source = root / "installed-source"
        clone_and_move = r"""
set -eu
umask 077
(
  umask 022
  git clone --quiet --depth 1 --branch main "$1" "$2"
)
chmod -R go-w "$2"
mv "$2" "$3"
"""
        subprocess.run(
            ["bash", "-c", clone_and_move, "upgrade-permission-test",
             str(repository), str(stage_source), str(installed_source)],
            check=True,
            timeout=20,
        )

        assert stat.S_IMODE(stage_parent.stat().st_mode) == 0o700
        for directory in (installed_source, installed_source / "backend", installed_source / "scripts"):
            mode = stat.S_IMODE(directory.stat().st_mode)
            assert mode & 0o055 == 0o055, f"{directory} is not readable/traversable: {mode:o}"

        backend_file = installed_source / "backend" / "__init__.py"
        assert stat.S_IMODE(backend_file.stat().st_mode) == 0o644
        assert stat.S_IMODE((installed_source / "scripts" / "run.sh").stat().st_mode) == 0o755


def test_upgrade_virtualenv_is_readable_after_private_outer_umask() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-upgrade-venv-") as temporary:
        root = Path(temporary)
        venv_path = root / "venv"
        create_venv = r"""
set -eu
umask 077
(
  umask 022
  python3 -m venv "$1"
)
"""
        subprocess.run(
            ["bash", "-c", create_venv, "upgrade-venv-permission-test", str(venv_path)],
            check=True,
            timeout=45,
        )

        directories = [venv_path, *(path for path in venv_path.rglob("*") if path.is_dir())]
        for directory in directories:
            mode = stat.S_IMODE(directory.stat().st_mode)
            assert mode & 0o055 == 0o055, f"{directory} is not readable/traversable: {mode:o}"
            assert mode & 0o022 == 0, f"{directory} is group/world writable: {mode:o}"

        interpreter = venv_path / "bin" / "python"
        assert interpreter.exists()
        assert interpreter.stat().st_mode & 0o111 == 0o111
        subprocess.run(
            [str(interpreter), "-c", "import sys; assert sys.prefix != sys.base_prefix"],
            check=True,
            timeout=10,
        )


def test_frontend_assets_are_normalized_for_the_manager_service_user() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-upgrade-frontend-") as temporary:
        dist = Path(temporary) / "dist"
        nested = dist / "assets"
        nested.mkdir(parents=True, mode=0o700)
        index = dist / "index.html"
        asset = nested / "index.js"
        index.write_text("<html></html>\n", encoding="utf-8")
        asset.write_text("export {};\n", encoding="utf-8")
        dist.chmod(0o700)
        nested.chmod(0o700)
        index.chmod(0o600)
        asset.chmod(0o600)

        normalize = r"""
set -eu
find "$1" -type d -exec chmod 0755 {} +
find "$1" -type f -exec chmod 0644 {} +
"""
        subprocess.run(
            ["bash", "-c", normalize, "upgrade-frontend-permission-test", str(dist)],
            check=True,
            timeout=10,
        )
        assert stat.S_IMODE(dist.stat().st_mode) == 0o755
        assert stat.S_IMODE(nested.stat().st_mode) == 0o755
        assert stat.S_IMODE(index.stat().st_mode) == 0o644
        assert stat.S_IMODE(asset.stat().st_mode) == 0o644


def test_upgrade_refreshes_only_the_exact_manager_unit_and_rolls_it_back() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert 'cmp -s "$SERVICE_FILE" "$STAGE_SOURCE/deploy/systemd/waterwall-manager.service"' in script
    assert 'cmp -s "$SERVICE_FILE" "$SOURCE_DIR/deploy/systemd/waterwall-manager.service"' in script
    assert 'git hash-object "$SERVICE_FILE"' in script
    assert "a207b96105cda3190850365bd7dfd790bcda110c" in script
    assert "known Manager templates" in script
    assert "differs from both known Manager templates" in script
    assert 'cp -a -- "$SERVICE_FILE" "$MANAGER_UNIT_ROLLBACK_FILE"' in script
    assert "MANAGER_UNIT_WAS_UPDATED=1" in script
    assert 'install -o root -g root -m 0644 \\\n    "$SOURCE_DIR/deploy/systemd/waterwall-manager.service" "$SERVICE_FILE"' in script
    assert 'install -o root -g root -m 0644 "$MANAGER_UNIT_ROLLBACK_FILE" "$SERVICE_FILE"' in script
    assert "systemctl daemon-reload" in script


def test_upgrade_allows_validated_staging_branch_and_never_installs_tunnel_engines() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert 'readonly REPOSITORY_BRANCH="${WATERWALL_MANAGER_UPGRADE_BRANCH:-feat/beginner-first-multiprotocol-setup}"' in script
    assert 'git check-ref-format --branch "$REPOSITORY_BRANCH"' in script
    assert 'git clone --depth 1 --branch "$REPOSITORY_BRANCH"' in script
    assert 'bash "$SOURCE_DIR/scripts/lib/install-core-helper.sh"' in script
    assert "wm_ensure_manager_owned_core" not in script
    assert "No tunnel engine or unrelated service was installed, upgraded, or restarted." in script

def test_upgrade_runs_backup_cli_from_staged_source_before_install_swap() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    runner = """run_staged_backup_cli() {
  PYTHONPATH="$STAGE_SOURCE/backend" "$VENV_DIR/bin/python" -m waterwall_manager.backup_cli "$@"
}"""
    assert runner in script
    assert 'run_staged_backup_cli create \\' in script
    assert 'run_staged_backup_cli verify "$BACKUP_FILE"' in script
    direct_backup_calls = [
        line for line in script.splitlines()
        if line.lstrip().startswith('"$VENV_DIR/bin/python" -m waterwall_manager.backup_cli')
    ]
    assert direct_backup_calls == []


def test_upgrade_uses_current_staging_branch_by_default_and_validates_overrides() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    staging_branch = "feat/beginner-first-multiprotocol-setup"
    assert "WATERWALL_MANAGER_UPGRADE_BRANCH:-" + staging_branch + "}" in script
    assert 'git clone --depth 1 --branch "$REPOSITORY_BRANCH" "$REPOSITORY_URL" "$STAGE_SOURCE"' in script
    assert f"https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/{staging_branch}/scripts/upgrade.sh" in script
    assert f"WATERWALL_MANAGER_UPGRADE_BRANCH={staging_branch}" in script
    assert "feature/one-time-agent-pairing" not in script
    assert 'git check-ref-format --branch "$REPOSITORY_BRANCH"' in script


def test_upgrade_verifies_manager_backup_before_stopping_and_preserves_service_states() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    backup_create = script.index("run_staged_backup_cli create")
    backup_verify = script.index('run_staged_backup_cli verify "$BACKUP_FILE"')
    manager_state_capture = script.index('if systemctl is-active --quiet "$SERVICE_NAME"; then')
    agent_state_capture = script.index('if systemctl is-active --quiet "$AGENT_SERVICE_NAME"; then')
    agent_stop = script.index('systemctl stop "$AGENT_SERVICE_NAME"', backup_verify)
    manager_stop = script.index('systemctl stop "$SERVICE_NAME"', backup_verify)
    assert backup_create < backup_verify < manager_state_capture < agent_state_capture
    assert backup_verify < agent_stop < manager_stop
    assert "if (( WAS_ACTIVE == 1 )); then" in script
    assert "if (( AGENT_WAS_ACTIVE == 1 )); then" in script
    assert 'log "The Manager was inactive before the upgrade and remains inactive."' in script
    assert "The previously active Agent listener did not become active." in script
    assert 'systemctl start "$SERVICE_NAME"' in script
    assert 'systemctl start "$AGENT_SERVICE_NAME"' in script
    assert 'rm -rf -- "$SOURCE_ROLLBACK" "$VENV_ROLLBACK"' in script
    assert 'rm -f -- "$BACKUP_FILE"' not in script


def test_upgrade_stays_manager_only_and_does_not_change_panel_or_pairing() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert 'readonly ENV_FILE="/etc/waterwall-manager/manager.env"' in script
    assert 'readonly STATE_DIR="/var/lib/waterwall-manager"' in script
    assert 'readonly SERVICE_NAME="waterwall-manager.service"' in script
    assert "waterwall-manager-agent.service" in script
    assert "No tunnel engine or unrelated service was installed, upgraded, or restarted." in script
    assert "An existing Manager-owned Core version/service and all unmanaged WaterWall resources were left unchanged." in script
    assert "apt-get" not in script
    assert "ufw" not in script.lower()
    assert "WATERWALL_MANAGER_PORT" in script and "WATERWALL_MANAGER_BASE_PATH" in script
    assert "install.sh" not in script
    assert "waterwall-manager-core.service" not in script


if __name__ == "__main__":
    test_upgrade_script_normalizes_all_service_runtime_permissions()
    test_upgrade_preserves_generated_backend_build_directory()
    test_gitignores_future_backend_build_artifacts()
    test_upgrade_clone_restores_runtime_read_and_traverse_permissions()
    test_upgrade_virtualenv_is_readable_after_private_outer_umask()
    test_frontend_assets_are_normalized_for_the_manager_service_user()
    test_upgrade_allows_validated_staging_branch_and_never_installs_tunnel_engines()
    test_upgrade_runs_backup_cli_from_staged_source_before_install_swap()
    test_upgrade_refreshes_only_the_exact_manager_unit_and_rolls_it_back()
    test_upgrade_uses_current_staging_branch_by_default_and_validates_overrides()
    test_upgrade_verifies_manager_backup_before_stopping_and_preserves_service_states()
    test_upgrade_stays_manager_only_and_does_not_change_panel_or_pairing()
    print("Upgrade regression tests passed.")
