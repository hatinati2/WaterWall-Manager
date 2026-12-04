#!/usr/bin/env python3
"""Regression test for upgrade checkout permissions under the private staging umask."""

from __future__ import annotations

import os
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


def test_upgrade_clone_restores_runtime_read_and_traverse_permissions() -> None:
    script = UPGRADE_SCRIPT.read_text(encoding="utf-8")
    assert EXPECTED_CLONE_BLOCK in script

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


if __name__ == "__main__":
    test_upgrade_clone_restores_runtime_read_and_traverse_permissions()
    print("Upgrade source permission regression test passed.")
