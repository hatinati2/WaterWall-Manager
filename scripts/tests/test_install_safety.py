#!/usr/bin/env python3
"""Guard the installer against unauthorized firewall and Core side effects."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "scripts" / "install.sh"


def main() -> int:
    source = INSTALLER.read_text(encoding="utf-8")

    assert 'WATERWALL_MANAGER_INSTALL_BRANCH:-main' in source, (
        "Installer must support an explicit staging branch while defaulting to main."
    )
    assert 'git check-ref-format --branch "$REPOSITORY_BRANCH"' in source, (
        "Installer must validate the selected branch before cloning."
    )
    assert not re.search(r"\\bufw\\b", source, flags=re.IGNORECASE), (
        "Installer must not inspect or mutate UFW; firewall access is operator-managed."
    )
    assert "wm_ensure_manager_owned_core" not in source, (
        "Panel installation must not download or install WaterWall Core automatically."
    )
    assert "ensure-core.sh" not in source, (
        "Panel installation must leave Core installation for an explicit later action."
    )

    print("Installer safety regression checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
