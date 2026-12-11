#!/usr/bin/env python3
"""Guard the installer against unauthorized firewall and Core side effects."""

from __future__ import annotations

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
    assert "ufw" not in source.lower(), (
        "Installer must not inspect or mutate UFW; firewall access is operator-managed."
    )
    assert "wm_ensure_manager_owned_core" not in source, (
        "Panel installation must not download or install WaterWall Core automatically."
    )
    assert "ensure-core.sh" not in source, (
        "Panel installation must leave Core installation for an explicit later action."
    )

    core_helper_installer = (ROOT / "scripts" / "lib" / "install-core-helper.sh").read_text(
        encoding="utf-8"
    )
    agent_installer = (ROOT / "scripts" / "lib" / "install-agent-listener-service.sh").read_text(
        encoding="utf-8"
    )
    assert "orphan systemd unit ownership stamp does not match the current source" in core_helper_installer, (
        "Core helper installer must validate orphan unit stamps against the exact current source before recovery."
    )
    assert "orphan executable ownership stamp does not match the current source" in core_helper_installer, (
        "Core helper installer must validate orphan executable stamps before recovery."
    )
    assert "orphan Agent listener ownership stamp does not match the current source" in agent_installer, (
        "Agent listener installer must validate orphan unit stamps against the exact current source before recovery."
    )
    assert 'if [[ -e "$AGENT_SERVICE_FILE" || -L "$AGENT_SERVICE_FILE" ]]; then\n  INSTALL_AGENT_UNIT_PREEXISTED=1\nfi' in source, (
        "An orphan Agent stamp must not make a newly created listener unit look pre-existing during rollback."
    )
    assert 'for path in "$CORE_HELPER_PATH" "$CORE_BRIDGE_PATH" \\\n  "$CORE_SOCKET_UNIT" "$CORE_HELPER_SERVICE_UNIT"; do' in source, (
        "Orphan Core ownership stamps must not mark missing helper assets as pre-existing."
    )

    print("Installer safety regression checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
