from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_agent_listener_systemd_unit_is_opt_in_and_sandboxed():
    unit = (ROOT / "deploy/systemd/waterwall-manager-agent.service").read_text(
        encoding="utf-8"
    )

    assert "User=waterwall-manager" in unit
    assert "Group=waterwall-manager" in unit
    assert "ExecStart=/opt/waterwall-manager/venv/bin/waterwall-manager-agent-server --config-file" in unit
    assert "ConditionPathIsRegular=/var/lib/waterwall-manager/agent-listener.json" in unit
    assert "StateDirectory=waterwall-manager" in unit
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit
    assert "ProtectHome=true" in unit
    assert "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" in unit
    assert "WantedBy=multi-user.target" in unit
    assert "ExecStartPre=" not in unit
    assert "ExecStartPost=" not in unit


def test_agent_listener_installer_never_enables_starts_or_opens_firewall():
    installer = (
        ROOT / "scripts/lib/install-agent-listener-service.sh"
    ).read_text(encoding="utf-8")

    assert "systemctl daemon-reload" in installer
    assert "systemctl enable" not in installer
    assert "systemctl start" not in installer
    assert "systemctl enable --now" not in installer
    assert "ufw" not in installer.lower()
    assert "disabled and inactive" in installer


def test_manager_install_upgrade_and_uninstall_integrate_only_the_fixed_agent_unit():
    install = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    upgrade = (ROOT / "scripts/upgrade.sh").read_text(encoding="utf-8")
    uninstall = (ROOT / "scripts/uninstall.sh").read_text(encoding="utf-8")

    assert 'bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"' in install

    assert 'bash "$STAGE_SOURCE/scripts/lib/install-agent-listener-service.sh" --check' in upgrade
    assert 'bash "$SOURCE_DIR/scripts/lib/install-agent-listener-service.sh"' in upgrade
    assert 'systemctl start "$AGENT_SERVICE_NAME"' in upgrade
    assert 'AGENT_WAS_ACTIVE=1' in upgrade

    assert 'readonly AGENT_SERVICE_NAME="waterwall-manager-agent.service"' in uninstall
    assert 'readonly AGENT_SERVICE_STAMP="/usr/local/libexec/waterwall-manager-agent.service.sha256"' in uninstall
    assert '[[ "$agent_unit_hash" == "$agent_unit_stamp" ]]' in uninstall
    assert 'systemctl disable "$AGENT_SERVICE_NAME"' in uninstall
    assert 'rm -f -- "$AGENT_SERVICE_FILE" "$AGENT_SERVICE_STAMP"' in uninstall
    assert "Agent listener systemd drop-ins exist" in uninstall
    assert 'rm -rf -- "/opt/waterwall-manager-core"' not in uninstall
    assert "systemctl stop waterwall-manager-core.service" not in uninstall
