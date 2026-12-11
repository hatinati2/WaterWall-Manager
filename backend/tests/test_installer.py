import subprocess
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).parents[2]
INSTALLER = REPOSITORY_ROOT / "scripts" / "install.sh"
PORT_HELPER = REPOSITORY_ROOT / "scripts" / "lib" / "panel-port.sh"
ADMIN_HELPER = REPOSITORY_ROOT / "scripts" / "lib" / "admin-setup.sh"
UNIT = REPOSITORY_ROOT / "deploy" / "systemd" / "waterwall-manager.service"


def test_installer_and_helpers_have_valid_bash_syntax():
    for script in (INSTALLER, PORT_HELPER, ADMIN_HELPER):
        subprocess.run(["bash", "-n", str(script)], check=True, timeout=5)


def test_one_line_installer_wires_port_admin_and_generated_path():
    script = INSTALLER.read_text(encoding="utf-8")
    assert "https://raw.githubusercontent.com/hatinati2/WaterWall-Manager/main/scripts/install.sh" in script
    assert 'WATERWALL_MANAGER_INSTALL_BRANCH:-main' in script
    assert 'git check-ref-format --branch "$REPOSITORY_BRANCH"' in script
    assert "wm_prompt_panel_install_settings" in script
    assert "wm_write_admin_environment" in script
    assert "systemctl enable --now" in script
    assert "waterwall-manager.service" in script
    assert "WATERWALL_MANAGER_PORT" in ADMIN_HELPER.read_text(encoding="utf-8")
    assert "WATERWALL_MANAGER_BASE_PATH" in ADMIN_HELPER.read_text(encoding="utf-8")


def test_installer_does_not_replace_existing_waterwall_or_http_services():
    script = INSTALLER.read_text(encoding="utf-8")
    assert "systemctl restart waterwall" not in script
    assert "systemctl stop waterwall" not in script
    assert "ufw" not in script.lower()
    assert "wm_ensure_manager_owned_core" not in script
    assert "ensure-core.sh" not in script
    assert "80/tcp" not in script
    assert "443/tcp" not in script


def test_systemd_panel_service_is_unprivileged_and_read_only():
    unit = UNIT.read_text(encoding="utf-8")
    assert "User=waterwall-manager" in unit
    assert "Group=waterwall-manager" in unit
    assert "EnvironmentFile=/etc/waterwall-manager/manager.env" in unit
    assert "ExecStart=/opt/waterwall-manager/venv/bin/python -m waterwall_manager.server" in unit
    assert "ProtectSystem=strict" in unit
    assert "NoNewPrivileges=true" in unit
    assert "PrivateTmp=true" in unit
    assert "PrivateDevices=true" in unit
    assert "Environment=WATERWALL_MANAGER_BACKUP_DIR=/var/lib/waterwall-manager-backups" in unit
    assert "StateDirectory=waterwall-manager waterwall-manager-backups" in unit
    assert "/var/lib/waterwall-manager-backups" in INSTALLER.read_text(encoding="utf-8")
