from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from waterwall_manager.agent_server_cli import (
    AgentListenerError,
    _read_private_config,
    main,
)


def _state_directory(tmp_path: Path) -> Path:
    path = tmp_path / "manager-state"
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def _write_config(monkeypatch, state: Path, *extra: str) -> int:
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))
    return main([
        "--write-config",
        "--listen-host",
        "10.20.0.2",
        "--listen-port",
        "24786",
        "--ip-address",
        "203.0.113.20",
        *extra,
    ])


def test_write_config_persists_only_non_secret_listener_settings(tmp_path, monkeypatch, capsys):
    state = _state_directory(tmp_path)

    assert _write_config(monkeypatch, state) == 0
    payload = json.loads(capsys.readouterr().out)
    path = state / "agent-listener.json"

    assert payload["status"] == "configured"
    assert payload["listener_started"] is False
    assert payload["service_enabled"] is False
    assert payload["firewall_changed"] is False
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored == {
        "version": 1,
        "listen_host": "10.20.0.2",
        "listen_port": 24786,
        "dns_names": [],
        "ip_addresses": ["203.0.113.20"],
        "pairing_bootstrap": False,
    }

    args = _read_private_config(state)
    assert args.listen_host == "10.20.0.2"
    assert args.listen_port == 24786
    assert args.ip_address == ["203.0.113.20"]
    assert args.pairing_bootstrap is False


def test_write_config_can_explicitly_enable_pairing_bootstrap(tmp_path, monkeypatch, capsys):
    state = _state_directory(tmp_path)
    assert _write_config(monkeypatch, state, "--allow-pairing-bootstrap") == 0
    payload = json.loads(capsys.readouterr().out)
    stored = json.loads((state / "agent-listener.json").read_text(encoding="utf-8"))

    assert stored["pairing_bootstrap"] is True
    assert payload["firewall_changed"] is False
    assert payload["listener_started"] is False
    assert _read_private_config(state).pairing_bootstrap is True


def test_write_config_never_overwrites_existing_file_without_explicit_replace(
    tmp_path,
    monkeypatch,
    capsys,
):
    state = _state_directory(tmp_path)
    assert _write_config(monkeypatch, state) == 0
    original = (state / "agent-listener.json").read_bytes()

    assert _write_config(monkeypatch, state) == 2
    assert "already exists" in capsys.readouterr().err
    assert (state / "agent-listener.json").read_bytes() == original


def test_explicit_replacement_updates_only_a_valid_private_config(
    tmp_path,
    monkeypatch,
    capsys,
):
    state = _state_directory(tmp_path)
    assert _write_config(monkeypatch, state) == 0

    assert _write_config(monkeypatch, state, "--replace-config", "--listen-port", "24787") == 0
    capsys.readouterr()
    args = _read_private_config(state)
    assert args.listen_port == 24787


@pytest.mark.parametrize(
    "payload",
    [
        ('{"version": 1, "version": 1, "listen_host": "127.0.0.1", '
         '"listen_port": 24786, "dns_names": ["node.example"], "ip_addresses": []}'),
        ('{"version": 1, "listen_host": "127.0.0.1", "listen_port": true, '
         '"dns_names": ["node.example"], "ip_addresses": []}'),
        ('{"version": 1, "listen_host": "127.0.0.1", "listen_port": 24786, '
         '"dns_names": [], "ip_addresses": [], "extra": true}'),
    ],
)
def test_private_config_rejects_duplicate_keys_invalid_types_and_unknown_fields(
    tmp_path,
    payload,
):
    state = _state_directory(tmp_path)
    path = state / "agent-listener.json"
    path.write_text(payload, encoding="utf-8")
    os.chmod(path, 0o600)

    with pytest.raises(AgentListenerError):
        _read_private_config(state)


def test_private_config_rejects_symlink_and_insecure_mode(tmp_path):
    state = _state_directory(tmp_path)
    actual = state / "real-config.json"
    actual.write_text(
        json.dumps({
            "version": 1,
            "listen_host": "127.0.0.1",
            "listen_port": 24786,
            "dns_names": ["node.example"],
            "ip_addresses": [],
        }),
        encoding="utf-8",
    )
    os.chmod(actual, 0o600)
    config_path = state / "agent-listener.json"
    config_path.symlink_to(actual)

    with pytest.raises(AgentListenerError):
        _read_private_config(state)

    config_path.unlink()
    config_path.write_bytes(actual.read_bytes())
    os.chmod(config_path, 0o644)
    with pytest.raises(AgentListenerError):
        _read_private_config(state)


def test_invalid_listener_identity_is_rejected_before_config_write(tmp_path, monkeypatch, capsys):
    state = _state_directory(tmp_path)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state))

    result = main([
        "--write-config",
        "--listen-host", "0.0.0.0",
        "--listen-port", "24786",
    ])
    captured = capsys.readouterr()

    assert result == 2
    assert "at least one" in captured.err.lower()
    assert not (state / "agent-listener.json").exists()


def test_agent_listener_systemd_unit_is_opt_in_and_sandboxed():
    root = Path(__file__).resolve().parents[2]
    unit = (root / "deploy/systemd/waterwall-manager-agent.service").read_text(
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
    root = Path(__file__).resolve().parents[2]
    installer = (
        root / "scripts/lib/install-agent-listener-service.sh"
    ).read_text(encoding="utf-8")

    assert "systemctl daemon-reload" in installer
    assert "systemctl enable" not in installer
    assert "systemctl start" not in installer
    assert "systemctl enable --now" not in installer
    assert "ufw" not in installer.lower()
    assert "disabled and inactive" in installer


def test_manager_install_upgrade_and_uninstall_integrate_only_the_fixed_agent_unit():
    root = Path(__file__).resolve().parents[2]
    install = (root / "scripts/install.sh").read_text(encoding="utf-8")
    upgrade = (root / "scripts/upgrade.sh").read_text(encoding="utf-8")
    uninstall = (root / "scripts/uninstall.sh").read_text(encoding="utf-8")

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
