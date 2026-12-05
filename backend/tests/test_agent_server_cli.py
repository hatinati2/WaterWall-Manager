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
    }

    args = _read_private_config(state)
    assert args.listen_host == "10.20.0.2"
    assert args.listen_port == 24786
    assert args.ip_address == ["203.0.113.20"]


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
