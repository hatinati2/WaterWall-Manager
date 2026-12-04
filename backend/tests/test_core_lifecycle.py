from __future__ import annotations

import json
import subprocess

from waterwall_manager import core_lifecycle


def test_register_core_config_sends_json_only_to_fixed_helper_stdin(monkeypatch) -> None:
    captured: dict = {}
    payload_result = {
        "ok": True,
        "result": {
            "status": {"service": {"config_ready": True}},
            "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
            "config_role": "client",
            "config_source": "manager_topology_builder",
            "config_sha256": "a" * 64,
            "nodes_sha256": "b" * 64,
            "node_count": 2,
        },
    }

    monkeypatch.setattr(core_lifecycle, "_sudo_path", lambda: "/usr/bin/sudo")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, json.dumps(payload_result), "")

    monkeypatch.setattr(core_lifecycle.subprocess, "run", fake_run)
    graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [],
    }

    result = core_lifecycle.register_core_config(graph, "client")

    assert captured["command"] == [
        "/usr/bin/sudo",
        "-n",
        core_lifecycle.HELPER_PATH,
        "register-config",
        "--role",
        "client",
    ]
    assert captured["kwargs"]["input"] == json.dumps(
        graph, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    assert "stdin" not in captured["kwargs"]
    assert result["config_role"] == "client"


def test_register_core_config_rejects_unknown_role_before_helper(monkeypatch) -> None:
    monkeypatch.setattr(
        core_lifecycle,
        "_invoke",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("helper must not run")),
    )

    try:
        core_lifecycle.register_core_config({}, "other")
    except core_lifecycle.CoreLifecycleError as exc:
        assert exc.code == "invalid_config_role"
    else:
        raise AssertionError("invalid role was accepted")



def test_check_core_config_ports_sends_only_selected_manager_graph_to_fixed_helper(monkeypatch) -> None:
    captured: dict = {}
    report = {
        "status": "conflict",
        "listeners_checked": 1,
        "conflicts": [{"listener_index": 0, "port": 18080, "bind_address": "0.0.0.0"}],
    }
    monkeypatch.setattr(core_lifecycle, "_sudo_path", lambda: "/usr/bin/sudo")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, json.dumps({"ok": True, "result": {"port_check": report}}), "")

    monkeypatch.setattr(core_lifecycle.subprocess, "run", fake_run)
    graph = {"name": "waterwall-topology-client", "author": "waterwall-manager", "config-version": 1, "nodes": []}
    result = core_lifecycle.check_core_config_ports(graph, "client")

    assert captured["command"][-3] == "check-config-ports"
    assert captured["command"][-2:] == ["--role", "client"]
    assert captured["kwargs"]["input"] == json.dumps(graph, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    assert result == report


def test_rollback_core_config_invokes_only_fixed_rollback_command(monkeypatch) -> None:
    calls: list[list[str]] = []
    expected = {
        "status": {"service": {"config_ready": True, "active_state": "inactive"}},
        "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
    }
    monkeypatch.setattr(core_lifecycle, "_invoke", lambda args, **kwargs: calls.append(args) or expected)
    result = core_lifecycle.rollback_core_config()
    assert calls == [["rollback-config"]]
    assert result == expected
