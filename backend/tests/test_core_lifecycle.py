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


def test_prepare_core_config_candidate_uses_fixed_helper_and_returns_one_time_token(monkeypatch) -> None:
    captured: dict = {}
    candidate = {
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "local_role": "server",
        "topology_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "nodes_sha256": "c" * 64,
        "node_count": 2,
        "waterwall_version": "1.6.96",
        "prepare_token": "A" * 43,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
    }
    monkeypatch.setattr(core_lifecycle, "_sudo_path", lambda: "/usr/bin/sudo")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, json.dumps({"ok": True, "result": candidate}), "")

    monkeypatch.setattr(core_lifecycle.subprocess, "run", fake_run)
    graph = {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [],
    }

    result = core_lifecycle.prepare_core_config_candidate(
        graph,
        "server",
        candidate["deployment_id"],
        "a" * 64,
        300,
    )

    assert captured["command"] == [
        "/usr/bin/sudo", "-n", core_lifecycle.HELPER_PATH,
        "prepare-config", "--role", "server",
        "--deployment-id", candidate["deployment_id"],
        "--topology-sha256", "a" * 64,
        "--ttl-seconds", "300",
    ]
    assert captured["kwargs"]["input"] == json.dumps(
        graph, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    assert result["prepare_token"] == "A" * 43


def test_prepare_core_config_candidate_rejects_bad_ttl_before_helper(monkeypatch) -> None:
    monkeypatch.setattr(
        core_lifecycle,
        "_invoke",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("helper must not run")),
    )
    try:
        core_lifecycle.prepare_core_config_candidate(
            {}, "client", "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, True
        )
    except core_lifecycle.CoreLifecycleError as exc:
        assert exc.code == "invalid_candidate_ttl"
    else:
        raise AssertionError("boolean TTL was accepted")


def test_discard_prepared_config_sends_token_only_through_stdin(monkeypatch) -> None:
    captured: dict = {}
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    token = "A" * 43
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    expected = {
        "candidate_id": candidate_id,
        "deployment_id": deployment_id,
        "discarded": True,
        "already_discarded": False,
        "expired": False,
    }
    monkeypatch.setattr(core_lifecycle, "_sudo_path", lambda: "/usr/bin/sudo")

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, json.dumps({"ok": True, "result": expected}), "")

    monkeypatch.setattr(core_lifecycle.subprocess, "run", fake_run)
    result = core_lifecycle.discard_prepared_core_config(candidate_id, deployment_id, token)

    assert captured["command"][-4:] == [
        "--candidate-id", candidate_id, "--deployment-id", deployment_id
    ]
    assert captured["kwargs"]["input"] == token
    assert token not in " ".join(captured["command"])
    assert result == expected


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
