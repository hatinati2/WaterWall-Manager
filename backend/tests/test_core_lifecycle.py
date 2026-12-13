from __future__ import annotations

import json

from waterwall_manager import core_lifecycle


class FakeSocket:
    def __init__(self, response: dict):
        self.response = json.dumps(response).encode("utf-8")
        self.sent = b""
        self.timeout = None
        self.connected_to = None
        self.shutdown_how = None
        self._received = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def settimeout(self, value):
        self.timeout = value

    def connect(self, path):
        self.connected_to = path

    def sendall(self, value):
        self.sent += value

    def shutdown(self, how):
        self.shutdown_how = how

    def recv(self, _size):
        if self._received:
            return b""
        self._received = True
        return self.response


def mock_helper_socket(monkeypatch, response: dict):
    captured: dict = {}
    connection = FakeSocket(response)

    def fake_socket(family, socket_type):
        captured["family"] = family
        captured["socket_type"] = socket_type
        return connection

    monkeypatch.setattr(core_lifecycle.socket, "socket", fake_socket)
    captured["connection"] = connection
    return captured


def request_from(captured: dict) -> dict:
    return json.loads(captured["connection"].sent.decode("utf-8"))


def test_get_core_capability_report_sends_node_type_names_only_to_the_privileged_helper(monkeypatch) -> None:
    report = {
        "status": "supported",
        "reason": None,
        "profile_id": "waterwall-v1.6.3-linux-clang-x64",
        "requested_node_types": ["TcpConnector", "TcpListener"],
        "supported_node_types": ["TcpConnector", "TcpListener"],
        "unsupported_node_types": [],
        "unsupported_reasons": {},
        "unknown_node_types": [],
    }
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": {"capability_report": report}})
    node_types = ["TcpListener", "TcpConnector", "TcpListener"]

    result = core_lifecycle.get_core_capability_report(node_types)

    request = request_from(captured)
    assert request["arguments"] == ["capabilities"]
    assert request["input"] == json.dumps(
        {"node_types": ["TcpConnector", "TcpListener"]},
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    assert "private" not in request["input"].lower()
    assert captured["connection"].timeout == 30
    assert result == report


def test_get_core_capability_report_rejects_unbounded_or_untyped_node_names_before_helper(monkeypatch) -> None:
    monkeypatch.setattr(
        core_lifecycle,
        "_invoke",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("helper must not run")),
    )
    for node_types in ([], ["TcpListener", 123], ["../etc/passwd"], ["A" * 65], ["TcpListener"] * 257):
        try:
            core_lifecycle.get_core_capability_report(node_types)
        except core_lifecycle.CoreLifecycleError as exc:
            assert exc.code == "invalid_capability_request"
        else:
            raise AssertionError("an invalid capability report request was accepted")


def test_register_core_config_uses_local_privileged_socket_and_private_stdin_payload(monkeypatch) -> None:
    captured = mock_helper_socket(monkeypatch, {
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
    })
    graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [],
    }

    result = core_lifecycle.register_core_config(graph, "client")

    request = request_from(captured)
    assert captured["connection"].connected_to == core_lifecycle.HELPER_SOCKET_PATH
    assert captured["connection"].timeout == 30
    assert request["arguments"] == ["register-config", "--role", "client"]
    assert request["input"] == json.dumps(
        graph, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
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


def test_check_core_config_ports_sends_only_selected_manager_graph(monkeypatch) -> None:
    report = {
        "status": "conflict",
        "listeners_checked": 1,
        "conflicts": [{"listener_index": 0, "port": 18080, "bind_address": "0.0.0.0"}],
    }
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": {"port_check": report}})
    graph = {"name": "waterwall-topology-client", "author": "waterwall-manager", "config-version": 1, "nodes": []}

    result = core_lifecycle.check_core_config_ports(graph, "client")

    request = request_from(captured)
    assert request["arguments"] == ["check-config-ports", "--role", "client"]
    assert request["input"] == json.dumps(graph, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    assert result == report


def test_prepare_core_config_candidate_uses_socket_and_returns_one_time_token(monkeypatch) -> None:
    candidate = {
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "local_role": "server",
        "topology_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "nodes_sha256": "c" * 64,
        "node_count": 2,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "f" * 64,
        "prepare_token": "A" * 43,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
    }
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": candidate})
    graph = {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [],
    }

    result = core_lifecycle.prepare_core_config_candidate(
        graph, "server", candidate["deployment_id"], "a" * 64, 300
    )

    request = request_from(captured)
    assert request["arguments"] == [
        "prepare-config", "--role", "server",
        "--deployment-id", candidate["deployment_id"],
        "--topology-sha256", "a" * 64,
        "--ttl-seconds", "300",
    ]
    assert request["input"] == json.dumps(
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


def test_discard_prepared_config_keeps_token_out_of_command_arguments(monkeypatch) -> None:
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
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": expected})

    result = core_lifecycle.discard_prepared_core_config(candidate_id, deployment_id, token)

    request = request_from(captured)
    assert request["arguments"] == [
        "discard-prepared-config", "--candidate-id", candidate_id, "--deployment-id", deployment_id
    ]
    assert request["input"] == token
    assert token not in " ".join(request["arguments"])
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


def test_prepare_core_multi_tunnel_candidate_sends_bounded_graph_batch_and_validates_receipt(monkeypatch) -> None:
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    receipt = {
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": deployment_id,
        "generation_id": "a85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "local_role": "client",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "core_config_sha256": "c" * 64,
        "tunnel_count": 1,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "f" * 64,
        "prepare_token": "A" * 43,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
    }
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": receipt})
    graph = {
        "name": "client-config",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [{"name": "local-listener", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080}}],
    }
    tunnels = [{
        "name": "Telegram",
        "tunnel_id": "00000000-0000-4000-8000-000000000001",
        "local_role": "client",
        "design_sha256": "d" * 64,
        "config_sha256": "e" * 64,
        "node_count": 1,
        "config": graph,
    }]

    result = core_lifecycle.prepare_core_multi_tunnel_candidate(
        tunnels, "client", deployment_id, "a" * 64, "b" * 64, 300
    )

    request = request_from(captured)
    assert request["arguments"] == [
        "prepare-multi-tunnel",
        "--role", "client",
        "--deployment-id", deployment_id,
        "--manifest-sha256", "a" * 64,
        "--generation-sha256", "b" * 64,
        "--ttl-seconds", "300",
    ]
    payload = json.loads(request["input"])
    assert payload["manifest_sha256"] == "a" * 64
    assert payload["generation_sha256"] == "b" * 64
    assert payload["tunnels"][0]["config"] == graph
    assert result == receipt


def test_prepare_core_multi_tunnel_candidate_rejects_bad_inputs_before_helper(monkeypatch) -> None:
    monkeypatch.setattr(
        core_lifecycle,
        "_invoke",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("helper must not run")),
    )
    graph = {
        "name": "client-config",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [{"name": "local-listener", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080}}],
    }
    base = {
        "name": "Tunnel",
        "tunnel_id": "00000000-0000-4000-8000-000000000001",
        "local_role": "client",
        "design_sha256": "d" * 64,
        "config_sha256": "e" * 64,
        "node_count": 1,
        "config": graph,
    }
    for tunnels, role, ttl in (
        ([base], "client", True),
        ([base, dict(base, name="Duplicate")], "client", 300),
        ([dict(base, local_role="server")], "client", 300),
        ([], "client", 300),
    ):
        try:
            core_lifecycle.prepare_core_multi_tunnel_candidate(
                tunnels, role,
                "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
                "a" * 64, "b" * 64, ttl,
            )
        except core_lifecycle.CoreLifecycleError:
            pass
        else:
            raise AssertionError("invalid multi-tunnel candidate input was accepted")


def test_discard_prepared_core_multi_tunnel_candidate_keeps_token_out_of_command_arguments(monkeypatch) -> None:
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    token = "A" * 43
    expected = {
        "candidate_id": candidate_id,
        "deployment_id": deployment_id,
        "generation_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "server",
        "generation_sha256": "b" * 64,
        "manifest_sha256": "c" * 64,
        "discarded": True,
        "already_discarded": False,
    }
    captured = mock_helper_socket(monkeypatch, {"ok": True, "result": expected})

    result = core_lifecycle.discard_prepared_core_multi_tunnel_candidate(
        candidate_id, deployment_id, token
    )

    request = request_from(captured)
    assert request["arguments"] == [
        "discard-prepared-multi-tunnel",
        "--candidate-id", candidate_id,
        "--deployment-id", deployment_id,
    ]
    assert request["input"] == token
    assert token not in " ".join(request["arguments"])
    assert result == expected



def test_helper_error_from_socket_is_preserved_safely(monkeypatch) -> None:
    mock_helper_socket(monkeypatch, {
        "ok": False,
        "status": 409,
        "code": "manager_config_required",
        "message": "Register a Manager-created Core config first.",
    })
    try:
        core_lifecycle._invoke(["service", "start"])
    except core_lifecycle.CoreLifecycleError as exc:
        assert exc.status_code == 409
        assert exc.code == "manager_config_required"
        assert "Manager-created" in str(exc)
    else:
        raise AssertionError("helper error was not propagated")


def test_multi_tunnel_v2_lifecycle_wrappers_use_exact_fixed_commands_and_private_token(monkeypatch) -> None:
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    generation_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    token = "A" * 43
    generation_id = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
    base = {
        "candidate_id": candidate_id,
        "deployment_id": deployment_id,
        "generation_id": generation_id,
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "core_config_sha256": "c" * 64,
    }
    cases = (
        (
            core_lifecycle.commit_prepared_core_multi_tunnel_candidate,
            "commit-prepared-multi-tunnel",
            {**base, "committed": True, "service_active": False, "state": "committed"},
        ),
        (
            core_lifecycle.verify_core_multi_tunnel_deployment,
            "verify-multi-tunnel-deployment",
            {**base, "verified": True, "phase": "committed", "service_active": False},
        ),
        (
            core_lifecycle.activate_core_multi_tunnel_deployment,
            "activate-multi-tunnel-deployment",
            {**base, "activated": True, "service_active": True, "active_state": "active"},
        ),
        (
            core_lifecycle.probe_core_multi_tunnel_deployment_health,
            "probe-multi-tunnel-deployment-health",
            {
                **base,
                "healthy": True,
                "checks": {
                    "manager_core_service": "active",
                    "tcp_listeners": [],
                    "tcp_connectors": [],
                },
            },
        ),
        (
            core_lifecycle.rollback_core_multi_tunnel_deployment,
            "rollback-multi-tunnel-deployment",
            {**base, "rolled_back": True, "service_active": False, "service_state": "stopped"},
        ),
    )
    for operation, action, expected in cases:
        captured = {}

        def fake_invoke(arguments, *, timeout, input_text, _captured=captured, _expected=expected):
            _captured.update(arguments=arguments, timeout=timeout, input_text=input_text)
            return _expected

        monkeypatch.setattr(core_lifecycle, "_invoke", fake_invoke)
        manifest_sha256 = "a" * 64
        generation_sha256 = "b" * 64
        result = operation(
            candidate_id, deployment_id, "server", token,
            generation_id, manifest_sha256, generation_sha256,
        )
        assert result == expected
        assert captured["arguments"] == [
            action,
            "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            "server",
        ]
        assert captured["input_text"] == token
        assert token not in " ".join(captured["arguments"])


def test_multi_tunnel_v2_lifecycle_wrappers_reject_mismatched_receipts(monkeypatch) -> None:
    monkeypatch.setattr(
        core_lifecycle,
        "_invoke",
        lambda *_args, **_kwargs: {
            "committed": True,
            "candidate_id": "00000000-0000-4000-8000-000000000001",
            "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
            "generation_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
            "local_role": "server",
            "manifest_sha256": "a" * 64,
            "generation_sha256": "b" * 64,
            "core_config_sha256": "c" * 64,
            "service_active": False,
        },
    )
    try:
        core_lifecycle.commit_prepared_core_multi_tunnel_candidate(
            "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
            "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
            "server",
            "A" * 43,
            "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30",
            "a" * 64,
            "b" * 64,
        )
    except core_lifecycle.CoreLifecycleError:
        pass
    else:
        raise AssertionError("a receipt for a different candidate was accepted")


def test_get_core_tunnel_reads_one_exact_owned_graph(monkeypatch) -> None:
    tunnel_id = "00000000-0000-4000-8000-000000000123"
    graph = {"name": "local-server", "author": "waterwall-manager", "config-version": 1, "core-minimum-version": 0, "nodes": []}
    captured: dict = {}
    monkeypatch.setattr(core_lifecycle, "_invoke", lambda arguments, **kwargs: (
        captured.update(arguments=arguments, kwargs=kwargs)
        or {
            "tunnel": {
                "tunnel_id": tunnel_id,
                "name": "legacy tunnel",
                "role": "server",
                "node_count": 0,
                "status": "registered-legacy",
            },
            "config": graph,
        }
    ))

    result = core_lifecycle.get_core_tunnel(tunnel_id)

    assert captured["arguments"] == ["get-tunnel", "--tunnel-id", tunnel_id]
    assert result["tunnel"]["status"] == "registered-legacy"
    assert result["config"] == graph


def test_get_core_tunnel_rejects_a_mismatched_helper_identity(monkeypatch) -> None:
    monkeypatch.setattr(core_lifecycle, "_invoke", lambda *_args, **_kwargs: {
        "tunnel": {
            "tunnel_id": "00000000-0000-4000-8000-000000000999",
            "name": "other tunnel",
            "role": "server",
            "node_count": 1,
            "status": "registered",
        },
        "config": {"nodes": []},
    })
    try:
        core_lifecycle.get_core_tunnel("00000000-0000-4000-8000-000000000123")
    except core_lifecycle.CoreLifecycleError:
        pass
    else:
        raise AssertionError("a mismatched tunnel identity was accepted")


def test_update_core_tunnel_preserves_the_registered_local_role_and_identity(monkeypatch) -> None:
    tunnel_id = "00000000-0000-4000-8000-000000000123"
    graph = {"name": "updated-server", "author": "waterwall-manager", "config-version": 1, "core-minimum-version": 0, "nodes": []}
    current = {
        "tunnel": {
            "tunnel_id": tunnel_id,
            "name": "existing tunnel",
            "role": "server",
            "node_count": 2,
            "status": "registered-legacy",
        },
        "config": {"nodes": []},
    }
    calls: list[tuple[str, str, dict, str]] = []
    monkeypatch.setattr(core_lifecycle, "get_core_tunnel", lambda value: current if value == tunnel_id else {})
    monkeypatch.setattr(core_lifecycle, "register_core_tunnel", lambda *args: (
        calls.append(args) or {
            "saved": True,
            "mode": "multi",
            "service_state": "stopped",
            "active_tunnel_count": 1,
            "tunnel": {"tunnel_id": tunnel_id, "name": "updated tunnel", "role": "server"},
        }
    ))

    result = core_lifecycle.update_core_tunnel(tunnel_id, "updated tunnel", graph)

    assert calls == [(tunnel_id, "updated tunnel", graph, "server")]
    assert result["updated"] is True
    assert result["service_state"] == "stopped"



def _valid_history_generation(generation_id: str, *, current: bool, tunnel_id: str) -> dict:
    item = {
        "tunnel_id": tunnel_id,
        "name": "Staging tunnel",
        "role": "server",
        "node_count": 3,
    }
    return {
        "generation_id": generation_id,
        "mode": "multi",
        "created_at": 1800000000,
        "current": current,
        "tunnels": [item],
        "diff_from_previous": {
            "added_tunnel_ids": [],
            "removed_tunnel_ids": [],
            "changed_tunnel_ids": [],
            "added_count": 0,
            "removed_count": 0,
            "changed_count": 0,
        },
        "tunnel_count": 1,
        "node_count": 3,
    }


def test_list_core_tunnels_accepts_bounded_metadata_only_history(monkeypatch) -> None:
    current_id = "00000000-0000-4000-8000-000000000001"
    older_id = "00000000-0000-4000-8000-000000000002"
    monkeypatch.setattr(core_lifecycle, "_invoke", lambda *_args, **_kwargs: {
        "tunnels": {
            "mode": "multi",
            "generation_id": "00000000-0000-4000-8000-000000000010",
            "items": [{
                "tunnel_id": current_id,
                "name": "Staging tunnel",
                "role": "server",
                "node_count": 3,
                "status": "registered",
            }],
            "total": 1,
            "previous_generation_available": True,
            "history": [
                _valid_history_generation(
                    "00000000-0000-4000-8000-000000000010",
                    current=True,
                    tunnel_id=current_id,
                ),
                _valid_history_generation(
                    "00000000-0000-4000-8000-000000000011",
                    current=False,
                    tunnel_id=older_id,
                ),
            ],
        }
    })

    result = core_lifecycle.list_core_tunnels()

    assert len(result["history"]) == 2
    assert result["history"][0]["current"] is True
    assert result["history"][1]["tunnels"][0]["tunnel_id"] == older_id


def test_list_core_tunnels_rejects_malformed_or_secret_bearing_history(monkeypatch) -> None:
    good = _valid_history_generation(
        "00000000-0000-4000-8000-000000000010",
        current=True,
        tunnel_id="00000000-0000-4000-8000-000000000001",
    )
    cases = []
    duplicate = dict(good)
    duplicate["tunnels"] = [good["tunnels"][0], good["tunnels"][0]]
    duplicate["tunnel_count"] = 2
    duplicate["node_count"] = 6
    cases.append(duplicate)

    mismatch = dict(good)
    mismatch["node_count"] = 99
    cases.append(mismatch)

    unsafe = {**good, "raw_config": {"password": "do-not-return"}}
    cases.append(unsafe)

    for history_item in cases:
        monkeypatch.setattr(core_lifecycle, "_invoke", lambda *_args, _item=history_item, **_kwargs: {
            "tunnels": {
                "mode": "single",
                "generation_id": "00000000-0000-4000-8000-000000000010",
                "items": [{
                    "tunnel_id": "00000000-0000-4000-8000-000000000001",
                    "name": "Staging tunnel",
                    "role": "server",
                    "node_count": 3,
                    "status": "registered-legacy",
                }],
                "total": 1,
                "history": [_item],
            }
        })
        try:
            core_lifecycle.list_core_tunnels()
        except core_lifecycle.CoreLifecycleError:
            pass
        else:
            raise AssertionError("malformed history metadata was accepted")


def test_list_core_tunnels_keeps_compatibility_with_older_helper_without_history(monkeypatch) -> None:
    expected = {
        "mode": "empty",
        "items": [],
        "total": 0,
        "previous_generation_available": False,
    }
    monkeypatch.setattr(core_lifecycle, "_invoke", lambda *_args, **_kwargs: {"tunnels": expected})
    assert core_lifecycle.list_core_tunnels() == expected
