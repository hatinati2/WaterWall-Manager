from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import main
from waterwall_manager.core_lifecycle import CoreLifecycleError

client = TestClient(main.app)


def test_manager_core_status_returns_only_the_owned_runtime(monkeypatch) -> None:
    expected = {
        "installed": False,
        "ownership": "not_installed",
        "architecture": "amd64",
        "version": None,
        "install_path": None,
        "service": {
            "unit": "waterwall-manager-core.service",
            "load_state": "not-found",
            "active_state": "inactive",
            "sub_state": "dead",
            "enabled": False,
            "config_ready": False,
            "restart_required": False,
            "main_pid_available": False,
        },
    }
    monkeypatch.setattr(main, "get_core_status", lambda: expected)

    response = client.get("/api/core/status")

    assert response.status_code == 200
    assert response.json() == expected


def test_manager_core_capability_report_is_read_only_and_accepts_only_node_type_names(monkeypatch) -> None:
    report = {
        "status": "supported",
        "reason": None,
        "profile_id": "waterwall-v1.6.3-linux-clang-x64",
        "source_repository": "radkesvat/WaterWall",
        "release_tag": "v1.6.3",
        "configure_preset": "linux-clang-x64",
        "source_commit": "a" * 40,
        "build_recipe_sha256": "b" * 64,
        "requested_node_types": ["TcpConnector", "TcpListener"],
        "supported_node_types": ["TcpConnector", "TcpListener"],
        "unsupported_node_types": [],
        "unsupported_reasons": {},
        "unknown_node_types": [],
    }
    received: list[list[str]] = []
    monkeypatch.setattr(main, "get_core_capability_report", lambda node_types: received.append(node_types) or report)
    node_types = ["TcpListener", "TcpConnector"]

    response = client.post("/api/core/capabilities/report", json={"node_types": node_types})
    extra = client.post("/api/core/capabilities/report", json={"node_types": node_types, "path": "/etc/shadow"})
    graph_payload = client.post("/api/core/capabilities/report", json={"graphs": [{"nodes": [{"type": "TcpListener"}]}]})
    invalid = client.post("/api/core/capabilities/report", json={"node_types": ["../etc/passwd"]})

    assert response.status_code == 200
    assert response.json()["capability_report"] == report
    assert response.json()["operational_validation_performed"] is False
    assert "does not prove configuration acceptance" in response.json()["message"]
    assert extra.status_code == 422
    assert graph_payload.status_code == 422
    assert invalid.status_code == 422
    assert received == [node_types]


def test_generic_validation_apis_attach_selected_manager_capability_evidence(monkeypatch) -> None:
    graph = {"nodes": [{"type": "TcpListener"}, {"type": "TcpConnector"}]}
    report = {
        "status": "unsupported",
        "reason": "node_support_not_proven",
        "profile_id": "waterwall-v1.6.3-linux-clang-x64",
        "requested_node_types": ["TcpConnector", "TcpListener"],
        "supported_node_types": ["TcpListener"],
        "unsupported_node_types": ["TcpConnector"],
        "unsupported_reasons": {"TcpConnector": "synthetic_test_reason"},
        "unknown_node_types": [],
    }
    calls: list[list[dict]] = []
    monkeypatch.setattr(main, "validate_config_graph", lambda _graph: {"valid": True, "node_count": 2})
    monkeypatch.setattr(main, "validate_config_pair", lambda _body: {"valid": True, "pair_checks": []})
    monkeypatch.setattr(main, "get_core_capability_report", lambda graphs: calls.append(graphs) or report)

    single = client.post("/api/validate/config", json=graph)
    pair = client.post("/api/validate/pair", json={
        "client_config": graph,
        "server_config": graph,
        "pairs": [],
    })

    assert single.status_code == 200
    assert single.json()["valid"] is True
    assert single.json()["capability_report"] == report
    assert single.json()["activation_allowed"] is False
    assert single.json()["operational_validation_performed"] is False
    assert pair.status_code == 200
    assert pair.json()["capability_report"] == report
    assert pair.json()["activation_allowed"] is False
    assert calls == [["TcpConnector", "TcpListener"], ["TcpConnector", "TcpListener"]]


def test_generic_validation_remains_available_when_the_capability_helper_is_unavailable(monkeypatch) -> None:
    graph = {"nodes": [{"type": "TcpListener"}]}
    monkeypatch.setattr(main, "validate_config_graph", lambda _graph: {"valid": True, "node_count": 1})
    monkeypatch.setattr(
        main,
        "get_core_capability_report",
        lambda _node_types: (_ for _ in ()).throw(CoreLifecycleError("helper unavailable")),
    )

    response = client.post("/api/validate/config", json=graph)

    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["activation_allowed"] is False
    assert response.json()["capability_report"]["status"] == "unknown"
    assert response.json()["capability_report"]["unknown_node_types"] == ["TcpListener"]


def test_manager_core_install_accepts_latest_or_exact_release_only(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(main, "install_core", lambda version: calls.append(version) or {"installed": True})

    latest = client.post("/api/core/install", json={"version": "latest"})
    pinned = client.post("/api/core/install", json={"version": "v1.6.2"})
    invalid = client.post("/api/core/install", json={"version": "../Waterwall"})
    extra = client.post("/api/core/install", json={"version": "latest", "url": "https://example.invalid"})

    assert latest.status_code == 200
    assert pinned.status_code == 200
    assert invalid.status_code == 422
    assert extra.status_code == 422
    assert calls == ["latest", "v1.6.2"]


def test_manager_core_service_actions_are_allowlisted(monkeypatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(main, "run_core_service_action", lambda action: calls.append(action) or {"service": action})

    started = client.post("/api/core/service/start")
    stopped = client.post("/api/core/service/stop")
    rejected = client.post("/api/core/service/exec")

    assert started.status_code == 200
    assert stopped.status_code == 200
    assert rejected.status_code == 422
    assert calls == ["start", "stop"]


def test_manager_core_errors_keep_the_helper_status_code(monkeypatch) -> None:
    def unavailable():
        raise CoreLifecycleError("Manager-owned Core config is not ready.", 409, "manager_config_required")

    monkeypatch.setattr(main, "get_core_status", unavailable)
    response = client.get("/api/core/status")

    assert response.status_code == 409
    assert response.json()["detail"] == "Manager-owned Core config is not ready."


def test_manager_core_logs_have_a_bounded_query(monkeypatch) -> None:
    monkeypatch.setattr(main, "get_core_logs", lambda lines: {"available": True, "lines": ["safe log"]})

    response = client.get("/api/core/logs?lines=100")
    invalid = client.get("/api/core/logs?lines=201")

    assert response.status_code == 200
    assert response.json()["lines"] == ["safe log"]
    assert invalid.status_code == 422



def _topology_registration_body(role: str = "server") -> dict:
    return {
        "role": role,
        "topology": {
            "template": "tcp-forward",
            "client_endpoint": {"id": "endpoint-a", "label": "Endpoint A"},
            "server_endpoint": {"id": "endpoint-b", "label": "Endpoint B"},
            "client": {
                "listen_address": "127.0.0.1",
                "listen_port": 1080,
                "remote_address": "203.0.113.10",
                "remote_port": 9443,
            },
            "server": {
                "listen_address": "0.0.0.0",
                "listen_port": 9443,
                "destination_address": "127.0.0.1",
                "destination_port": 443,
            },
        },
    }


def test_register_config_regenerates_and_saves_only_selected_local_role(monkeypatch) -> None:
    client_graph = {"name": "waterwall-topology-client", "author": "waterwall-manager", "config-version": 1, "nodes": [{"name": "client-node", "type": "TcpListener", "settings": {}}]}
    server_graph = {"name": "waterwall-topology-server", "author": "waterwall-manager", "config-version": 1, "nodes": [{"name": "server-node", "type": "TcpListener", "settings": {}}]}
    generated = {
        "built": True,
        "artifacts": {
            "client": {"config": client_graph},
            "server": {"config": server_graph},
        },
        "pair_manifest": [],
    }
    calls: list[tuple[dict, str]] = []
    monkeypatch.setattr(main, "build_topology", lambda topology: generated)
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {"status": "clear", "conflicts": []})
    monkeypatch.setattr(main, "register_core_config", lambda config, role: (
        calls.append((config, role)) or {
            "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
            "config_sha256": "a" * 64,
            "nodes_sha256": "b" * 64,
            "node_count": 1,
            "status": {"service": {"config_ready": True, "active_state": "inactive"}},
        }
    ))

    response = client.post("/api/core/config/register", json=_topology_registration_body("server"))

    assert response.status_code == 200
    assert response.json()["registered"] is True
    assert response.json()["role"] == "server"
    assert response.json()["waterwall_version"] is None
    assert response.json()["runtime_validation_status"] == "disabled_by_project_policy"
    assert response.json()["runtime_validation_performed"] is False
    assert calls == [(server_graph, "server")]


def test_register_config_legacy_skip_flag_is_accepted_but_runtime_validation_stays_disabled(monkeypatch) -> None:
    client_graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [{"name": "client-node", "type": "TcpListener", "settings": {}}],
    }
    server_graph = {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [{"name": "server-node", "type": "TcpListener", "settings": {}}],
    }
    monkeypatch.setattr(main, "build_topology", lambda topology: {
        "built": True,
        "artifacts": {
            "client": {"config": client_graph},
            "server": {"config": server_graph},
        },
        "pair_manifest": [],
    })
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {"status": "clear", "conflicts": []})
    registered: list[tuple[dict, str]] = []
    monkeypatch.setattr(main, "register_core_config", lambda config, role: (
        registered.append((config, role)) or {
            "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
            "config_sha256": "a" * 64,
            "nodes_sha256": "b" * 64,
            "node_count": 1,
            "status": {"service": {"config_ready": True, "active_state": "inactive"}},
        }
    ))

    response = client.post(
        "/api/core/config/register",
        json={**_topology_registration_body("server"), "skip_runtime_validation": True},
    )

    assert response.status_code == 200
    assert response.json()["registered"] is True
    assert response.json()["runtime_validation_skipped"] is True
    assert response.json()["service_active"] is False
    assert registered == [(server_graph, "server")]


def test_register_config_does_not_invoke_runtime_sandbox(monkeypatch) -> None:
    graph = {"name": "waterwall-topology-client", "author": "waterwall-manager", "config-version": 1, "nodes": [{"name": "node", "type": "TcpListener", "settings": {}}]}
    registered: list[tuple[dict, str]] = []
    monkeypatch.setattr(main, "build_topology", lambda topology: {
        "built": True,
        "artifacts": {"client": {"config": graph}, "server": {"config": {**graph, "name": "waterwall-topology-server"}}},
        "pair_manifest": [],
    })
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {"status": "clear", "conflicts": []})
    monkeypatch.setattr(main, "register_core_config", lambda config, role: (
        registered.append((config, role)) or {
            "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
            "config_sha256": "a" * 64,
            "nodes_sha256": "b" * 64,
            "node_count": 1,
            "status": {"service": {"config_ready": True, "active_state": "inactive"}},
        }
    ))

    response = client.post("/api/core/config/register", json=_topology_registration_body("client"))

    assert response.status_code == 200
    assert response.json()["registered"] is True
    assert response.json()["runtime_validation_performed"] is False
    assert response.json()["runtime_validation_status"] == "disabled_by_project_policy"
    assert registered == [(graph, "client")]


def test_register_config_rejects_non_builder_inputs_and_extra_fields(monkeypatch) -> None:
    monkeypatch.setattr(
        main,
        "build_topology",
        lambda *_: (_ for _ in ()).throw(AssertionError("builder must not run")),
    )
    invalid_role = client.post("/api/core/config/register", json=_topology_registration_body("host"))
    extra_field = _topology_registration_body()
    extra_field["config_path"] = "/etc/shadow"
    invalid_request = client.post("/api/core/config/register", json=extra_field)

    assert invalid_role.status_code == 422
    assert invalid_request.status_code == 422


def test_register_config_port_conflict_stops_before_runtime_validation_or_write(monkeypatch) -> None:
    graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True},
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.10", "port": 9443, "nodelay": True},
            },
        ],
    }
    monkeypatch.setattr(main, "build_topology", lambda topology: {
        "built": True,
        "artifacts": {
            "client": {"config": graph},
            "server": {"config": {**graph, "name": "waterwall-topology-server", "nodes": [
                {"name": "remote-entry", "type": "TcpListener", "settings": {"address": "0.0.0.0", "port": 9443, "nodelay": True}, "next": "local-service"},
                {"name": "local-service", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
            ]}},
        },
        "pair_manifest": [],
    })
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {
        "status": "conflict",
        "conflicts": [{
            "listener_index": 0,
            "port": 18080,
            "bind_address": "127.0.0.1",
            "conflict_type": "existing_tcp_listener",
        }],
    })
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be written after a port conflict")),
    )

    response = client.post("/api/core/config/register", json=_topology_registration_body("client"))

    assert response.status_code == 409
    assert response.json()["code"] == "listener_conflict"
    assert response.json()["port_check"]["conflicts"][0]["port"] == 18080


def test_register_config_fails_closed_when_listener_port_check_is_inconclusive(monkeypatch) -> None:
    graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True},
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.10", "port": 9443, "nodelay": True},
            },
        ],
    }
    server_graph = {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "remote-entry",
                "type": "TcpListener",
                "settings": {"address": "0.0.0.0", "port": 9443, "nodelay": True},
                "next": "local-service",
            },
            {
                "name": "local-service",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True},
            },
        ],
    }
    monkeypatch.setattr(main, "build_topology", lambda topology: {
        "built": True,
        "artifacts": {"client": {"config": graph}, "server": {"config": server_graph}},
        "pair_manifest": [],
    })
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {
        "status": "inconclusive",
        "conflicts": [],
        "message": "Read-only listener tables are unavailable.",
    })
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be written when port check is inconclusive")),
    )

    response = client.post("/api/core/config/register", json=_topology_registration_body("server"))

    assert response.status_code == 409
    assert response.json()["code"] == "port_check_inconclusive"



def _prepare_request_body(role: str = "server") -> dict:
    return {
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        **_topology_registration_body(role),
    }


def _generated_pair() -> dict:
    client_graph = {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True}, "next": "remote-transport"},
            {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "203.0.113.10", "port": 9443, "nodelay": True}},
        ],
    }
    server_graph = {
        "name": "waterwall-topology-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {"name": "remote-entry", "type": "TcpListener", "settings": {"address": "0.0.0.0", "port": 9443, "nodelay": True}, "next": "local-service"},
            {"name": "local-service", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
        ],
    }
    return {
        "built": True,
        "artifacts": {
            "client": {"config": client_graph},
            "server": {"config": server_graph},
        },
        "pair_manifest": [],
    }


def test_prepare_config_validates_and_stages_only_selected_local_role(monkeypatch) -> None:
    generated = _generated_pair()
    calls: list[str] = []
    staged: list[tuple[dict, str, str, str, int]] = []
    monkeypatch.setattr(main, "build_topology", lambda topology: generated)
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda config, role: calls.append("ports") or {"status": "clear", "conflicts": []},
    )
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

    def stage(config, role, deployment_id, topology_digest, ttl):
        calls.append("stage")
        staged.append((config, role, deployment_id, topology_digest, ttl))
        return candidate

    monkeypatch.setattr(main, "prepare_core_config_candidate", stage)
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("prepare must not register active config")),
    )

    response = client.post("/api/core/config/prepare", json=_prepare_request_body("server"))

    assert response.status_code == 200
    payload = response.json()
    assert payload["prepared"] is True
    assert payload["operation"] == "waterwall.config.prepared"
    assert payload["candidate_id"] == candidate["candidate_id"]
    assert payload["prepare_token"] == "A" * 43
    assert payload["runtime_validation_skipped"] is True
    assert payload["runtime_validation_performed"] is False
    assert payload["runtime_validation_status"] == "disabled_by_project_policy"
    assert calls == ["ports", "stage"]
    assert staged[0][0] == generated["artifacts"]["server"]["config"]
    assert staged[0][1] == "server"
    assert staged[0][2] == "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    assert len(staged[0][3]) == 64
    assert staged[0][4] == 300


def test_prepare_config_never_runs_isolated_runtime_validation(monkeypatch) -> None:
    generated = _generated_pair()
    calls: list[str] = []
    staged: list[tuple[dict, str, str, str, int]] = []
    monkeypatch.setattr(main, "build_topology", lambda topology: calls.append("build") or generated)
    monkeypatch.setattr(
        main,
        "validate_config_pair",
        lambda payload: calls.append("pair") or {"valid": True},
    )
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda config, role: calls.append("ports") or {"status": "clear", "conflicts": []},
    )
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

    def stage(config, role, deployment_id, topology_digest, ttl):
        calls.append("stage")
        staged.append((config, role, deployment_id, topology_digest, ttl))
        return candidate

    monkeypatch.setattr(main, "prepare_core_config_candidate", stage)
    body = _prepare_request_body("server")
    body["skip_runtime_validation"] = True

    response = client.post("/api/core/config/prepare", json=body)

    assert response.status_code == 200
    payload = response.json()
    assert payload["prepared"] is True
    assert payload["runtime_validation_skipped"] is True
    assert "No runtime sandbox" in payload["message"]
    assert calls == ["build", "pair", "ports", "stage"]
    assert staged[0][0] == generated["artifacts"]["server"]["config"]
    assert staged[0][1] == "server"


def test_prepare_config_rejects_non_boolean_runtime_skip_flag(monkeypatch) -> None:
    monkeypatch.setattr(
        main,
        "build_topology",
        lambda *_: (_ for _ in ()).throw(AssertionError("builder must not run")),
    )
    body = _prepare_request_body()
    body["skip_runtime_validation"] = "true"

    response = client.post("/api/core/config/prepare", json=body)

    assert response.status_code == 422


def test_prepare_config_port_conflict_stops_before_runtime_or_candidate_write(monkeypatch) -> None:
    generated = _generated_pair()
    monkeypatch.setattr(main, "build_topology", lambda topology: generated)
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda *_: {
        "status": "conflict",
        "conflicts": [{"port": 9443, "bind_address": "0.0.0.0"}],
    })
    monkeypatch.setattr(
        main,
        "prepare_core_config_candidate",
        lambda *_: (_ for _ in ()).throw(AssertionError("candidate must not be staged")),
    )

    response = client.post("/api/core/config/prepare", json=_prepare_request_body("server"))

    assert response.status_code == 409
    assert response.json()["code"] == "listener_conflict"


def test_prepare_config_does_not_invoke_runtime_sandbox(monkeypatch) -> None:
    generated = _generated_pair()
    staged: list[tuple[dict, str, str, str, int]] = []
    monkeypatch.setattr(main, "build_topology", lambda topology: generated)
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda *_: {"status": "clear", "conflicts": []})
    candidate = {
        "candidate_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "deployment_id": "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "local_role": "client",
        "topology_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "nodes_sha256": "c" * 64,
        "node_count": 2,
        "waterwall_version": "1.6.96",
        "prepare_token": "A" * 43,
        "prepared_at": 1800000000,
        "expires_at": 1800000300,
    }
    monkeypatch.setattr(main, "prepare_core_config_candidate", lambda *args: staged.append(args) or candidate)

    response = client.post("/api/core/config/prepare", json=_prepare_request_body("client"))

    assert response.status_code == 200
    assert response.json()["prepared"] is True
    assert response.json()["runtime_validation_performed"] is False
    assert response.json()["runtime_validation_status"] == "disabled_by_project_policy"
    assert len(staged) == 1


def test_prepare_config_rejects_noncanonical_deployment_ids_and_unknown_fields(monkeypatch) -> None:
    monkeypatch.setattr(
        main,
        "build_topology",
        lambda *_: (_ for _ in ()).throw(AssertionError("builder must not run")),
    )
    invalid_id = _prepare_request_body()
    invalid_id["deployment_id"] = "not-a-uuid"
    extra = _prepare_request_body()
    extra["config_path"] = "/etc/shadow"
    invalid_blueprint = _prepare_request_body()
    invalid_blueprint["topology"]["extra"] = "not-allowed"

    assert client.post("/api/core/config/prepare", json=invalid_id).status_code == 422
    assert client.post("/api/core/config/prepare", json=extra).status_code == 422
    assert client.post("/api/core/config/prepare", json=invalid_blueprint).status_code == 422


def test_prepare_config_cancel_requires_exact_candidate_and_token_fields(monkeypatch) -> None:
    calls: list[tuple[str, str, str]] = []
    monkeypatch.setattr(
        main,
        "discard_prepared_core_config",
        lambda candidate_id, deployment_id, token: calls.append((candidate_id, deployment_id, token)) or {
            "candidate_id": candidate_id,
            "deployment_id": deployment_id,
            "discarded": True,
            "already_discarded": False,
            "expired": False,
        },
    )
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    token = "A" * 43

    valid = client.post(
        "/api/core/config/prepare/cancel",
        json={"deployment_id": deployment_id, "candidate_id": candidate_id, "prepare_token": token},
    )
    missing_binding = client.post(
        "/api/core/config/prepare/cancel",
        json={"candidate_id": candidate_id, "prepare_token": token},
    )
    invalid = client.post(
        "/api/core/config/prepare/cancel",
        json={"deployment_id": deployment_id, "candidate_id": candidate_id, "prepare_token": token, "force": True},
    )

    assert valid.status_code == 200
    assert valid.json()["discarded"] is True
    assert missing_binding.status_code == 422
    assert invalid.status_code == 422
    assert calls == [(candidate_id, deployment_id, token)]

def test_core_config_rollback_api_delegates_to_owned_root_helper(monkeypatch) -> None:
    expected = {
        "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
        "message": "Previous local config restored.",
    }
    monkeypatch.setattr(main, "rollback_core_config", lambda: expected)

    response = client.post("/api/core/config/rollback")

    assert response.status_code == 200
    assert response.json() == expected


def _saved_draft(local_role: str = "client") -> dict:
    client_config = {
        "name": "client-config",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [{"name": "client-node", "type": "TcpConnector", "settings": {}}],
    }
    server_config = {
        "name": "server-config",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [{"name": "server-node", "type": "TcpListener", "settings": {}}],
    }
    return {
        "tunnel_id": "00000000-0000-4000-8000-000000000123",
        "name": "Example tunnel",
        "local_role": local_role,
        "design": {
            "format": "WWM-ADVANCED-GRAPH",
            "version": 1,
            "endpoints": {
                "client": {"id": "endpoint-client", "label": "Client endpoint"},
                "server": {"id": "endpoint-server", "label": "Server endpoint"},
            },
            "client_config": client_config,
            "server_config": server_config,
            "pairs": [{"client_node": "client-node", "server_node": "server-node"}],
        },
    }


def test_multi_tunnel_core_list_uses_owned_core_lifecycle(monkeypatch) -> None:
    expected = {"mode": "multi", "generation_id": "generation", "items": [], "total": 0}
    monkeypatch.setattr(main, "list_core_tunnels", lambda: expected)

    response = client.get("/api/core/tunnels")

    assert response.status_code == 200
    assert response.json() == expected


def test_registered_core_tunnel_detail_and_update_are_scoped(monkeypatch) -> None:
    tunnel_id = "00000000-0000-4000-8000-000000000123"
    graph = {
        "name": "local-server",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [{"name": "listener", "type": "TcpListener", "settings": {"address": "localhost", "port": 14021, "nodelay": True}}],
    }
    detail = {
        "tunnel": {
            "tunnel_id": tunnel_id,
            "name": "Migrated existing tunnel",
            "role": "server",
            "node_count": 1,
            "status": "registered-legacy",
        },
        "config": graph,
    }
    calls: list[tuple[str, str, dict]] = []
    monkeypatch.setattr(main, "get_core_tunnel", lambda value: detail if value == tunnel_id else {})
    monkeypatch.setattr(main, "update_core_tunnel", lambda value, name, config: (
        calls.append((value, name, config))
        or {
            "updated": True,
            "tunnel": {"tunnel_id": value, "name": name, "role": "server"},
            "service_state": "stopped",
        }
    ))

    read = client.get(f"/api/core/tunnels/{tunnel_id}")
    updated = client.put(
        f"/api/core/tunnels/{tunnel_id}",
        json={"name": "Updated tunnel", "config": graph},
    )
    invalid = client.put(
        f"/api/core/tunnels/{tunnel_id}",
        json={"name": "Updated tunnel", "config": graph, "role": "client"},
    )

    assert read.status_code == 200
    assert read.json() == detail
    assert updated.status_code == 200
    assert updated.json()["updated"] is True
    assert calls == [(tunnel_id, "Updated tunnel", graph)]
    assert invalid.status_code == 422


def test_multi_tunnel_core_register_uses_compiled_local_endpoint_from_saved_draft(monkeypatch) -> None:
    draft = _saved_draft("server")
    selected = {"name": "normalized-server", "nodes": [{"name": "server-node", "type": "TcpListener", "settings": {}}]}
    calls: list[tuple[str, str, dict, str]] = []
    monkeypatch.setattr(main, "_tunnel_database_path", lambda: Path("/tmp/manager-tunnels-test.sqlite3"))
    monkeypatch.setattr(main, "get_tunnel_design", lambda _path, _tunnel_id: draft)
    monkeypatch.setattr(main, "compile_config_pair", lambda payload: {
        "compiled": True,
        "artifacts": {"client": {"config": draft["design"]["client_config"]}, "server": {"config": selected}},
        "errors": [],
    })
    monkeypatch.setattr(main, "register_core_tunnel", lambda tunnel_id, name, config, role: (
        calls.append((tunnel_id, name, config, role)) or {
            "saved": True,
            "mode": "multi",
            "config_ready": True,
            "service_state": "stopped",
            "active_tunnel_count": 1,
            "tunnel": {"tunnel_id": tunnel_id, "name": name, "role": role},
        }
    ))

    response = client.post("/api/core/tunnels/register", json={"draft_id": draft["tunnel_id"]})

    assert response.status_code == 200
    assert response.json()["registered"] is True
    assert calls == [(draft["tunnel_id"], "Example tunnel", selected, "server")]


def test_multi_tunnel_core_registration_requires_valid_pair_compile(monkeypatch) -> None:
    draft = _saved_draft("client")
    called = False
    monkeypatch.setattr(main, "_tunnel_database_path", lambda: Path("/tmp/manager-tunnels-test.sqlite3"))
    monkeypatch.setattr(main, "get_tunnel_design", lambda _path, _tunnel_id: draft)
    monkeypatch.setattr(main, "compile_config_pair", lambda _payload: {
        "compiled": False,
        "errors": [{"path": "pairs[0]", "message": "The selected pair is incompatible."}],
    })

    def should_not_register(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("Invalid pair designs must not reach Core registration")

    monkeypatch.setattr(main, "register_core_tunnel", should_not_register)
    response = client.post("/api/core/tunnels/register", json={"draft_id": draft["tunnel_id"]})

    assert response.status_code == 422
    assert response.json()["detail"]["errors"][0]["path"] == "pairs[0]"
    assert called is False


def test_multi_tunnel_core_delete_and_generation_rollback_are_scoped(monkeypatch) -> None:
    tunnel_id = "00000000-0000-4000-8000-000000000123"
    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(main, "remove_core_tunnel", lambda value: (
        calls.append(("remove", value)) or {"removed": True, "tunnel_id": value, "active_tunnel_count": 1, "service_state": "stopped"}
    ))
    monkeypatch.setattr(main, "rollback_core_tunnel_generation", lambda: (
        calls.append(("rollback", None)) or {"restored": True, "service_state": "stopped"}
    ))

    removed = client.delete(f"/api/core/tunnels/{tunnel_id}")
    rolled_back = client.post("/api/core/tunnels/rollback")

    assert removed.status_code == 200
    assert rolled_back.status_code == 200
    assert calls == [("remove", tunnel_id), ("rollback", None)]


def test_multi_tunnel_core_register_rejects_unknown_request_fields() -> None:
    response = client.post("/api/core/tunnels/register", json={"draft_id": "id", "role": "server"})
    assert response.status_code == 422


def test_legacy_runtime_validation_endpoint_is_disabled_without_starting_a_sandbox() -> None:
    response = client.post(
        "/api/runtime/validate-pair",
        json={"client_config": {"nodes": []}, "server_config": {"nodes": []}},
    )

    assert response.status_code == 410
    assert "disabled by the project owner's policy" in response.json()["detail"]
    assert "No Core process or sandbox was started" in response.json()["detail"]
