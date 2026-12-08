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
    monkeypatch.setattr(main, "validate_runtime_pair", lambda payload: {
        "status": "startup_window_passed",
        "waterwall_version": "1.6.96",
        "capability_probe": {"status": "graph_startup_observed"},
    })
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
    assert response.json()["waterwall_version"] == "1.6.96"
    assert calls == [(server_graph, "server")]


def test_register_config_can_explicitly_skip_only_isolated_runtime_validation(monkeypatch) -> None:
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
    monkeypatch.setattr(
        main,
        "validate_runtime_pair",
        lambda *_: (_ for _ in ()).throw(AssertionError("isolated runtime validation must be skipped")),
    )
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


def test_register_config_does_not_write_when_isolated_runtime_validation_fails(monkeypatch) -> None:
    graph = {"name": "waterwall-topology-client", "author": "waterwall-manager", "config-version": 1, "nodes": [{"name": "node", "type": "TcpListener", "settings": {}}]}
    monkeypatch.setattr(main, "build_topology", lambda topology: {
        "built": True,
        "artifacts": {"client": {"config": graph}, "server": {"config": {**graph, "name": "waterwall-topology-server"}}},
        "pair_manifest": [],
    })
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda config, role: {"status": "clear", "conflicts": []})
    monkeypatch.setattr(main, "validate_runtime_pair", lambda payload: {"status": "sandbox_unavailable"})
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be written")),
    )

    response = client.post("/api/core/config/register", json=_topology_registration_body("client"))

    assert response.status_code == 409
    assert "No config was registered" in response.json()["detail"]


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
        "validate_runtime_pair",
        lambda *_: (_ for _ in ()).throw(AssertionError("runtime check must not run after a port conflict")),
    )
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
        "validate_runtime_pair",
        lambda *_: (_ for _ in ()).throw(AssertionError("runtime check must not run when port check is inconclusive")),
    )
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
    monkeypatch.setattr(
        main,
        "validate_runtime_pair",
        lambda payload: calls.append("runtime") or {
            "status": "startup_window_passed",
            "waterwall_version": "1.6.96",
        },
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
    assert payload["runtime_validation_skipped"] is False
    assert calls == ["ports", "runtime", "stage"]
    assert staged[0][0] == generated["artifacts"]["server"]["config"]
    assert staged[0][1] == "server"
    assert staged[0][2] == "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    assert len(staged[0][3]) == 64
    assert staged[0][4] == 300


def test_prepare_config_can_skip_only_isolated_runtime_validation(monkeypatch) -> None:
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
    monkeypatch.setattr(
        main,
        "validate_runtime_pair",
        lambda *_: (_ for _ in ()).throw(AssertionError("runtime validation was explicitly skipped")),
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
    assert "explicitly skipped" in payload["message"]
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
        "validate_runtime_pair",
        lambda *_: (_ for _ in ()).throw(AssertionError("runtime validation must not run")),
    )
    monkeypatch.setattr(
        main,
        "prepare_core_config_candidate",
        lambda *_: (_ for _ in ()).throw(AssertionError("candidate must not be staged")),
    )

    response = client.post("/api/core/config/prepare", json=_prepare_request_body("server"))

    assert response.status_code == 409
    assert response.json()["code"] == "listener_conflict"


def test_prepare_config_runtime_failure_does_not_stage_candidate(monkeypatch) -> None:
    generated = _generated_pair()
    monkeypatch.setattr(main, "build_topology", lambda topology: generated)
    monkeypatch.setattr(main, "validate_config_pair", lambda payload: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda *_: {"status": "clear", "conflicts": []})
    monkeypatch.setattr(main, "validate_runtime_pair", lambda *_: {"status": "sandbox_unavailable"})
    monkeypatch.setattr(
        main,
        "prepare_core_config_candidate",
        lambda *_: (_ for _ in ()).throw(AssertionError("candidate must not be staged")),
    )

    response = client.post("/api/core/config/prepare", json=_prepare_request_body("client"))

    assert response.status_code == 409
    assert "No candidate was staged" in response.json()["detail"]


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
