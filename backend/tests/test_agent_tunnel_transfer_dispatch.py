from __future__ import annotations

from waterwall_manager.agents import dispatch
from waterwall_manager.agents.registry import AgentPeer
from waterwall_manager.agents.transport import AuthenticatedAgentTunnelTransferRequest
from waterwall_manager.agents.tunnel_transfer_protocol import parse_transfer_client_tunnel_request

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
TRANSFER_ID = REQUEST_ID
AGENT_ID = "6e92cc72-8398-4f29-80ad-0b448f3dc244"
MANAGER_ID = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"


def _client_graph() -> dict:
    return {
        "name": "waterwall-topology-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True},
                "next": "encrypt-out",
            },
            {
                "name": "encrypt-out",
                "type": "EncryptionClient",
                "settings": {
                    "algorithm": "chacha20-poly1305",
                    "password": "0123456789abcdef0123456789abcdef",
                    "salt": "unique-salt",
                    "kdf-iterations": 12000,
                    "packet-mode": False,
                    "max-frame-size": 16356,
                },
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.20", "port": 24787, "nodelay": True},
            },
        ],
    }


def _patch_transfer_lock(monkeypatch) -> None:
    monkeypatch.setattr(dispatch, "_acquire_client_tunnel_transfer_lock", lambda _path: 7)
    monkeypatch.setattr(dispatch, "_release_client_tunnel_transfer_lock", lambda _descriptor: None)


def _authenticated() -> AuthenticatedAgentTunnelTransferRequest:
    request = parse_transfer_client_tunnel_request(
        __import__("json").dumps({
            "tunnel_transfer_protocol_version": 1,
            "request_id": REQUEST_ID,
            "transfer_id": TRANSFER_ID,
            "issued_at": NOW,
            "expires_at": NOW + 30,
            "operation": "waterwall.tunnel.client.transfer",
            "local_role": "client",
            "name": "Office tunnel",
            "client_config": _client_graph(),
            "listen_address": "127.0.0.1",
            "listen_port": 7589,
        }).encode(),
        now_epoch=NOW,
    )
    peer = AgentPeer(
        agent_id=AGENT_ID,
        manager_id=MANAGER_ID,
        fingerprint="sha256:" + "a" * 64,
        display_name="paired-manager",
        status="approved",
        created_at=NOW,
        approved_at=NOW,
        revoked_at=None,
    )
    return AuthenticatedAgentTunnelTransferRequest(peer=peer, request=request)


def test_rejects_client_transfer_without_exact_local_role_grant(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *_: False)
    monkeypatch.setattr(
        dispatch,
        "get_or_create_manager_id",
        lambda *_: (_ for _ in ()).throw(AssertionError("Manager identity must not be read")),
    )
    from waterwall_manager import core_lifecycle
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda *_: (_ for _ in ()).throw(AssertionError("Core must not be changed")),
    )

    try:
        dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
            _authenticated(),
            database_path="/unused/agents.sqlite3",
        )
    except dispatch.AgentDispatchError as exc:
        assert "no permission" in str(exc)
    else:
        raise AssertionError("A peer without the Client grant must be rejected")


def test_registers_only_loopback_client_tunnel_and_returns_no_secret(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle, graph_validator

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *args: args[-1] == "client")
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(graph_validator, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(core_lifecycle, "list_core_tunnels", lambda: {"mode": "empty", "items": [], "total": 0})
    monkeypatch.setattr(
        core_lifecycle,
        "check_core_config_ports",
        lambda _config, role: {"status": "clear", "conflicts": []},
    )
    registered: list[tuple[str, str, dict, str]] = []

    def register(tunnel_id, name, config, role):
        registered.append((tunnel_id, name, config, role))
        return {
            "saved": True,
            "mode": "multi",
            "config_ready": True,
            "service_state": "stopped",
            "active_tunnel_count": 1,
            "tunnel": {"tunnel_id": tunnel_id, "name": name, "role": role},
        }

    monkeypatch.setattr(core_lifecycle, "register_core_tunnel", register)

    response = dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
        _authenticated(),
        database_path="/unused/agents.sqlite3",
    )

    assert response["registered"] is True
    assert response["core_service_changed"] is False
    assert response["service_state"] == "stopped"
    assert registered[0][0:2] == (TRANSFER_ID, "Office tunnel")
    assert registered[0][3] == "client"
    transferred_config = registered[0][2]
    assert transferred_config["nodes"][0]["settings"]["address"] == "127.0.0.1"
    assert transferred_config["nodes"][0]["settings"]["port"] == 7589
    assert transferred_config["nodes"][-1]["settings"]["address"] == "203.0.113.20"
    assert "server_config" not in response
    assert "client_config" not in response
    assert "0123456789abcdef0123456789abcdef" not in str(response)


def test_listener_port_conflict_prevents_tunnel_registration(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle, graph_validator

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *_: True)
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(graph_validator, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(core_lifecycle, "list_core_tunnels", lambda: {"mode": "empty", "items": [], "total": 0})
    monkeypatch.setattr(
        core_lifecycle,
        "check_core_config_ports",
        lambda _config, _role: {"status": "conflict", "conflicts": [{"port": 7589}]},
    )
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda *_: (_ for _ in ()).throw(AssertionError("Registration must not run on conflict")),
    )

    try:
        dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
            _authenticated(),
            database_path="/unused/agents.sqlite3",
        )
    except dispatch.AgentDispatchError as exc:
        assert "conflict-free" in str(exc)
    else:
        raise AssertionError("A listener conflict must prevent registration")


def test_transfer_id_cannot_replace_an_existing_local_tunnel(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *_: True)
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(
        core_lifecycle,
        "list_core_tunnels",
        lambda: {
            "mode": "multi",
            "items": [{"tunnel_id": TRANSFER_ID, "name": "existing", "role": "client"}],
            "total": 1,
            "generation_id": "existing-generation",
        },
    )
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda *_: (_ for _ in ()).throw(AssertionError("Existing tunnel must not be replaced")),
    )

    try:
        dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
            _authenticated(),
            database_path="/unused/agents.sqlite3",
        )
    except dispatch.AgentDispatchError as exc:
        assert "already belongs" in str(exc)
    else:
        raise AssertionError("A transfer must not overwrite an existing local tunnel")
