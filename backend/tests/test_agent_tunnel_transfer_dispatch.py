from __future__ import annotations

import os
import stat

import pytest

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


def _remote_exit_client_graph() -> dict:
    return {
        "name": "vless-socks5-client",
        "config-version": 1,
        "nodes": [
            {
                "name": "local-socks",
                "type": "TcpUdpListener",
                "settings": {"address": "127.0.0.1", "port": 1080},
                "next": "socks",
            },
            {
                "name": "socks",
                "type": "Socks5Server",
                "settings": {"no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"},
                "next": "vless",
            },
            {
                "name": "vless",
                "type": "VlessClient",
                "settings": {
                    "uuid": "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a",
                    "address": "dest_context->address",
                    "port": "dest_context->port",
                    "protocol": "dest_context->protocol",
                    "dns-behaviour": {"resolve": False},
                },
                "next": "tls",
            },
            {
                "name": "tls",
                "type": "TlsClient",
                "settings": {"sni": "proxy.example.com", "verify": True},
                "next": "server",
            },
            {
                "name": "server",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.20", "port": 443},
            },
        ],
    }


def _patch_transfer_lock(monkeypatch) -> None:
    monkeypatch.setattr(dispatch, "_acquire_client_tunnel_transfer_lock", lambda _path: 7)
    monkeypatch.setattr(dispatch, "_release_client_tunnel_transfer_lock", lambda _descriptor: None)


def _authenticated(client_config: dict | None = None) -> AuthenticatedAgentTunnelTransferRequest:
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
            "client_config": client_config if client_config is not None else _client_graph(),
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


def test_rejects_invalid_client_graph_without_registration_or_secret_disclosure(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle, graph_validator

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *args: args[-1] == "client")
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(
        core_lifecycle,
        "list_core_tunnels",
        lambda: {"mode": "empty", "items": [], "total": 0},
    )
    monkeypatch.setattr(
        graph_validator,
        "validate_config_graph",
        lambda _config: {"valid": False, "errors": [{"message": "invalid graph"}]},
    )
    monkeypatch.setattr(
        core_lifecycle,
        "check_core_config_ports",
        lambda *_: (_ for _ in ()).throw(AssertionError("Port preflight must not run for an invalid graph")),
    )
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda *_: (_ for _ in ()).throw(AssertionError("An invalid graph must never be registered")),
    )

    try:
        dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
            _authenticated(),
            database_path="/unused/agents.sqlite3",
        )
    except dispatch.AgentDispatchError as exc:
        assert "graph failed" in str(exc)
        assert "0123456789abcdef0123456789abcdef" not in str(exc)
    else:
        raise AssertionError("A Client graph that fails local validation must be rejected")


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


def _udp_over_tcp_client_graph() -> dict:
    return {
        "name": "udp-over-tcp-client",
        "config-version": 1,
        "nodes": [
            {
                "name": "udp-application",
                "type": "UdpListener",
                "settings": {"address": "127.0.0.1", "port": 5353},
                "next": "udp-over-tcp",
            },
            {"name": "udp-over-tcp", "type": "UdpOverTcpClient", "next": "tcp-carrier"},
            {
                "name": "tcp-carrier",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.20", "port": 4433},
            },
        ],
    }


def test_registers_udp_over_tcp_client_after_udp_port_preflight(monkeypatch) -> None:
    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle, graph_validator

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", lambda *args: args[-1] == "client")
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(graph_validator, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(core_lifecycle, "list_core_tunnels", lambda: {"mode": "empty", "items": [], "total": 0})
    checked: list[tuple[dict, str]] = []
    registered: list[tuple[str, str, dict, str]] = []

    def check_ports(config, role):
        checked.append((config, role))
        return {"status": "clear", "conflicts": []}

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

    monkeypatch.setattr(core_lifecycle, "check_core_config_ports", check_ports)
    monkeypatch.setattr(core_lifecycle, "register_core_tunnel", register)

    response = dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
        _authenticated(_udp_over_tcp_client_graph()),
        database_path="/unused/agents.sqlite3",
    )

    assert response["registered"] is True
    assert response["service_state"] == "stopped"
    assert checked[0][1] == "client"
    transferred = checked[0][0]
    assert transferred["author"] == "waterwall-manager"
    assert transferred["core-minimum-version"] == 0
    assert transferred["nodes"][0]["type"] == "UdpListener"
    assert transferred["nodes"][0]["settings"] == {"address": "127.0.0.1", "port": 7589}
    assert transferred["nodes"][1]["settings"] == {}
    assert registered[0][2] == transferred
    assert registered[0][3] == "client"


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


def test_registers_generated_vless_remote_exit_client_without_server_private_data(monkeypatch) -> None:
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
    captured: list[dict] = []

    def register(tunnel_id, name, config, role):
        captured.append(config)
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
        _authenticated(_remote_exit_client_graph()),
        database_path="/unused/agents.sqlite3",
    )

    assert response["registered"] is True
    assert response["service_state"] == "stopped"
    assert response["core_service_changed"] is False
    nodes = captured[0]["nodes"]
    assert [node["type"] for node in nodes] == [
        "TcpUdpListener", "Socks5Server", "VlessClient", "TlsClient", "TcpConnector"
    ]
    assert nodes[0]["settings"] == {"address": "127.0.0.1", "port": 7589}
    assert nodes[2]["settings"]["uuid"] == "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a"
    assert nodes[-1]["settings"] == {"address": "203.0.113.20", "port": 443}
    assert "server_config" not in response
    assert "client_config" not in response
    assert "192.0.2.99" not in str(response)
    assert "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a" not in str(response)


def test_client_transfer_rechecks_role_grant_before_registration(monkeypatch) -> None:
    import pytest

    _patch_transfer_lock(monkeypatch)
    from waterwall_manager import core_lifecycle, graph_validator

    permission = {"enabled": True}
    permission_checks: list[str] = []

    def has_permission(_database, _agent, role):
        permission_checks.append(role)
        return permission["enabled"] and role == "client"

    monkeypatch.setattr(dispatch, "has_agent_deployment_permission", has_permission)
    monkeypatch.setattr(dispatch, "get_or_create_manager_id", lambda *_: MANAGER_ID)
    monkeypatch.setattr(graph_validator, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(
        core_lifecycle,
        "list_core_tunnels",
        lambda: {"mode": "empty", "items": [], "total": 0},
    )

    def revoke_during_port_preflight(_config, _role):
        permission["enabled"] = False
        return {"status": "clear", "conflicts": []}

    monkeypatch.setattr(core_lifecycle, "check_core_config_ports", revoke_during_port_preflight)
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda *_: (_ for _ in ()).throw(AssertionError("Revoked transfer must not be registered")),
    )

    with pytest.raises(dispatch.AgentDispatchError, match="no permission"):
        dispatch.dispatch_authenticated_agent_tunnel_transfer_request(
            _authenticated(),
            database_path="/unused/agents.sqlite3",
        )

    assert permission_checks == ["client", "client"]



def test_client_tunnel_transfer_lock_excludes_concurrent_transfer_and_releases(tmp_path) -> None:
    database_path = str(tmp_path / "agents.sqlite3")
    first = dispatch._acquire_client_tunnel_transfer_lock(database_path)
    try:
        with pytest.raises(dispatch.AgentDispatchError, match="currently being processed"):
            dispatch._acquire_client_tunnel_transfer_lock(database_path)
    finally:
        dispatch._release_client_tunnel_transfer_lock(first)

    second = dispatch._acquire_client_tunnel_transfer_lock(database_path)
    dispatch._release_client_tunnel_transfer_lock(second)


def test_client_tunnel_transfer_lock_rejects_non_private_state_directory(tmp_path) -> None:
    database_path = str(tmp_path / "agents.sqlite3")
    tmp_path.chmod(0o755)
    try:
        with pytest.raises(dispatch.AgentDispatchError, match="lock directory is unsafe"):
            dispatch._acquire_client_tunnel_transfer_lock(database_path)
    finally:
        tmp_path.chmod(0o700)


def test_client_tunnel_transfer_lock_rejects_permissive_lock_file_without_repairing_it(
    tmp_path,
) -> None:
    database_path = str(tmp_path / "agents.sqlite3")
    lock_path = tmp_path / ".agent-client-tunnel-transfer.lock"
    lock_path.write_text("", encoding="utf-8")
    lock_path.chmod(0o644)

    with pytest.raises(dispatch.AgentDispatchError, match="lock file is unsafe"):
        dispatch._acquire_client_tunnel_transfer_lock(database_path)

    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o644


def test_client_tunnel_transfer_lock_rejects_hardlinked_lock_file(tmp_path) -> None:
    database_path = str(tmp_path / "agents.sqlite3")
    lock_path = tmp_path / ".agent-client-tunnel-transfer.lock"
    second_link = tmp_path / "lock-alias"
    lock_path.write_text("", encoding="utf-8")
    lock_path.chmod(0o600)
    os.link(lock_path, second_link)

    with pytest.raises(dispatch.AgentDispatchError, match="lock file is unsafe"):
        dispatch._acquire_client_tunnel_transfer_lock(database_path)

    assert lock_path.stat().st_nlink == 2
    assert second_link.read_text(encoding="utf-8") == ""


def test_client_tunnel_transfer_lock_rejects_symlink_without_touching_target(tmp_path) -> None:
    database_path = str(tmp_path / "agents.sqlite3")
    lock_path = tmp_path / ".agent-client-tunnel-transfer.lock"
    target = tmp_path / "lock-target"
    target.write_text("sentinel", encoding="utf-8")
    target.chmod(0o600)
    lock_path.symlink_to(target)

    with pytest.raises(dispatch.AgentDispatchError, match="lock is unavailable"):
        dispatch._acquire_client_tunnel_transfer_lock(database_path)

    assert lock_path.is_symlink()
    assert target.read_text(encoding="utf-8") == "sentinel"
