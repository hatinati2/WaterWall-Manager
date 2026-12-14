from __future__ import annotations

import asyncio

from waterwall_manager.agents import tunnel_transfer

LOCAL_MANAGER_ID = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
REMOTE_MANAGER_ID = "3b76c608-d00a-4a2d-b1ab-aecb00000001"
REMOTE_AGENT_ID = "6e92cc72-8398-4f29-80ad-0b448f3dc244"
DRAFT_ID = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"


class _PeerProfile:
    def __init__(self, *, profile_id: str, remote_manager_id: str, remote_agent_id: str, local_role: str) -> None:
        self.profile_id = profile_id
        self.remote_manager_id = remote_manager_id
        self.remote_agent_id = remote_agent_id
        self.local_role = local_role


def _draft() -> dict:
    return {
        "tunnel_id": DRAFT_ID,
        "name": "Office tunnel",
        "local_role": "server",
        "design": {
            "format": "waterwall-manager-tunnel-design",
            "version": 1,
            "endpoints": {
                "client": {"id": "client-endpoint", "label": "Client"},
                "server": {"id": "server-endpoint", "label": "Server"},
            },
            "client_config": {"nodes": []},
            "server_config": {
                "nodes": [
                    {
                        "name": "local-service",
                        "type": "TcpConnector",
                        "settings": {"address": "127.0.0.1", "port": 7589},
                    }
                ]
            },
            "pairs": [],
        },
    }


def _client_graph() -> dict:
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


def test_transfer_sends_only_compiled_client_endpoint_over_peer_mtls(monkeypatch) -> None:
    profile = _PeerProfile(
        profile_id="c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
    )
    client_graph = _client_graph()
    server_graph = {
        "nodes": [
            {
                "name": "local-service",
                "type": "TcpConnector",
                "settings": {"address": "192.0.2.99", "port": 7589},
            }
        ]
    }
    sent: list[dict] = []

    monkeypatch.setattr(tunnel_transfer, "load_outbound_agent_peer_profile", lambda *_: profile)
    monkeypatch.setattr(tunnel_transfer, "get_or_create_manager_id", lambda *_: LOCAL_MANAGER_ID)
    monkeypatch.setattr(tunnel_transfer, "get_tunnel_design", lambda *_: _draft())
    monkeypatch.setattr(tunnel_transfer, "validate_tunnel_design", lambda design: design)
    monkeypatch.setattr(
        tunnel_transfer,
        "compile_config_pair",
        lambda _design: {
            "compiled": True,
            "artifacts": {
                "client": {"config": client_graph},
                "server": {"config": server_graph},
            },
        },
    )

    async def exchange(_profile, payload, *, timeout_seconds):
        sent.append(payload)
        return {
            "tunnel_transfer_protocol_version": 1,
            "manager_id": REMOTE_MANAGER_ID,
            "request_id": payload["request_id"],
            "transfer_id": payload["transfer_id"],
            "operation": "waterwall.tunnel.client.transferred",
            "local_role": "client",
            "registered": True,
            "service_state": "stopped",
            "core_service_changed": False,
            "active_tunnel_count": 1,
            "tunnel": {
                "tunnel_id": payload["transfer_id"],
                "name": payload["name"],
                "role": "client",
            },
        }

    monkeypatch.setattr(tunnel_transfer, "exchange_deployment_request", exchange)

    result = asyncio.run(
        tunnel_transfer.transfer_saved_client_tunnel(
            "/state",
            "/state/tunnels.sqlite3",
            draft_id=DRAFT_ID,
            remote_profile_id=profile.profile_id,
            listen_address="127.0.0.1",
            listen_port=7589,
        )
    )

    assert result["transferred"] is True
    assert result["remote_role"] == "client"
    assert result["started"] is False
    assert len(sent) == 1
    assert sent[0]["client_config"] == client_graph
    assert "server_config" not in sent[0]
    assert "192.0.2.99" not in str(sent[0])
    assert "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a" in str(sent[0])
    assert "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a" not in str(result)


def test_transfer_sends_only_udp_over_tcp_client_endpoint_over_peer_mtls(monkeypatch) -> None:
    profile = _PeerProfile(
        profile_id="c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
    )
    client_graph = {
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
    server_graph = {
        "nodes": [
            {
                "name": "udp-destination",
                "type": "UdpConnector",
                "settings": {"address": "192.0.2.99", "port": 5353},
            }
        ]
    }
    sent: list[dict] = []

    monkeypatch.setattr(tunnel_transfer, "load_outbound_agent_peer_profile", lambda *_: profile)
    monkeypatch.setattr(tunnel_transfer, "get_or_create_manager_id", lambda *_: LOCAL_MANAGER_ID)
    monkeypatch.setattr(tunnel_transfer, "get_tunnel_design", lambda *_: _draft())
    monkeypatch.setattr(tunnel_transfer, "validate_tunnel_design", lambda design: design)
    monkeypatch.setattr(
        tunnel_transfer,
        "compile_config_pair",
        lambda _design: {
            "compiled": True,
            "artifacts": {
                "client": {"config": client_graph},
                "server": {"config": server_graph},
            },
        },
    )

    async def exchange(_profile, payload, *, timeout_seconds):
        sent.append(payload)
        return {
            "tunnel_transfer_protocol_version": 1,
            "manager_id": REMOTE_MANAGER_ID,
            "request_id": payload["request_id"],
            "transfer_id": payload["transfer_id"],
            "operation": "waterwall.tunnel.client.transferred",
            "local_role": "client",
            "registered": True,
            "service_state": "stopped",
            "core_service_changed": False,
            "active_tunnel_count": 1,
            "tunnel": {
                "tunnel_id": payload["transfer_id"],
                "name": payload["name"],
                "role": "client",
            },
        }

    monkeypatch.setattr(tunnel_transfer, "exchange_deployment_request", exchange)
    result = asyncio.run(
        tunnel_transfer.transfer_saved_client_tunnel(
            "/state",
            "/state/tunnels.sqlite3",
            draft_id=DRAFT_ID,
            remote_profile_id=profile.profile_id,
            listen_address="127.0.0.1",
            listen_port=5353,
        )
    )

    assert result["transferred"] is True
    assert result["started"] is False
    assert len(sent) == 1
    assert sent[0]["client_config"] == client_graph
    assert "server_config" not in sent[0]
    assert "192.0.2.99" not in str(sent[0])


def test_transfer_rejects_profile_without_remote_client_role(monkeypatch) -> None:
    profile = _PeerProfile(
        profile_id="c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="server",
    )
    monkeypatch.setattr(tunnel_transfer, "load_outbound_agent_peer_profile", lambda *_: profile)
    monkeypatch.setattr(tunnel_transfer, "get_or_create_manager_id", lambda *_: LOCAL_MANAGER_ID)
    monkeypatch.setattr(tunnel_transfer, "get_tunnel_design", lambda *_: _draft())

    try:
        asyncio.run(
            tunnel_transfer.transfer_saved_client_tunnel(
                "/state",
                "/state/tunnels.sqlite3",
                draft_id=DRAFT_ID,
                remote_profile_id=profile.profile_id,
                listen_address="127.0.0.1",
                listen_port=7589,
            )
        )
    except tunnel_transfer.AgentTunnelTransferError as exc:
        assert "remote Client endpoint" in str(exc)
    else:
        raise AssertionError("A peer profile without the Client role must be rejected")



def test_transfer_rejects_success_receipt_from_another_manager(monkeypatch) -> None:
    profile = _PeerProfile(
        profile_id="c73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        remote_manager_id=REMOTE_MANAGER_ID,
        remote_agent_id=REMOTE_AGENT_ID,
        local_role="client",
    )
    client_graph = _client_graph()
    monkeypatch.setattr(tunnel_transfer, "load_outbound_agent_peer_profile", lambda *_: profile)
    monkeypatch.setattr(tunnel_transfer, "get_or_create_manager_id", lambda *_: LOCAL_MANAGER_ID)
    monkeypatch.setattr(tunnel_transfer, "get_tunnel_design", lambda *_: _draft())
    monkeypatch.setattr(tunnel_transfer, "validate_tunnel_design", lambda design: design)
    monkeypatch.setattr(
        tunnel_transfer,
        "compile_config_pair",
        lambda _design: {
            "compiled": True,
            "artifacts": {
                "client": {"config": client_graph},
                "server": {"config": {"nodes": []}},
            },
        },
    )

    async def exchange(_profile, payload, *, timeout_seconds):
        return {
            "tunnel_transfer_protocol_version": 1,
            "manager_id": LOCAL_MANAGER_ID,
            "request_id": payload["request_id"],
            "transfer_id": payload["transfer_id"],
            "operation": "waterwall.tunnel.client.transferred",
            "local_role": "client",
            "registered": True,
            "service_state": "stopped",
            "core_service_changed": False,
            "active_tunnel_count": 1,
            "tunnel": {
                "tunnel_id": payload["transfer_id"],
                "name": payload["name"],
                "role": "client",
            },
        }

    monkeypatch.setattr(tunnel_transfer, "exchange_deployment_request", exchange)

    try:
        asyncio.run(
            tunnel_transfer.transfer_saved_client_tunnel(
                "/state",
                "/state/tunnels.sqlite3",
                draft_id=DRAFT_ID,
                remote_profile_id=profile.profile_id,
                listen_address="127.0.0.1",
                listen_port=7589,
            )
        )
    except tunnel_transfer.AgentTunnelTransferError as exc:
        assert "matching safe registration receipt" in str(exc)
    else:
        raise AssertionError("A receipt from a different Manager must not confirm transfer")
