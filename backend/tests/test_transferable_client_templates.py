from __future__ import annotations

import pytest

from waterwall_manager.tunnel_bundle import (
    TunnelBundleError,
    set_transferable_client_listener,
    validate_transferable_client_endpoint_config,
)


def _node(name: str, node_type: str, settings: dict, next_name: str | None = None) -> dict:
    item = {"name": name, "type": node_type, "settings": settings}
    if next_name is not None:
        item["next"] = next_name
    return item


def _client(template: str) -> dict:
    nodes = [
        _node("local-socks", "TcpUdpListener", {"address": "127.0.0.1", "port": 1080}, "socks"),
        _node(
            "socks",
            "Socks5Server",
            {"no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"},
            "proxy",
        ),
    ]
    if template == "vless-tls":
        nodes.extend([
            _node(
                "proxy", "VlessClient",
                {
                    "uuid": "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a",
                    "address": "dest_context->address",
                    "port": "dest_context->port",
                    "protocol": "dest_context->protocol",
                    "dns-behaviour": {"resolve": False},
                },
                "tls",
            ),
            _node("tls", "TlsClient", {"sni": "proxy.example.com", "verify": True}, "server"),
        ])
    elif template == "vmess-tls":
        nodes.extend([
            _node(
                "proxy", "VmessClient",
                {
                    "uuid": "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a",
                    "address": "dest_context->address",
                    "port": "dest_context->port",
                    "protocol": "dest_context->protocol",
                    "security": "aes-128-gcm",
                    "dns-behaviour": {"resolve": False},
                },
                "tls",
            ),
            _node("tls", "TlsClient", {"sni": "proxy.example.com", "verify": True}, "server"),
        ])
    elif template == "trojan-tls":
        nodes.extend([
            _node(
                "proxy", "TrojanClient",
                {
                    "password": "a-long-random-shared-password",
                    "address": "dest_context->address",
                    "port": "dest_context->port",
                    "protocol": "dest_context->protocol",
                    "dns-behaviour": {"resolve": False},
                },
                "tls",
            ),
            _node("tls", "TlsClient", {"sni": "proxy.example.com", "verify": True}, "server"),
        ])
    elif template == "vmess-websocket-tls":
        nodes.extend([
            _node(
                "proxy", "VmessClient",
                {
                    "uuid": "f1a9f624-3b4c-4c0a-aeef-6a5a5a0e113a",
                    "address": "dest_context->address",
                    "port": "dest_context->port",
                    "protocol": "dest_context->protocol",
                    "security": "aes-128-gcm",
                    "dns-behaviour": {"resolve": False},
                },
                "websocket",
            ),
            _node(
                "websocket", "HttpClient",
                {"http-version": 1, "websocket": True, "host": "proxy.example.com", "path": "/tunnel"},
                "tls",
            ),
            _node(
                "tls", "TlsClient",
                {"sni": "proxy.example.com", "verify": True, "alpns": ["http/1.1"]},
                "server",
            ),
        ])
    else:
        raise AssertionError(template)
    nodes.append(_node("server", "TcpConnector", {"address": "203.0.113.20", "port": 443}))
    return {"name": template + "-client", "config-version": 1, "nodes": nodes}


@pytest.mark.parametrize(
    "template",
    ["vless-tls", "vmess-tls", "trojan-tls", "vmess-websocket-tls"],
)
def test_accepts_generated_remote_exit_client_templates(template: str) -> None:
    result = validate_transferable_client_endpoint_config(_client(template))

    assert result["template"] == template
    assert result["server"] == {"address": "203.0.113.20", "port": 443}
    assert result["encrypted"] is True


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda graph: graph["nodes"][0]["settings"].update(address="0.0.0.0"), "loopback-only"),
        (lambda graph: graph["nodes"][1]["settings"].update(**{"no-auth": False}), "loopback-only"),
        (lambda graph: graph["nodes"][2]["settings"].update(address="127.0.0.1"), "destination context"),
        (lambda graph: graph["nodes"][3]["settings"].update(verify=False), "certificate verification"),
    ],
)
def test_rejects_remote_exit_graphs_that_break_security_contract(mutate, message: str) -> None:
    graph = _client("vless-tls")
    mutate(graph)

    with pytest.raises(TunnelBundleError, match=message):
        validate_transferable_client_endpoint_config(graph)


def test_rejects_unrecognized_or_non_linear_remote_exit_graph() -> None:
    graph = _client("vless-tls")
    graph["nodes"].append(_node("extra", "LoggerTunnel", {}))
    with pytest.raises(TunnelBundleError, match="layouts"):
        validate_transferable_client_endpoint_config(graph)

    graph = _client("vless-tls")
    graph["nodes"][0]["next"] = "proxy"
    with pytest.raises(TunnelBundleError, match="linear chain"):
        validate_transferable_client_endpoint_config(graph)


def test_rejects_websocket_host_mismatch_and_invalid_path() -> None:
    graph = _client("vmess-websocket-tls")
    graph["nodes"][3]["settings"]["host"] = "other.example.com"
    with pytest.raises(TunnelBundleError, match="WebSocket TLS"):
        validate_transferable_client_endpoint_config(graph)

    graph = _client("vmess-websocket-tls")
    graph["nodes"][3]["settings"]["path"] = "missing-leading-slash"
    with pytest.raises(TunnelBundleError, match="WebSocket path"):
        validate_transferable_client_endpoint_config(graph)

    graph = _client("vmess-websocket-tls")
    graph["nodes"][3]["settings"]["path"] = "/tunnel?unexpected=1"
    with pytest.raises(TunnelBundleError, match="WebSocket path"):
        validate_transferable_client_endpoint_config(graph)


def test_rewrites_only_receiver_loopback_listener_for_remote_exit() -> None:
    graph = _client("trojan-tls")
    updated = set_transferable_client_listener(graph, "127.0.0.1", 1081)

    assert updated["nodes"][0]["settings"] == {"address": "127.0.0.1", "port": 1081}
    assert updated["nodes"][2] == graph["nodes"][2]
    assert graph["nodes"][0]["settings"]["port"] == 1080

    with pytest.raises(TunnelBundleError, match="loopback-only"):
        set_transferable_client_listener(graph, "0.0.0.0", 1081)


def _datagram_client(template: str) -> dict:
    if template == "quic-udp":
        nodes = [
            _node("application", "TcpListener", {"address": "127.0.0.1", "port": 1080}, "quic"),
            _node("quic", "QuicClient", {
                "sni": "edge.example.com",
                "verify": True,
                "ca-file": "/etc/waterwall/ca.crt",
                "protocol": "h3",
            }, "carrier"),
            _node("carrier", "UdpConnector", {"address": "203.0.113.20", "port": 4433}),
        ]
        return {"name": "quic-datagram-client", "nodes": nodes}
    if template == "kcp-udp":
        nodes = [
            _node("application", "TcpListener", {"address": "127.0.0.1", "port": 1080}, "kcp"),
            _node("kcp", "KcpClient", {"fec": False}, "carrier"),
            _node("carrier", "UdpConnector", {"address": "203.0.113.20", "port": 4433}),
        ]
    elif template == "udp-over-tcp":
        nodes = [
            _node("udp-application", "UdpListener", {"address": "127.0.0.1", "port": 5353}, "udp-over-tcp"),
            {"name": "udp-over-tcp", "type": "UdpOverTcpClient", "next": "tcp-carrier"},
            _node("tcp-carrier", "TcpConnector", {"address": "203.0.113.20", "port": 4433}),
        ]
    elif template == "enet-udp":
        nodes = [
            _node("application", "TcpListener", {"address": "127.0.0.1", "port": 1080}, "enet"),
            _node("enet", "EnetClient", {}, "carrier"),
            _node("carrier", "UdpConnector", {"address": "203.0.113.20", "port": 4433}),
        ]
    elif template == "gns-udp":
        nodes = [
            _node("application", "TcpListener", {"address": "127.0.0.1", "port": 1080}, "gns"),
            _node("gns", "GnsClient", {"send-mtu": 1400, "send-rate": 262144}, "carrier"),
            _node("carrier", "UdpConnector", {"address": "203.0.113.20", "port": 4433}),
        ]
    elif template != "quic-udp":
        raise AssertionError(template)
    return {"name": f"{template}-client", "config-version": 1, "nodes": nodes}


@pytest.mark.parametrize(
    "template",
    ["quic-udp", "kcp-udp", "udp-over-tcp", "enet-udp", "gns-udp"],
)
def test_accepts_generated_datagram_client_templates(template: str) -> None:
    result = validate_transferable_client_endpoint_config(_datagram_client(template))

    assert result["template"] == template
    assert result["server"] == {"address": "203.0.113.20", "port": 4433}
    assert result["listen_port"] in {1080, 5353}


def test_requires_config_version_for_all_non_quic_datagram_templates() -> None:
    for template in ("kcp-udp", "udp-over-tcp", "enet-udp", "gns-udp"):
        graph = _datagram_client(template)
        graph.pop("config-version")
        with pytest.raises(TunnelBundleError, match="config version is required"):
            validate_transferable_client_endpoint_config(graph)


@pytest.mark.parametrize(
    ("template", "mutate", "message"),
    [
        ("quic-udp", lambda graph: graph["nodes"][0]["settings"].update(address="0.0.0.0"), "loopback"),
        ("quic-udp", lambda graph: graph["nodes"][1]["settings"].update(verify=False), "TLS configuration"),
        ("kcp-udp", lambda graph: graph["nodes"][1]["settings"].update(**{"fec-data-shards": 250, "fec-parity-shards": 10, "fec": True}), "FEC"),
        ("udp-over-tcp", lambda graph: graph["nodes"][2]["settings"].update(address="0.0.0.0"), "reachable address"),
        ("enet-udp", lambda graph: graph["nodes"][1]["settings"].update(unknown=True), "default settings"),
        ("gns-udp", lambda graph: graph["nodes"][1]["settings"].update(**{"send-rate": 0}), "MTU or send-rate"),
    ],
)
def test_rejects_datagram_graphs_outside_generated_security_contract(template, mutate, message) -> None:
    graph = _datagram_client(template)
    mutate(graph)

    with pytest.raises(TunnelBundleError, match=message):
        validate_transferable_client_endpoint_config(graph)


def test_rejects_extra_nodes_and_broken_datagram_chain() -> None:
    graph = _datagram_client("kcp-udp")
    graph["nodes"].append(_node("extra", "LoggerTunnel", {}))
    with pytest.raises(TunnelBundleError, match="five UDP/datagram Client layouts"):
        validate_transferable_client_endpoint_config(graph)

    graph = _datagram_client("enet-udp")
    graph["nodes"][0]["next"] = "carrier"
    with pytest.raises(TunnelBundleError, match="linear chain"):
        validate_transferable_client_endpoint_config(graph)


@pytest.mark.parametrize(
    "template",
    ["quic-udp", "kcp-udp", "udp-over-tcp", "enet-udp", "gns-udp"],
)
def test_receiver_projection_adds_required_manager_metadata(template: str) -> None:
    graph = _datagram_client(template)
    original = graph.copy()
    updated = set_transferable_client_listener(graph, "127.0.0.1", 15432)

    assert updated["author"] == "waterwall-manager"
    assert updated["config-version"] == 1
    assert updated["core-minimum-version"] == 0
    assert all(isinstance(node.get("settings"), dict) for node in updated["nodes"])
    assert updated["nodes"][0]["settings"]["port"] == 15432
    assert graph == original


def test_rewrites_only_udp_over_tcp_receiving_listener() -> None:
    graph = _datagram_client("udp-over-tcp")
    updated = set_transferable_client_listener(graph, "::1", 15353)

    assert updated["nodes"][0]["settings"] == {"address": "::1", "port": 15353}
    assert updated["nodes"][1]["settings"] == {}
    assert updated["nodes"][1]["name"] == graph["nodes"][1]["name"]
    assert updated["nodes"][2] == graph["nodes"][2]
    assert graph["nodes"][0]["settings"]["port"] == 5353

    with pytest.raises(TunnelBundleError, match="loopback-only"):
        set_transferable_client_listener(graph, "0.0.0.0", 15353)


def test_keeps_existing_generated_tcp_preset_supported() -> None:
    legacy = {
        "name": "legacy-client",
        "config-version": 1,
        "nodes": [
            _node("entry", "TcpListener", {"address": "127.0.0.1", "port": 1080}, "server"),
            _node("server", "TcpConnector", {"address": "203.0.113.20", "port": 24559}),
        ],
    }

    assert validate_transferable_client_endpoint_config(legacy)["template"] == "tcp-forward"
    updated = set_transferable_client_listener(legacy, "::1", 1081)
    assert updated["nodes"][0]["settings"] == {"address": "::1", "port": 1081}
