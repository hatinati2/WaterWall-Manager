import json
from pathlib import Path

import pytest

from waterwall_manager.graph_validator import validate_config_graph
from waterwall_manager.node_schema_service import validate_node_config
from waterwall_manager.pair_validator import validate_config_pair

EXAMPLES_DIR = Path(__file__).resolve().parent / "fixtures" / "waterwall_examples"

OFFICIAL_EXAMPLES = (
    "local-socks5",
    "local-http-proxy",
    "wireguard-client",
    "wireguard-packet-server",
    "wireguard-connection-server",
    "wireguard-tcp-relay",
    "quic-datagram-client",
    "quic-datagram-server",
    "quic-stream-client",
    "quic-stream-server",
)


def _load_example(name: str) -> dict:
    path = EXAMPLES_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("example_name", OFFICIAL_EXAMPLES)
def test_pinned_official_waterwall_examples_pass_node_schema_and_graph_validation(
    example_name: str,
) -> None:
    config = _load_example(example_name)

    result = validate_config_graph(config)

    assert result["valid"] is True, (example_name, result["errors"], result["warnings"])
    assert result["errors"] == []
    assert result["schema_nodes_checked"] == result["node_count"]
    assert result["runtime_validation_required"] is True


def test_guided_quic_over_udp_pair_accepts_public_server_listener() -> None:
    client = _load_example("quic-datagram-client")
    server = _load_example("quic-datagram-server")

    client["nodes"][1]["settings"].update(
        {"sni": "edge.example.test", "verify": True, "ca-file": "server.crt", "protocol": "h3"}
    )
    client["nodes"][2]["settings"].update({"address": "edge.example.test", "port": 4433})
    server["nodes"][0]["settings"].update({"address": "0.0.0.0", "port": 4433})
    server["nodes"][1]["settings"].update(
        {"cert-file": "server.crt", "key-file": "server.key", "protocol": "h3"}
    )
    server["nodes"][2]["settings"].update({"address": "127.0.0.1", "port": 9000})

    result = validate_config_pair(
        {
            "client_config": client,
            "server_config": server,
            "pairs": [{"client_node": "quic", "server_node": "quic"}],
        }
    )

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["client_graph"]["valid"] is True
    assert result["server_graph"]["valid"] is True
    assert server["nodes"][0]["settings"]["address"] == "0.0.0.0"
    assert any(
        "shared QUIC ALPN protocol matches (h3)" in check
        for check in result["pair_checks"][0]["checks"]
    )


def test_official_wireguard_packet_example_passes_static_peer_pair_validation() -> None:
    result = validate_config_pair(
        {
            "client_config": _load_example("wireguard-client"),
            "server_config": _load_example("wireguard-packet-server"),
            "pairs": [{"client_node": "vpn", "server_node": "vpn"}],
        }
    )

    assert result["valid"] is True, (result["errors"], result["warnings"])
    checks = result["pair_checks"][0]["checks"]
    assert any("public key derived from WireGuardServer privatekey" in check for check in checks)
    assert any("exactly one static server peer" in check for check in checks)


@pytest.mark.parametrize("transport", ("datagram", "stream"))
def test_official_quic_examples_pass_shared_alpn_pair_validation(transport: str) -> None:
    result = validate_config_pair(
        {
            "client_config": _load_example(f"quic-{transport}-client"),
            "server_config": _load_example(f"quic-{transport}-server"),
            "pairs": [
                {"client_node": "quic", "server_node": "quic"},
                *(
                    [
                        {
                            "client_node": "udp-over-tcp",
                            "server_node": "udp-over-tcp",
                        }
                    ]
                    if transport == "stream"
                    else []
                ),
            ],
        }
    )

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert any(
        "shared QUIC ALPN protocol matches (h3)" in check
        for check in result["pair_checks"][0]["checks"]
    )


@pytest.mark.parametrize(
    ("node_type", "settings"),
    (
        ("TunDevice", {"device-name": "ww-test", "device-ip": "10.0.0.1/24"}),
        ("RawSocket", {}),
    ),
)
def test_packet_edge_schemas_allow_terminal_use_without_next(
    node_type: str,
    settings: dict,
) -> None:
    result = validate_node_config(
        node_type,
        {"name": "packet-edge", "type": node_type, "settings": settings},
    )

    assert result["valid"] is True, result["errors"]
    graph = validate_config_graph(
        {
            "name": f"{node_type.lower()}-terminal",
            "nodes": [{"name": "packet-edge", "type": node_type, "settings": settings}],
        }
    )
    assert graph["valid"] is True, (graph["errors"], graph["warnings"])
