import json
from pathlib import Path

import pytest

from waterwall_manager.graph_validator import validate_config_graph

EXAMPLES_DIR = Path(__file__).resolve().parent / "fixtures" / "waterwall_examples"


def _load(name: str) -> dict:
    return json.loads((EXAMPLES_DIR / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("name", "ingress_type", "router_network", "router_port", "redirect_port"),
    (
        ("guided-packet-gateway-tun-router", "TunDevice", "tcp", 443, 8443),
        ("guided-packet-gateway-rawsocket-router", "RawSocket", "udp", 53, 5353),
    ),
)
def test_guided_packet_gateways_validate_layer3_bridge_router_and_egress_graph(
    name: str,
    ingress_type: str,
    router_network: str,
    router_port: int,
    redirect_port: int,
) -> None:
    config = _load(name)
    result = validate_config_graph(config)

    assert result["valid"] is True, (result["errors"], result["warnings"])
    assert result["errors"] == []
    assert result["schema_nodes_checked"] == result["node_count"]
    assert result["runtime_validation_required"] is True

    nodes = {node["name"]: node for node in config["nodes"]}
    assert nodes["packet-ingress"]["type"] == ingress_type
    assert nodes["packet-ingress"]["next"] == "packet-bridge"
    assert nodes["packet-bridge"]["type"] == "PacketsToConnection"
    assert nodes["packet-bridge"]["next"] == "connection-router"
    assert nodes["connection-router"]["type"] == "Router"
    assert nodes["connection-router"]["next"] == "default-egress"
    assert nodes["connection-router"]["settings"]["rules"] == [
        {
            "network": router_network,
            "destination-port": router_port,
            "target": "matched-egress",
        }
    ]
    assert nodes["default-egress"]["type"] == "TcpUdpConnector"
    assert nodes["default-egress"]["settings"] == {
        "address": "dest_context->address",
        "port": "dest_context->port",
    }
    assert nodes["matched-egress"]["type"] == "TcpUdpConnector"
    assert nodes["matched-egress"]["settings"]["port"] == redirect_port


def test_tun_packet_gateway_does_not_install_native_system_routes() -> None:
    config = _load("guided-packet-gateway-tun-router")
    tun = config["nodes"][0]

    assert tun["type"] == "TunDevice"
    assert tun["settings"]["route-table"] == "off"
    assert tun["settings"]["system-route"] is False
    assert tun["settings"]["fragment-policy"] == "reassemble"
    assert "post-up-script" not in tun["settings"]
    assert "pre-down-script" not in tun["settings"]


def test_rawsocket_packet_gateway_uses_only_supported_source_capture_and_bounded_effects() -> None:
    config = _load("guided-packet-gateway-rawsocket-router")
    raw = config["nodes"][0]
    settings = raw["settings"]

    assert raw["type"] == "RawSocket"
    assert settings["capture-filter-mode"] == "source-ip"
    assert settings["capture-ips"] == ["198.51.100.10/32"]
    assert settings["capture-protocols"] == [6, 17]
    assert settings["skip-sysctl"] is True
    assert settings["kernel-queue-tune"] is False
    assert settings["fragment-policy"] == "reassemble"
    assert "mark" not in settings
    assert "dont-capture-protocols" not in settings
    assert "capture-device-name" in settings
    assert "raw-device-name" in settings
