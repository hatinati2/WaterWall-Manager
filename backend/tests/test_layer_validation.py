from __future__ import annotations

import json
from pathlib import Path

from waterwall_manager.layer_validator import (
    analyze_node_connection,
    analyze_node_transition,
    analyze_registered_side_relation,
    connection_contract_summary,
)

ROOT = Path(__file__).resolve().parents[2]


def node(name: str, node_type: str, settings: dict | None = None) -> dict:
    value = {"name": name, "type": node_type}
    if settings is not None:
        value["settings"] = settings
    return value


def test_registry_covers_all_documented_catalog_entries_and_is_pinned() -> None:
    catalog = json.loads((ROOT / "catalog" / "waterwall-nodes.json").read_text())
    registry = json.loads((ROOT / "catalog" / "node-layer-contracts.json").read_text())

    assert len(registry["contracts"]) == 96
    assert set(registry["contracts"]) == {item["type"] for item in catalog["nodes"]}
    assert registry["source"]["commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"
    assert all(item.get("source_path") for item in registry["contracts"].values())


def test_tcp_stream_edge_is_compatible() -> None:
    result = analyze_node_connection(node("in", "TcpListener"), node("out", "TcpConnector"))

    assert result["status"] == "compatible"
    assert result["from_output"] == "L4 connection (stream)"
    assert result["to_input"] == "L4 connection (stream)"


def test_stream_to_packet_edge_recommends_stream_to_packets() -> None:
    result = analyze_node_connection(node("tcp-in", "TcpListener"), node("tun", "TunDevice"))

    assert result["status"] == "incompatible"
    assert any("StreamToPackets" in item for item in result["recommended_bridges"])
    assert any("ConnectionToPackets" in item for item in result["recommended_bridges"])
    assert "outputs L4 connection (stream)" in result["message"]


def test_packet_to_stream_edge_recommends_packet_bridges() -> None:
    result = analyze_node_connection(node("tun", "TunDevice"), node("tcp-out", "TcpConnector"))

    assert result["status"] == "incompatible"
    assert "PacketsToConnection" in result["recommended_bridges"]
    assert any("PacketsToStream" in item for item in result["recommended_bridges"])


def test_packet_to_udp_edge_recommends_datagram_protocol_setting() -> None:
    result = analyze_node_connection(node("tun", "TunDevice"), node("udp-out", "UdpConnector"))

    assert result["status"] == "incompatible"
    assert 'settings.protocol to "udp"' in " ".join(result["recommended_bridges"])


def test_datagram_to_stream_edge_recommends_transport_adapters() -> None:
    result = analyze_node_connection(node("udp-in", "UdpListener"), node("tcp-out", "TcpConnector"))

    assert result["status"] == "incompatible"
    assert "KcpServer" in result["recommended_bridges"]
    assert "UdpOverTcpClient" in result["recommended_bridges"]


def test_stream_to_datagram_edge_recommends_inverse_transport_adapters() -> None:
    result = analyze_node_connection(node("tcp-in", "TcpListener"), node("udp-out", "UdpConnector"))

    assert result["status"] == "incompatible"
    assert "KcpClient" in result["recommended_bridges"]
    assert "UdpOverTcpServer" in result["recommended_bridges"]


def test_packets_to_stream_protocol_setting_changes_its_next_type() -> None:
    tcp = analyze_node_connection(
        node("packet-bridge", "PacketsToStream", {"protocol": "tcp"}),
        node("tcp-out", "TcpConnector"),
    )
    udp = analyze_node_connection(
        node("packet-bridge", "PacketsToStream", {"protocol": "udp"}),
        node("udp-out", "UdpConnector"),
    )
    wrong = analyze_node_connection(
        node("packet-bridge", "PacketsToStream", {"protocol": "tcp"}),
        node("udp-out", "UdpConnector"),
    )

    assert tcp["status"] == "compatible"
    assert udp["status"] == "compatible"
    assert wrong["status"] == "incompatible"
    assert "stream" in wrong["message"] and "datagram" in wrong["message"]


def test_wireguard_connection_mode_exposes_l4_after_internal_packets_to_connection() -> None:
    packet_mode = analyze_node_connection(
        node("wireguard", "WireGuardServer", {"mode": "packet"}),
        node("connector", "TcpUdpConnector"),
    )
    connection_mode = analyze_node_connection(
        node("wireguard", "WireGuardServer", {"mode": "connection"}),
        node("connector", "TcpUdpConnector"),
    )

    assert packet_mode["status"] == "incompatible"
    assert connection_mode["status"] == "compatible"


def test_user_controller_fixed_payload_mode_changes_both_sides() -> None:
    udp_before = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("user-policy", "UserController", {"payload-mode": "datagram"}),
    )
    udp_after = analyze_node_connection(
        node("user-policy", "UserController", {"payload-mode": "datagram"}),
        node("udp-out", "UdpConnector"),
    )
    stream_after = analyze_node_connection(
        node("user-policy", "UserController", {"payload-mode": "stream"}),
        node("udp-out", "UdpConnector"),
    )

    assert udp_before["status"] == "compatible"
    assert udp_after["status"] == "compatible"
    assert stream_after["status"] == "incompatible"


def test_layer_four_unqualified_accepts_either_transport_kind() -> None:
    stream = analyze_node_connection(node("vless-server", "VlessServer"), node("generic", "Socks5Client"))
    datagram = analyze_node_connection(node("udp-in", "UdpListener"), node("generic", "Socks5Client"))

    assert stream["status"] == "compatible"
    assert datagram["status"] == "compatible"


def test_unknown_custom_node_is_warning_not_a_false_error() -> None:
    result = analyze_node_connection(node("custom", "ThirdPartyTunnel"), node("tcp-out", "TcpConnector"))

    assert result["status"] == "unknown"
    assert "no source-pinned WaterWall metadata" in result["message"]


def test_profile_hints_are_not_mistaken_for_runtime_nodes() -> None:
    result = analyze_node_connection(node("hint", "HintPacketIN"), node("tun", "TunDevice"))

    assert result["status"] == "unknown"
    assert "profile placeholder" in result["message"]
    assert "concrete input node" in result["message"]


def test_control_is_a_semantic_role_not_a_separate_layer() -> None:
    control = connection_contract_summary("AuthenticationClient")
    assert control is not None
    assert control["semantic_role"] == "control"
    assert control["layer_group"] == "kNodeLayer4"
    assert control["next"] == "kNodeLayer4Stream"


def test_same_as_layer_constraints_are_checked_across_transparent_nodes() -> None:
    result = analyze_node_transition(
        node("packet-input", "TunDevice"),
        node("limit", "SpeedLimit"),
        node("stream-output", "TcpConnector"),
    )

    assert result is not None
    assert result["status"] == "incompatible"
    assert result["through_type"] == "SpeedLimit"
    assert "same layer" in result["message"]
    assert any("PacketsToStream" in item for item in result["recommended_bridges"])


def test_registered_same_side_relation_rejects_l3_to_l4_pairing() -> None:
    result = analyze_registered_side_relation(
        node("bridge-left", "Bridge"),
        "prev",
        node("bridge-right", "Bridge"),
        "prev",
        left_neighbor=node("packet-input", "TunDevice"),
        right_neighbor=node("stream-input", "TcpListener"),
        reason="paired Bridge input",
    )

    assert result["status"] == "incompatible"
    assert result["kind"] == "registered-layer-relation"
    assert "same L3/L4 layer" in result["message"]


def test_registered_same_side_relation_accepts_two_packet_sides() -> None:
    result = analyze_registered_side_relation(
        node("bridge-left", "Bridge"),
        "prev",
        node("bridge-right", "Bridge"),
        "prev",
        left_neighbor=node("packet-input-left", "TunDevice"),
        right_neighbor=node("packet-input-right", "TunDevice"),
        reason="paired Bridge input",
    )

    assert result["status"] == "compatible"


def test_same_as_constraint_accepts_matching_layers() -> None:
    result = analyze_node_transition(
        node("left", "TcpListener"),
        node("limit", "SpeedLimit"),
        node("right", "TcpConnector"),
    )

    assert result is not None
    assert result["status"] == "compatible"
