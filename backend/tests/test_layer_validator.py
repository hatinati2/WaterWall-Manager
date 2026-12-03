from __future__ import annotations

import json
from pathlib import Path

from waterwall_manager.layer_validator import (
    analyze_node_connection,
    analyze_node_transition,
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
    assert result["recommended_bridges"] == ["StreamToPackets"]
    assert "outputs L4 connection (stream)" in result["message"]


def test_packet_to_stream_edge_recommends_packet_bridges() -> None:
    result = analyze_node_connection(node("tun", "TunDevice"), node("tcp-out", "TcpConnector"))

    assert result["status"] == "incompatible"
    assert "PacketsToConnection" in result["recommended_bridges"], result
    assert any("PacketsToStream" in item for item in result["recommended_bridges"])


def test_packet_to_udp_edge_recommends_datagram_protocol_setting() -> None:
    result = analyze_node_connection(node("tun", "TunDevice"), node("udp-out", "UdpConnector"))

    assert result["status"] == "incompatible"
    assert 'settings.protocol to "udp"' in " ".join(result["recommended_bridges"])


def test_datagram_to_stream_edge_recommends_transport_adapters() -> None:
    result = analyze_node_connection(node("datagram-out", "KcpClient"), node("tcp-out", "TcpConnector"))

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


def test_same_as_constraint_accepts_matching_layers() -> None:
    result = analyze_node_transition(
        node("left", "TcpListener"),
        node("limit", "SpeedLimit"),
        node("right", "TcpConnector"),
    )

    assert result is not None
    assert result["status"] == "compatible"


def test_encryption_packet_mode_switches_both_sides_to_layer_three() -> None:
    result = analyze_node_connection(
        node("packet-encryption", "EncryptionClient", {"packet-mode": True}),
        node("tun", "TunDevice"),
    )
    assert result["status"] == "compatible"
    assert result["from_output"] == "L3 packet"


def test_tester_server_normal_mode_is_terminal_but_packet_mode_can_continue() -> None:
    normal = analyze_node_connection(
        node("tester", "TesterServer"),
        node("tcp-out", "TcpConnector"),
    )
    packet = analyze_node_connection(
        node("tester", "TesterServer", {"packet-mode": True}),
        node("tun", "TunDevice"),
    )
    assert normal["status"] == "incompatible"
    assert "cannot have a next node" in normal["message"]
    assert packet["status"] == "compatible"
    assert packet["from_output"] == "L3 packet"


def test_socks5_server_defaults_to_stream_and_udp_setting_widens_output() -> None:
    default = analyze_node_connection(node("socks", "Socks5Server"), node("udp-out", "UdpConnector"))
    dual = analyze_node_connection(
        node("socks", "Socks5Server", {"connect": True, "udp": True}),
        node("udp-out", "UdpConnector"),
    )
    assert default["status"] == "incompatible"
    assert dual["status"] == "compatible"


def test_vless_and_vmess_server_udp_flags_control_output_qualifier() -> None:
    vless_stream = analyze_node_connection(
        node("vless", "VlessServer", {"connect": True, "udp": False}),
        node("udp-out", "UdpConnector"),
    )
    vmess_stream = analyze_node_connection(
        node("vmess", "VmessServer", {"connect": True, "udp": False}),
        node("udp-out", "UdpConnector"),
    )
    vmess_datagram = analyze_node_connection(
        node("vmess", "VmessServer", {"connect": False, "udp": True}),
        node("udp-out", "UdpConnector"),
    )
    assert vless_stream["status"] == "incompatible"
    assert vmess_stream["status"] == "incompatible"
    assert vmess_datagram["status"] == "compatible"


def test_vmess_client_zero_security_is_stream_only_and_auto_is_unknown() -> None:
    stream = analyze_node_connection(
        node("tcp-in", "TcpListener"),
        node("vmess", "VmessClient", {"security": "zero"}),
    )
    datagram = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("vmess", "VmessClient", {"security": "zero"}),
    )
    automatic = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("vmess", "VmessClient", {"security": "auto"}),
    )
    assert stream["status"] == "compatible"
    assert datagram["status"] == "incompatible"
    assert automatic["status"] == "unknown"
    assert "crypto provider" in automatic["message"]


def test_header_client_and_server_protocol_modes_are_dynamic() -> None:
    client_default = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("header-client", "HeaderClient", {"data": "line-mark"}),
    )
    client_protocol = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("header-client", "HeaderClient", {"data": "dest_context->protocol"}),
    )
    server_stream = analyze_node_connection(
        node("header-server", "HeaderServer", {"override": "line-mark"}),
        node("udp-out", "UdpConnector"),
    )
    server_protocol = analyze_node_connection(
        node("header-server", "HeaderServer", {"override": "dest_context->protocol"}),
        node("udp-out", "UdpConnector"),
    )
    assert client_default["status"] == "incompatible"
    assert client_protocol["status"] == "compatible"
    assert server_stream["status"] == "incompatible"
    assert server_protocol["status"] == "compatible"


def test_speedtest_and_obfuscator_settings_select_dynamic_side_kinds() -> None:
    speedtest_tcp = analyze_node_connection(
        node("speedtest", "SpeedTestClient", {"mode": "tcp"}),
        node("udp-out", "UdpConnector"),
    )
    speedtest_udp = analyze_node_connection(
        node("speedtest", "SpeedTestClient", {"mode": "udp"}),
        node("udp-out", "UdpConnector"),
    )
    obfuscator_default = analyze_node_connection(
        node("datagram", "KcpClient"),
        node("obfuscator", "ObfuscatorClient"),
    )
    obfuscator_stream = analyze_node_connection(
        node("datagram", "KcpClient"),
        node("obfuscator", "ObfuscatorClient", {"tls_record_header": True}),
    )
    assert speedtest_tcp["status"] == "incompatible"
    assert speedtest_udp["status"] == "compatible"
    assert obfuscator_default["status"] == "compatible"
    assert obfuscator_stream["status"] == "incompatible"


def test_junk_datagram_generation_only_narrows_when_enabled() -> None:
    enabled = analyze_node_connection(
        node("tcp-in", "TcpListener"),
        node("junk", "JunkDatagramSender"),
    )
    disabled = analyze_node_connection(
        node("tcp-in", "TcpListener"),
        node("junk", "JunkDatagramSender", {"selected-protocols": []}),
    )
    assert enabled["status"] == "incompatible"
    assert disabled["status"] == "compatible"


def test_speedlimit_pause_mode_keeps_the_same_layer_relation() -> None:
    result = analyze_node_transition(
        node("packet-in", "TunDevice"),
        node("limit", "SpeedLimit", {"work-mode": "pause"}),
        node("tcp-out", "TcpConnector"),
    )
    assert result is not None
    assert result["status"] == "incompatible"


def test_malformed_dynamic_json_values_return_unknown_without_crashing() -> None:
    result = analyze_node_connection(
        node("udp-in", "UdpListener"),
        node("header", "HeaderClient", {"data": ["invalid"]}),
    )
    assert result["status"] == "unknown"
    assert "must be an integer port" in result["message"]


def test_catalog_dynamic_contracts_track_source_files() -> None:
    catalog = json.loads((ROOT / "catalog" / "node-layer-contracts.json").read_text())
    dynamic = [item for item in catalog["contracts"].values() if item.get("dynamic")]
    assert len(dynamic) == 19
    assert all(item.get("dynamic_source_paths") for item in dynamic)


def test_udp_listener_to_stream_offers_both_packet_and_datagram_bridge_paths() -> None:
    result = analyze_node_connection(node("udp-in", "UdpListener"), node("tcp-out", "TcpConnector"))
    assert result["status"] == "incompatible"
    assert any("KcpServer" in item for item in result["recommended_bridges"])
    assert "PacketsToConnection" in result["recommended_bridges"]
    assert any('settings.protocol to "tcp"' in item for item in result["recommended_bridges"])


def test_vmess_server_allowed_security_can_remove_datagram_capability() -> None:
    result = analyze_node_connection(
        node(
            "vmess",
            "VmessServer",
            {
                "connect": True,
                "udp": True,
                "allowed-security": ["zero"],
            },
        ),
        node("udp-out", "UdpConnector"),
    )
    assert result["status"] == "incompatible"
    assert "stream" in result["message"]


def test_vmess_server_disabled_connect_still_uses_declared_datagram_side() -> None:
    result = analyze_node_connection(
        node(
            "vmess",
            "VmessServer",
            {
                "connect": False,
                "udp": True,
                "allowed-security": ["zero"],
            },
        ),
        node("udp-out", "UdpConnector"),
    )
    assert result["status"] == "compatible"


def test_wireguard_server_mode_switches_public_next_layer() -> None:
    packet = analyze_node_connection(
        node("wireguard", "WireGuardServer", {"mode": "packet"}),
        node("connector", "TcpUdpConnector"),
    )
    connection = analyze_node_connection(
        node("wireguard", "WireGuardServer", {"mode": "connection"}),
        node("connector", "TcpUdpConnector"),
    )
    assert packet["status"] == "incompatible"
    assert connection["status"] == "compatible"
    assert connection["from_output"] == "L4 connection (stream or datagram)"


def test_junk_datagram_sender_uses_core_min_max_clamp_order() -> None:
    result = analyze_node_connection(
        node(
            "tcp-in",
            "TcpListener",
        ),
        node(
            "junk",
            "JunkDatagramSender",
            {
                "packet-count-perline-min": 2,
                "packet-count-perline-max": 0,
            },
        ),
    )
    assert result["status"] == "incompatible"
