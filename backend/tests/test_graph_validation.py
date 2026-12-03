from fastapi.testclient import TestClient

from waterwall_manager.graph_validator import validate_config_graph
from waterwall_manager.main import app

client = TestClient(app)


def tcp_forward_config() -> dict:
    return {
        "name": "simple-tcp-forward",
        "config-version": 1,
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 8080},
                "next": "outbound",
            },
            {
                "name": "outbound",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 80},
            },
        ],
    }


def test_complete_tcp_forward_graph_passes() -> None:
    result = validate_config_graph(tcp_forward_config())
    assert result["valid"] is True
    assert result["node_count"] == 2
    assert result["chain_heads"] == ["entry"]
    assert result["schema_nodes_checked"] == 2
    assert result["runtime_validation_required"] is True


def test_graph_includes_source_pinned_connection_compatibility_report() -> None:
    result = validate_config_graph(tcp_forward_config())

    assert result["valid"] is True
    assert result["connections_checked"] == 1
    assert result["connection_checks"][0]["status"] == "compatible"
    assert result["connection_checks"][0]["from_type"] == "TcpListener"
    assert result["connection_checks"][0]["to_type"] == "TcpConnector"


def test_graph_rejects_l4_stream_to_l3_packet_edge_with_bridge_guidance() -> None:
    config = tcp_forward_config()
    config["nodes"][1]["type"] = "TunDevice"
    config["nodes"][1]["settings"] = {}

    result = validate_config_graph(config)

    assert result["valid"] is False
    check = next(item for item in result["connection_checks"] if item["from_type"] == "TcpListener")
    assert check["status"] == "incompatible"
    assert check["recommended_bridges"] == ["StreamToPackets"]
    assert any("StreamToPackets" in item["message"] for item in result["errors"])




def test_graph_reports_missing_next_target() -> None:
    config = tcp_forward_config()
    config["nodes"][0]["next"] = "missing-node"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[0].next" and "does not exist" in item["message"]
        for item in result["errors"]
    )


def test_graph_rejects_duplicate_node_names() -> None:
    config = tcp_forward_config()
    config["nodes"][1]["name"] = "entry"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(item["path"] == "nodes[1].name" for item in result["errors"])


def test_graph_rejects_cycles() -> None:
    config = tcp_forward_config()
    config["nodes"][1]["next"] = "entry"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any("Circular chain" in item["message"] for item in result["errors"])


def test_graph_rejects_unconnected_middle_node() -> None:
    config = tcp_forward_config()
    config["nodes"].append(
        {
            "name": "orphan-encryption",
            "type": "EncryptionClient",
            "settings": {"password": "short-shared-secret"},
            "next": "outbound",
        }
    )

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[2]" and "not connected" in item["message"]
        for item in result["errors"]
    )


def test_router_branch_target_is_checked() -> None:
    config = {
        "name": "router-config",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 8080},
                "next": "router",
            },
            {
                "name": "router",
                "type": "Router",
                "settings": {
                    "rules": [{"destination-port": 22, "target": "ssh-branch"}]
                },
                "next": "default-branch",
            },
            {
                "name": "default-branch",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 80},
            },
        ],
    }
    result = validate_config_graph(config)
    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[1].settings.rules[0].target"
        and "ssh-branch" in item["message"]
        for item in result["errors"]
    )


def test_graph_rejects_a_config_without_a_known_chain_head() -> None:
    config = {
        "name": "headless",
        "nodes": [
            {
                "name": "encrypt",
                "type": "EncryptionClient",
                "settings": {"password": "shared-secret"},
                "next": "outbound",
            },
            {
                "name": "outbound",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 80},
            },
        ],
    }
    result = validate_config_graph(config)
    assert result["valid"] is False
    assert any("chain head" in item["message"] for item in result["errors"])


def test_custom_node_types_are_preserved_with_topology_warning() -> None:
    config = {
        "name": "custom-config",
        "nodes": [
            {
                "name": "custom-entry",
                "type": "CustomListener",
                "settings": {},
                "next": "outbound",
            },
            {
                "name": "outbound",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 80},
            },
        ],
    }
    result = validate_config_graph(config)
    assert result["valid"] is True
    assert any("cannot be schema-checked" in item["message"] for item in result["warnings"])
    assert any("head/terminal checks are skipped" in item["message"] for item in result["warnings"])
    assert result["connection_checks"][0]["status"] == "unknown"


def test_graph_handles_non_string_node_type_without_crashing() -> None:
    result = validate_config_graph(
        {
            "name": "bad-type",
            "nodes": [
                {"name": "bad", "type": ["not", "a", "type"], "settings": {}}
            ],
        }
    )
    assert result["valid"] is False
    assert any(item["path"] == "nodes[0].type" for item in result["errors"])


def test_graph_validation_http_endpoint() -> None:
    response = client.post("/api/validate/config", json=tcp_forward_config())
    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["chain_heads"] == ["entry"]



def test_graph_requires_config_file_name() -> None:
    config = tcp_forward_config()
    config.pop("name")
    result = validate_config_graph(config)
    assert result["valid"] is False
    assert any(item["path"] == "name" for item in result["errors"])


def test_router_requires_default_next_even_with_branch_targets() -> None:
    config = {
        "name": "router-without-default",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 8080},
                "next": "router",
            },
            {
                "name": "router",
                "type": "Router",
                "settings": {"rules": [{"destination-port": 22, "target": "ssh"}]},
            },
            {
                "name": "ssh",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 22},
            },
        ],
    }
    result = validate_config_graph(config)
    assert result["valid"] is False
    assert any(item["path"] == "nodes[1].next" for item in result["errors"])


def test_legacy_udp_stateless_socket_is_recognized_as_a_chain_head() -> None:
    config = {
        "name": "legacy-udp",
        "nodes": [
            {
                "name": "udp-entry",
                "type": "UdpStatelessSocket",
                "settings": {},
                "next": "outbound",
            },
            {
                "name": "outbound",
                "type": "UdpConnector",
                "settings": {"address": "192.0.2.10", "port": 53},
            },
        ],
    }
    result = validate_config_graph(config)
    assert result["chain_heads"] == ["udp-entry"]
    assert result["valid"] is False
    assert not any("No extracted field schema is available for UdpStatelessSocket" in item["message"] for item in result["warnings"])


def packet_split_stream_config() -> dict:
    return {
        "name": "packet-split-stream-config",
        "nodes": [
            {
                "name": "packet-source",
                "type": "RawSocket",
                "settings": {},
                "next": "splitter",
            },
            {
                "name": "splitter",
                "type": "PacketSplitStream",
                "settings": {"up": "upload-entry", "down": "return-entry"},
            },
            {"name": "upload-entry", "type": "CustomPacketBranch", "settings": {}},
            {"name": "return-entry", "type": "CustomPacketBranch", "settings": {}},
        ],
    }


def test_packet_split_stream_named_branches_form_graph_edges() -> None:
    result = validate_config_graph(packet_split_stream_config())

    assert result["valid"] is True
    assert result["chain_heads"] == ["packet-source"]
    assert result["node_count"] == 4
    assert any("cannot be schema-checked" in item["message"] for item in result["warnings"])


def test_packet_split_stream_graph_reports_missing_branch_target() -> None:
    config = packet_split_stream_config()
    config["nodes"][1]["settings"]["up"] = "missing-upload-entry"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[1].settings.up" and "does not exist" in item["message"]
        for item in result["errors"]
    )


def test_packet_split_stream_graph_rejects_branch_with_another_predecessor() -> None:
    config = packet_split_stream_config()
    config["nodes"][3]["next"] = "upload-entry"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[1].settings.up"
        and "another previous tunnel" in item["message"]
        for item in result["errors"]
    )


def test_packet_split_stream_named_branch_cycle_is_detected() -> None:
    config = packet_split_stream_config()
    config["nodes"][2]["next"] = "splitter"

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any("Circular chain" in item["message"] for item in result["errors"])

