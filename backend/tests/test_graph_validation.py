from fastapi.testclient import TestClient

import waterwall_manager.graph_validator as graph_validator_module
from waterwall_manager.graph_validator import validate_config_graph
from waterwall_manager.layer_validator import LayerContractError
from waterwall_manager.main import app
from waterwall_manager.node_schema_service import NodeSchemaError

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


def test_half_duplex_client_named_upload_download_paths_are_checked() -> None:
    config = {
        "name": "half-duplex-named-paths",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18081},
                "next": "half-duplex",
            },
            {
                "name": "half-duplex",
                "type": "HalfDuplexClient",
                "settings": {"upload": "upload", "download": "download"},
            },
            {
                "name": "upload",
                "type": "TcpConnector",
                "settings": {"address": "upload.example", "port": 443},
            },
            {
                "name": "download",
                "type": "TcpConnector",
                "settings": {"address": "download.example", "port": 443},
            },
        ],
    }

    result = validate_config_graph(config)

    assert result["valid"] is True
    assert result["connections_checked"] >= 3
    assert {item["to_node"] for item in result["connection_checks"] if item["status"] == "compatible"} >= {
        "upload",
        "download",
    }


def test_bridge_pair_compares_the_resolved_layer_of_both_input_edges() -> None:
    config = {
        "name": "bridge-pair-layer-mismatch",
        "nodes": [
            {
                "name": "packet-input",
                "type": "TunDevice",
                "settings": {},
                "next": "bridge-packet",
            },
            {
                "name": "bridge-packet",
                "type": "Bridge",
                "settings": {"pair": "bridge-stream"},
                "next": "packet-sink",
            },
            {
                "name": "packet-sink",
                "type": "BlackHole",
                "settings": {"mode": "passive"},
            },
            {
                "name": "stream-input",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18083},
                "next": "bridge-stream",
            },
            {
                "name": "bridge-stream",
                "type": "Bridge",
                "settings": {"pair": "bridge-packet"},
                "next": "stream-sink",
            },
            {
                "name": "stream-sink",
                "type": "BlackHole",
                "settings": {"mode": "passive"},
            },
        ],
    }

    result = validate_config_graph(config)

    relation = next(
        item for item in result["connection_checks"]
        if item.get("kind") == "registered-layer-relation"
        and item.get("reason") == "paired Bridge input"
    )
    assert relation["status"] == "incompatible"
    assert "packet-input → bridge-packet" in relation["message"]
    assert "stream-input → bridge-stream" in relation["message"]


def test_tls_server_fallback_is_checked_as_a_separate_registered_branch() -> None:
    config = {
        "name": "tls-fallback-layer-mismatch",
        "nodes": [
            {
                "name": "listener",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18084},
                "next": "tls",
            },
            {
                "name": "tls",
                "type": "TlsServer",
                "settings": {
                    "cert-file": "/tmp/server.crt",
                    "key-file": "/tmp/server.key",
                    "fallback-node-name": "packet-fallback",
                },
                "next": "protected",
            },
            {
                "name": "protected",
                "type": "BlackHole",
                "settings": {"mode": "passive"},
            },
            {
                "name": "packet-fallback",
                "type": "TunDevice",
                "settings": {},
            },
        ],
    }

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item.get("kind") == "registered-layer-relation"
        and item["status"] == "incompatible"
        and item["reason"] == "TlsServer fallback branch"
        and item["from_type"] == "TlsServer"
        for item in result["connection_checks"]
    )


def test_half_duplex_server_secondary_skips_next_and_reports_internal_relation_unknown() -> None:
    config = {
        "name": "half-duplex-server-secondary",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18082},
                "next": "secondary",
            },
            {
                "name": "secondary",
                "type": "HalfDuplexServer",
                "settings": {"pair": "primary"},
            },
            {
                "name": "primary",
                "type": "HalfDuplexServer",
                "settings": {},
                "next": "service",
            },
            {
                "name": "service",
                "type": "TcpConnector",
                "settings": {"address": "service.example", "port": 443},
            },
        ],
    }

    result = validate_config_graph(config)

    assert not any(
        item["path"] == "nodes[1].next" and "must continue" in item["message"]
        for item in result["errors"]
    )
    assert any(
        "internal owner tunnel" in item["message"]
        for item in result["warnings"]
    )


def reverse_client_config() -> dict:
    return {
        "name": "guided-reverse-client",
        "config-version": 1,
        "nodes": [
            {
                "name": "bridge-local",
                "type": "Bridge",
                "settings": {"pair": "bridge-reverse"},
                "next": "local-service",
            },
            {
                "name": "local-service",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 3000, "nodelay": True},
            },
            {
                "name": "bridge-reverse",
                "type": "Bridge",
                "settings": {"pair": "bridge-local"},
                "next": "reverse-client",
            },
            {
                "name": "reverse-client",
                "type": "ReverseClient",
                "settings": {"reverse-secret-length": 640, "reverse-secret": "test-reverse-secret"},
                "next": "peer-carrier",
            },
            {
                "name": "peer-carrier",
                "type": "TcpConnector",
                "settings": {"address": "gateway.example.net", "port": 9443, "nodelay": True},
            },
        ],
    }


def reverse_server_config() -> dict:
    return {
        "name": "guided-reverse-server",
        "config-version": 1,
        "nodes": [
            {
                "name": "users-inbound",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True},
                "next": "bridge-users",
            },
            {
                "name": "bridge-users",
                "type": "Bridge",
                "settings": {"pair": "bridge-reverse"},
            },
            {
                "name": "bridge-reverse",
                "type": "Bridge",
                "settings": {"pair": "bridge-users"},
            },
            {
                "name": "reverse-server",
                "type": "ReverseServer",
                "settings": {
                    "activation-min-size": 64,
                    "activation-max-size": 1024,
                    "reverse-secret-length": 640,
                    "reverse-secret": "test-reverse-secret",
                },
                "next": "bridge-reverse",
            },
            {
                "name": "reverse-peer-inbound",
                "type": "TcpListener",
                "settings": {
                    "address": "0.0.0.0",
                    "port": 9443,
                    "nodelay": True,
                    "whitelist": ["198.51.100.20/32"],
                },
                "next": "reverse-server",
            },
        ],
    }


def test_guided_reverse_client_and_server_graphs_match_official_bridge_topology() -> None:
    client_result = validate_config_graph(reverse_client_config())
    server_result = validate_config_graph(reverse_server_config())

    assert client_result["valid"] is True, client_result["errors"]
    assert server_result["valid"] is True, server_result["errors"]
    assert client_result["chain_heads"] == ["bridge-local", "bridge-reverse"]
    assert server_result["chain_heads"] == ["users-inbound", "reverse-server", "reverse-peer-inbound"] or set(server_result["chain_heads"]) == {"users-inbound", "reverse-server", "reverse-peer-inbound"}


def test_reverse_client_requires_a_directly_preceding_bridge() -> None:
    config = reverse_client_config()
    config["nodes"][2]["next"] = "processing-node"
    config["nodes"].insert(
        3,
        {
            "name": "processing-node",
            "type": "TcpConnector",
            "settings": {"address": "127.0.0.1", "port": 3001},
            "next": "reverse-client",
        },
    )
    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any("immediately preceding Bridge" in item["message"] for item in result["errors"])


def test_reverse_server_requires_a_directly_following_bridge() -> None:
    config = reverse_server_config()
    config["nodes"][3]["next"] = "not-a-bridge"
    config["nodes"].append(
        {
            "name": "not-a-bridge",
            "type": "TcpConnector",
            "settings": {"address": "127.0.0.1", "port": 3000},
        }
    )
    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any("ReverseServer.next must point directly to a Bridge" in item["message"] for item in result["errors"])


def test_graph_validation_does_not_expose_node_schema_exception_details(monkeypatch) -> None:
    def fail_schema(*_args, **_kwargs):
        raise NodeSchemaError("internal schema path /srv/manager/private.schema.json")

    monkeypatch.setattr(graph_validator_module, "validate_node_config", fail_schema)
    result = validate_config_graph(tcp_forward_config())

    rendered = repr(result)
    assert "private.schema.json" not in rendered
    assert "internal schema path" not in rendered
    assert any(
        item["message"] == "Reference schema validation failed; check the pinned schema catalogue."
        for item in result["errors"]
    )


def test_graph_validation_does_not_expose_layer_exception_details(monkeypatch) -> None:
    def fail_contract(*_args, **_kwargs):
        raise LayerContractError("internal layer registry path /srv/manager/private.json")

    monkeypatch.setattr(graph_validator_module, "analyze_node_connection", fail_contract)
    result = validate_config_graph(tcp_forward_config())

    rendered = repr(result)
    assert "private.json" not in rendered
    assert "internal layer registry path" not in rendered
    assert any(
        item["message"]
        == "Layer compatibility was not checked because the pinned contract registry is unavailable."
        for item in result["warnings"]
    )


def test_sniff_router_route_target_is_checked_as_a_graph_edge() -> None:
    config = {
        "name": "sniff-router-config",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 8080},
                "next": "sniff",
            },
            {
                "name": "sniff",
                "type": "SniffRouter",
                "settings": {
                    "routes": [{"domains": ["example.com"], "next": "missing-route-target"}]
                },
                "next": "fallback",
            },
            {
                "name": "fallback",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 443},
            },
        ],
    }

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[1].settings.routes[0].next"
        and "missing-route-target" in item["message"]
        for item in result["errors"]
    )


def test_sniff_router_target_alias_is_checked_when_next_is_absent() -> None:
    config = {
        "name": "sniff-router-alias-config",
        "nodes": [
            {
                "name": "entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 8080},
                "next": "sniff",
            },
            {
                "name": "sniff",
                "type": "SniffRouter",
                "settings": {
                    "routes": [{"domain": "example.com", "target": "missing-alias-target"}]
                },
                "next": "fallback",
            },
            {
                "name": "fallback",
                "type": "TcpConnector",
                "settings": {"address": "example.com", "port": 443},
            },
        ],
    }

    result = validate_config_graph(config)

    assert result["valid"] is False
    assert any(
        item["path"] == "nodes[1].settings.routes[0].target"
        and "missing-alias-target" in item["message"]
        for item in result["errors"]
    )
