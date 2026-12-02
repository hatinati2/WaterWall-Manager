import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from waterwall_manager.main import app
from waterwall_manager.node_schema_service import (
    NodeSchemaError,
    get_node_schema,
    list_node_schemas,
    validate_node_config,
)

client = TestClient(app)

SCHEMA_NODE_TYPES = {
    "TcpListener",
    "UdpListener",
    "TcpConnector",
    "UdpConnector",
    "EncryptionClient",
    "EncryptionServer",
    "MuxClient",
    "MuxServer",
    "HeaderClient",
    "HeaderServer",
    "Socks5Client",
    "Socks5Server",
    "VlessClient",
    "VlessServer",
    "VmessClient",
    "VmessServer",
    "TrojanClient",
    "TrojanServer",
    "HttpClient",
    "HttpServer",
    "TlsClient",
    "TlsServer",
    "RealityClient",
    "RealityServer",
    "QuicClient",
    "QuicServer",
    "KcpClient",
    "KcpServer",
    "KeepAliveClient",
    "KeepAliveServer",
    "ConnectionFisherClient",
    "ConnectionFisherServer",
    "BlackHole",
    "UdpOverTcpClient",
    "UdpOverTcpServer",
    "SpeedLimit",
    "Disturber",
    "PacketCounter",
    "PacketSplitStream",
    "IpOverrider",
}


def test_all_extracted_node_schemas_are_valid_json_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    schema_paths = sorted((root / "catalog" / "schemas" / "nodes").glob("*.schema.json"))
    assert {path.name.removesuffix(".schema.json") for path in schema_paths} == SCHEMA_NODE_TYPES
    for path in schema_paths:
        schema = json.loads(path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        assert schema["x-waterwall"]["node_type"] == path.name.removesuffix(".schema.json")
        assert schema["x-waterwall"]["runtime_support"] == "must-probe-installed-build"


def test_schema_catalog_lists_all_reference_extractions() -> None:
    result = list_node_schemas()
    assert result["schema_count"] == 40
    assert result["catalog_node_count"] == 95
    assert result["runtime_probe_required"] is True
    assert {item["type"] for item in result["items"]} == SCHEMA_NODE_TYPES


def test_keepalive_client_schema_accepts_omitted_settings_and_documents_defaults() -> None:
    config = {
        "name": "keepalive-client",
        "type": "KeepAliveClient",
        "next": "transport",
    }

    result = validate_node_config("KeepAliveClient", config)
    schema = get_node_schema("KeepAliveClient")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 156
    settings = schema["properties"]["settings"]["properties"]
    assert settings["ping-interval"]["default"] == 30000
    assert settings["sensitive-mode"]["default"] is False
    assert settings["tolerance-ms"]["default"] == 90000


def test_keepalive_client_schema_enforces_documented_types_and_bounds() -> None:
    config = {
        "name": "keepalive-client",
        "type": "KeepAliveClient",
        "settings": {
            "ping-interval": 0,
            "sensitive-mode": "false",
            "tolerance-ms": 2147483648,
        },
        "next": "transport",
    }

    result = validate_node_config("KeepAliveClient", config)

    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert "settings.ping-interval" in paths
    assert "settings.sensitive-mode" in paths
    assert "settings.tolerance-ms" in paths


def test_keepalive_server_schema_accepts_omitted_or_empty_settings() -> None:
    without_settings = {
        "name": "keepalive-server",
        "type": "KeepAliveServer",
        "next": "service",
    }
    with_empty_settings = {
        **without_settings,
        "settings": {},
    }

    assert validate_node_config("KeepAliveServer", without_settings)["valid"] is True
    assert validate_node_config("KeepAliveServer", with_empty_settings)["valid"] is True
    schema = get_node_schema("KeepAliveServer")
    assert schema["x-waterwall"]["documentation_version"] == 155
    assert schema["properties"]["settings"]["properties"] == {}


def test_connection_fisher_client_schema_accepts_defaults_and_documents_stream_pair() -> None:
    config = {
        "name": "fisher-client",
        "type": "ConnectionFisherClient",
        "next": "tcp-out",
    }

    result = validate_node_config("ConnectionFisherClient", config)
    schema = get_node_schema("ConnectionFisherClient")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 153
    setting = schema["properties"]["settings"]["properties"][
        "simultaneous-tries-perline"
    ]
    assert setting["type"] == "integer"
    assert setting["minimum"] == 1
    assert setting["default"] == 2


def test_connection_fisher_client_schema_rejects_tries_below_one() -> None:
    config = {
        "name": "fisher-client",
        "type": "ConnectionFisherClient",
        "settings": {"simultaneous-tries-perline": 0},
        "next": "tcp-out",
    }

    result = validate_node_config("ConnectionFisherClient", config)

    assert result["valid"] is False
    assert any(
        item["path"] == "settings.simultaneous-tries-perline"
        for item in result["errors"]
    )


def test_connection_fisher_server_schema_accepts_omitted_or_empty_settings() -> None:
    without_settings = {
        "name": "fisher-server",
        "type": "ConnectionFisherServer",
        "next": "service",
    }
    with_empty_settings = {**without_settings, "settings": {}}

    assert validate_node_config("ConnectionFisherServer", without_settings)["valid"] is True
    assert validate_node_config("ConnectionFisherServer", with_empty_settings)["valid"] is True
    schema = get_node_schema("ConnectionFisherServer")
    assert schema["x-waterwall"]["documentation_version"] == 153
    assert schema["properties"]["settings"]["properties"] == {}


def test_blackhole_schema_accepts_all_official_case_insensitive_mode_aliases() -> None:
    passive_aliases = ["passive", "drop", "packet-drop", "silent", "calm", "PASSIVE"]
    active_aliases = [
        "active",
        "close",
        "aggressive",
        "kill",
        "kill-connection",
        "Kill-Connection",
    ]

    for mode in passive_aliases + active_aliases:
        config = {
            "name": "blackhole",
            "type": "BlackHole",
            "settings": {"mode": mode},
        }
        result = validate_node_config("BlackHole", config)
        assert result["valid"] is True, mode
        assert result["schema_status"] == "reference-extracted"
        assert result["documentation_version"] == 154


def test_blackhole_schema_requires_mode_and_rejects_unknown_mode() -> None:
    missing_mode = {
        "name": "blackhole",
        "type": "BlackHole",
        "settings": {},
    }
    invalid_mode = {
        "name": "blackhole",
        "type": "BlackHole",
        "settings": {"mode": "discard-everything"},
    }

    assert validate_node_config("BlackHole", missing_mode)["valid"] is False
    result = validate_node_config("BlackHole", invalid_mode)
    assert result["valid"] is False
    assert any(item["path"] == "settings.mode" for item in result["errors"])


def test_blackhole_schema_rejects_next_because_it_is_a_chain_end_adapter() -> None:
    config = {
        "name": "blackhole",
        "type": "BlackHole",
        "settings": {"mode": "passive"},
        "next": "forbidden-next",
    }

    result = validate_node_config("BlackHole", config)

    assert result["valid"] is False
    assert result["errors"]


def test_speed_limit_schema_accepts_single_rate_and_documents_defaults() -> None:
    config = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {
            "kilo-bytes-per-sec": 1.5,
            "limit-mode": "per-line",
            "work-mode": "pause",
        },
        "next": "outbound",
    }

    result = validate_node_config("SpeedLimit", config)
    schema = get_node_schema("SpeedLimit")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 153
    settings = schema["properties"]["settings"]
    assert settings["properties"]["token-recharge-rate"]["default"] == 10
    assert result["runtime_validation_required"] is True


def test_speed_limit_accepts_all_official_limit_and_work_mode_values() -> None:
    for limit_mode in (
        "per-connection",
        "per-line",
        "all-connections",
        "all-lines",
        "per-worker",
    ):
        for work_mode in ("pause", "drop"):
            config = {
                "name": "speed-limit",
                "type": "SpeedLimit",
                "settings": {
                    "bytes-per-sec": 1000,
                    "limit-mode": limit_mode,
                    "work-mode": work_mode,
                },
                "next": "outbound",
            }
            result = validate_node_config("SpeedLimit", config)
            assert result["valid"] is True, (limit_mode, work_mode)


def test_speed_limit_requires_exactly_one_rate_field() -> None:
    base = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {"limit-mode": "all-lines", "work-mode": "drop"},
        "next": "outbound",
    }
    missing_rate = validate_node_config("SpeedLimit", base)
    multiple_rates = validate_node_config(
        "SpeedLimit",
        {
            **base,
            "settings": {
                **base["settings"],
                "bytes-per-sec": 1000,
                "kilo-bytes-per-sec": 1,
            },
        },
    )

    assert missing_rate["valid"] is False
    assert multiple_rates["valid"] is False


def test_speed_limit_rejects_unknown_or_case_changed_modes() -> None:
    base = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {
            "bytes-per-sec": 1000,
            "limit-mode": "PER-LINE",
            "work-mode": "pause",
        },
        "next": "outbound",
    }
    invalid_limit = validate_node_config("SpeedLimit", base)
    invalid_work = validate_node_config(
        "SpeedLimit",
        {
            **base,
            "settings": {
                "bytes-per-sec": 1000,
                "limit-mode": "per-line",
                "work-mode": "Pause",
            },
        },
    )

    assert invalid_limit["valid"] is False
    assert invalid_work["valid"] is False


def test_speed_limit_requires_positive_token_recharge_interval() -> None:
    config = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {
            "bytes-per-sec": 1000,
            "limit-mode": "per-worker",
            "work-mode": "drop",
            "token-recharge-rate": 0,
        },
        "next": "outbound",
    }

    result = validate_node_config("SpeedLimit", config)

    assert result["valid"] is False
    assert any(item["path"] == "settings.token-recharge-rate" for item in result["errors"])


def test_speed_limit_rejects_rate_bucket_and_refill_overflow() -> None:
    bucket_overflow = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {
            "bytes-per-sec": 20_000_000_000_000_000,
            "limit-mode": "all-lines",
            "work-mode": "pause",
        },
        "next": "outbound",
    }
    refill_overflow = {
        "name": "speed-limit",
        "type": "SpeedLimit",
        "settings": {
            "bytes-per-sec": 2_000_000_000_000_000,
            "limit-mode": "all-lines",
            "work-mode": "pause",
            "token-recharge-rate": 10000,
        },
        "next": "outbound",
    }

    bucket_result = validate_node_config("SpeedLimit", bucket_overflow)
    refill_result = validate_node_config("SpeedLimit", refill_overflow)

    assert bucket_result["valid"] is False
    assert any("bucket capacity" in item["message"] for item in bucket_result["errors"])
    assert refill_result["valid"] is False
    assert any("refill calculation" in item["message"] for item in refill_result["errors"])


def test_disturber_schema_accepts_omitted_settings_and_documents_defaults() -> None:
    config = {
        "name": "disturber",
        "type": "Disturber",
        "next": "outbound",
    }

    result = validate_node_config("Disturber", config)
    schema = get_node_schema("Disturber")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 154
    settings = schema["properties"]["settings"]["properties"]
    assert settings["disturb-upstream"]["default"] is True
    assert settings["disturb-downstream"]["default"] is False
    assert settings["chance_payload_loss"]["default"] == 0
    assert settings["delay_min_ms"]["default"] == 0
    assert settings["delay_max_ms"]["default"] == 0


def test_disturber_schema_accepts_all_official_chance_fields_and_extreme_percentages() -> None:
    chance_fields = (
        "chance_instant_close",
        "chance_middle_close",
        "chance_payload_corruption",
        "chance_payload_loss",
        "chance_payload_duplication",
        "chance_payload_out_of_order",
        "chance_payload_delay",
        "chance_connection_deadhang",
    )
    settings = {
        "disturb-upstream": True,
        "disturb-downstream": False,
        "delay_min_ms": 50,
        "delay_max_ms": 300,
    }
    settings.update({key: 101 for key in chance_fields})
    settings["chance_payload_loss"] = -5

    result = validate_node_config(
        "Disturber",
        {
            "name": "disturber",
            "type": "Disturber",
            "settings": settings,
            "next": "outbound",
        },
    )

    assert result["valid"] is True


def test_disturber_schema_preserves_delay_clamping_inputs() -> None:
    result = validate_node_config(
        "Disturber",
        {
            "name": "disturber",
            "type": "Disturber",
            "settings": {
                "delay_min_ms": -50,
                "delay_max_ms": -100,
            },
            "next": "outbound",
        },
    )

    assert result["valid"] is True


def test_disturber_schema_rejects_non_boolean_direction_flags_and_non_integer_chances() -> None:
    result = validate_node_config(
        "Disturber",
        {
            "name": "disturber",
            "type": "Disturber",
            "settings": {
                "disturb-upstream": "true",
                "chance_payload_loss": 2.5,
            },
            "next": "outbound",
        },
    )

    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert "settings.disturb-upstream" in paths
    assert "settings.chance_payload_loss" in paths


def test_packet_counter_schema_accepts_official_settings_and_documents_runtime_shutdown() -> None:
    config = {
        "name": "packet-counter",
        "type": "PacketCounter",
        "settings": {
            "source-ipv4-range": ["203.0.113.20/24", "203.0.113.20/24"],
            "protocol-number": ["TCP", "UDP", 253],
            "expected-packets-per-ip": 100,
            "report-after-ms": 7000,
            "output-file": "packet-counter-report.txt",
        },
    }

    result = validate_node_config("PacketCounter", config)
    schema = get_node_schema("PacketCounter")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 154
    settings_schema = schema["properties"]["settings"]
    settings = settings_schema["properties"]
    assert settings["expected-packets-per-ip"]["default"] == 1
    assert settings["report-after-ms"]["default"] == 1000
    assert settings["output-file"]["default"] == "packet-counter-report.txt"
    assert any(
        "requests normal WaterWall program shutdown" in item
        for item in settings_schema["x-waterwall-validation"]
    )


def test_packet_counter_schema_accepts_single_ranges_alias_and_standalone_all() -> None:
    configs = [
        {
            "source-ipv4-range": "192.0.2.10/32",
            "protocol-number": "tcp",
        },
        {
            "source-ip4-range": ["198.51.100.0/24"],
            "protocol-number": "ALL",
        },
        {
            "source-ipv4-range": "203.0.113.0/24",
            "protocol-number": 6.0,
        },
        {
            "source-ipv4-range": "203.0.113.0/24",
            "protocol-number": 255,
        },
        {
            "source-ipv4-range": "203.0.113.0/24",
            "protocol-number": ["TCP", "udp", 253],
        },
    ]
    for settings in configs:
        result = validate_node_config(
            "PacketCounter",
            {"name": "counter", "type": "PacketCounter", "settings": settings},
        )
        assert result["valid"] is True, settings


def test_packet_counter_rejects_invalid_ipv4_ranges_and_ipv6() -> None:
    for cidr in ("not-a-cidr", "2001:db8::/32", "", "192.0.2.1"):
        result = validate_node_config(
            "PacketCounter",
            {
                "name": "counter",
                "type": "PacketCounter",
                "settings": {"source-ipv4-range": cidr, "protocol-number": "TCP"},
            },
        )
        assert result["valid"] is False, cidr


def test_packet_counter_rejects_duplicate_protocols_after_alias_normalization() -> None:
    for protocols in (["TCP", 6], ["udp", "UDP"], ["ICMP", 1], ["ALL"]):
        result = validate_node_config(
            "PacketCounter",
            {
                "name": "counter",
                "type": "PacketCounter",
                "settings": {
                    "source-ipv4-range": "192.0.2.0/24",
                    "protocol-number": protocols,
                },
            },
        )
        assert result["valid"] is False, protocols


def test_packet_counter_rejects_empty_arrays_and_invalid_positive_limits() -> None:
    invalid_settings = [
        {"source-ipv4-range": [], "protocol-number": "TCP"},
        {"source-ipv4-range": "192.0.2.0/24", "protocol-number": []},
        {
            "source-ipv4-range": "192.0.2.0/24",
            "protocol-number": "TCP",
            "expected-packets-per-ip": 0,
        },
        {
            "source-ipv4-range": "192.0.2.0/24",
            "protocol-number": "TCP",
            "report-after-ms": 0,
        },
        {
            "source-ipv4-range": "192.0.2.0/24",
            "protocol-number": "TCP",
            "output-file": "",
        },
    ]
    for settings in invalid_settings:
        result = validate_node_config(
            "PacketCounter",
            {"name": "counter", "type": "PacketCounter", "settings": settings},
        )
        assert result["valid"] is False, settings


def test_packet_counter_rejects_expected_total_uint64_overflow() -> None:
    result = validate_node_config(
        "PacketCounter",
        {
            "name": "counter",
            "type": "PacketCounter",
            "settings": {
                "source-ipv4-range": "0.0.0.0/0",
                "protocol-number": "ALL",
                "expected-packets-per-ip": 2147483647,
            },
        },
    )

    assert result["valid"] is False
    assert any("unsigned 64-bit runtime arithmetic" in item["message"] for item in result["errors"])


def test_tcp_listener_accepts_port_and_rejects_reversed_port_range() -> None:
    valid = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {"address": "0.0.0.0", "port": 7589},
        "next": "outbound",
    }
    assert validate_node_config("TcpListener", valid)["valid"] is True

    invalid = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {"address": "0.0.0.0", "port-range": [9000, 8000]},
        "next": "outbound",
    }
    result = validate_node_config("TcpListener", invalid)
    assert result["valid"] is False
    assert any(item["path"] == "settings.port-range" for item in result["errors"])


def test_tcp_connector_accepts_destination_context_tokens() -> None:
    config = {
        "name": "outbound",
        "type": "TcpConnector",
        "settings": {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "nodelay": True,
        },
    }
    assert validate_node_config("TcpConnector", config)["valid"] is True


def test_udp_connector_rejects_invalid_random_port_range() -> None:
    config = {
        "name": "udp-out",
        "type": "UdpConnector",
        "settings": {
            "address": "1.1.1.1",
            "port": "random(9000,8000)",
        },
    }
    result = validate_node_config("UdpConnector", config)
    assert result["valid"] is False
    assert any("random(min,max)" in item["message"] for item in result["errors"])


def test_encryption_schema_enforces_password_utf8_byte_limit() -> None:
    config = {
        "name": "enc-client",
        "type": "EncryptionClient",
        "settings": {"password": "p" * 33, "kdf-iterations": 12000},
        "next": "carrier",
    }
    result = validate_node_config("EncryptionClient", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.password" for item in result["errors"])


def test_encryption_packet_mode_accepts_xchacha20_poly1305() -> None:
    config = {
        "name": "packet-encryption",
        "type": "EncryptionClient",
        "settings": {
            "packet-mode": True,
            "algorithm": "xchacha20-poly1305",
            "password": "packet-secret",
        },
        "next": "packet-carrier",
    }
    result = validate_node_config("EncryptionClient", config)
    assert result["valid"] is True


def test_encryption_packet_mode_rejects_stream_settings() -> None:
    config = {
        "name": "packet-encryption",
        "type": "EncryptionClient",
        "settings": {
            "packet-mode": True,
            "algorithm": "chacha20-poly1305",
            "password": "packet-secret",
            "max-frame-size": 4096,
        },
        "next": "packet-carrier",
    }
    result = validate_node_config("EncryptionClient", config)
    paths = {item["path"] for item in result["errors"]}
    assert "settings.algorithm" in paths
    assert "settings.max-frame-size" in paths


def test_encryption_xchacha_is_rejected_outside_packet_mode() -> None:
    config = {
        "name": "stream-encryption",
        "type": "EncryptionClient",
        "settings": {
            "algorithm": "xchacha20-poly1305",
            "password": "stream-secret",
        },
        "next": "stream-carrier",
    }
    result = validate_node_config("EncryptionClient", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.algorithm" for item in result["errors"])


def test_mux_client_requires_setting_for_selected_mode() -> None:
    config = {
        "name": "mux",
        "type": "MuxClient",
        "settings": {"mode": "counter"},
        "next": "carrier",
    }
    result = validate_node_config("MuxClient", config)
    assert result["valid"] is False
    assert any("connection-capacity" in item["message"] for item in result["errors"])

    config["settings"]["connection-capacity"] = 128
    assert validate_node_config("MuxClient", config)["valid"] is True


def test_mux_server_checks_idle_and_memory_watermark_relationships() -> None:
    config = {
        "name": "mux-server",
        "type": "MuxServer",
        "settings": {
            "initial-child-idle-timeout-ms": 10000,
            "active-child-idle-timeout-ms": 5000,
            "memory-high-watermark-percent": 80,
            "memory-low-watermark-percent": 85,
        },
        "next": "outbound",
    }
    result = validate_node_config("MuxServer", config)
    assert result["valid"] is False
    paths = {item["path"] for item in result["errors"]}
    assert "settings.active-child-idle-timeout-ms" in paths
    assert "settings.memory-low-watermark-percent" in paths


def test_header_client_requires_frontend_ip_for_proxy_protocol() -> None:
    config = {
        "name": "header",
        "type": "HeaderClient",
        "settings": {"data": "proxy-protocol-v2"},
        "next": "carrier",
    }
    result = validate_node_config("HeaderClient", config)
    assert result["valid"] is False
    assert any("frontend-ipv4" in item["message"] for item in result["errors"])

    config["settings"]["frontend-ipv4"] = "192.0.2.10"
    assert validate_node_config("HeaderClient", config)["valid"] is True


def test_unknown_node_settings_are_preserved_with_warning() -> None:
    config = {
        "name": "entry",
        "type": "TcpListener",
        "settings": {
            "address": "127.0.0.1",
            "port": 8000,
            "future-setting": "preserve-me",
        },
        "next": "outbound",
    }
    result = validate_node_config("TcpListener", config)
    assert result["valid"] is True
    assert any(item["path"] == "settings.future-setting" for item in result["warnings"])


def test_node_schema_and_validation_http_endpoints() -> None:
    listing = client.get("/api/catalog/schemas")
    assert listing.status_code == 200
    assert listing.json()["schema_count"] == 40

    schema = client.get("/api/catalog/schemas/HeaderClient")
    assert schema.status_code == 200
    assert schema.json()["x-waterwall"]["documentation_version"] == 155

    validation = client.post(
        "/api/validate/node/TcpListener",
        json={
            "name": "entry",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 7589},
            "next": "outbound",
        },
    )
    assert validation.status_code == 200
    assert validation.json()["valid"] is True
    assert validation.json()["runtime_validation_required"] is True


def test_unknown_or_unsafe_node_schema_is_rejected() -> None:
    with pytest.raises(NodeSchemaError):
        get_node_schema("../TcpListener")
    assert get_node_schema("UnknownNode") is None


def test_legacy_weighted_destination_alias_preserves_all_documented_options() -> None:
    for node_type in ("TcpConnector", "UdpConnector"):
        schema = get_node_schema(node_type)
        assert schema is not None
        settings = schema["properties"]["settings"]["properties"]
        assert settings["adresses"]["deprecated"] is True
        assert settings["adresses"]["items"]["properties"] == settings["addresses"]["items"]["properties"]



def test_socks5_client_requires_final_target_and_paired_credentials() -> None:
    config = {
        "name": "socks-out",
        "type": "Socks5Client",
        "settings": {
            "address": "dest_context->address",
            "port": "dest_context->port",
            "user": "proxy-user",
        },
        "next": "carrier",
    }
    result = validate_node_config("Socks5Client", config)
    assert result["valid"] is False
    assert any("pass" in item["message"] or "password" in item["message"] for item in result["errors"])

    config["settings"]["pass"] = "proxy-password"
    assert validate_node_config("Socks5Client", config)["valid"] is True


def test_socks5_server_requires_auth_mode_and_udp_reply_address() -> None:
    config = {
        "name": "socks-entry",
        "type": "Socks5Server",
        "settings": {"auth-client-node-name": "auth", "udp": True},
        "next": "outbound",
    }
    result = validate_node_config("Socks5Server", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.ipv4" for item in result["errors"])

    config["settings"]["ipv4"] = "192.0.2.20"
    assert validate_node_config("Socks5Server", config)["valid"] is True


def test_vless_client_checks_uuid_and_target_aliases() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "dest_context->address",
            "port": "dest_context->port",
            "protocol": "dest_context->protocol",
        },
        "next": "carrier",
    }
    assert validate_node_config("VlessClient", config)["valid"] is True
    config["settings"]["uuid"] = "not-a-uuid"
    assert validate_node_config("VlessClient", config)["valid"] is False


def test_vless_server_enforces_local_or_database_authentication() -> None:
    config = {
        "name": "vless-in",
        "type": "VlessServer",
        "settings": {"connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("VlessServer", config)["valid"] is False
    config["settings"]["uuids"] = ["8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3"]
    assert validate_node_config("VlessServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("VlessServer", config)["valid"] is False


def test_trojan_client_accepts_sha224_and_requires_destination() -> None:
    config = {
        "name": "trojan-out",
        "type": "TrojanClient",
        "settings": {
            "sha224": "a" * 56,
            "target-address": "example.com",
            "port": 443,
            "protocol": "tcp",
        },
        "next": "tls",
    }
    assert validate_node_config("TrojanClient", config)["valid"] is True
    config["settings"]["password"] = "raw-password"
    assert validate_node_config("TrojanClient", config)["valid"] is False


def test_trojan_server_enforces_one_authentication_source_and_transport() -> None:
    config = {
        "name": "trojan-in",
        "type": "TrojanServer",
        "settings": {"password": "shared-password", "connect": True, "udp": False},
        "next": "outbound",
    }
    assert validate_node_config("TrojanServer", config)["valid"] is True
    config["settings"]["auth-client-node-name"] = "auth"
    assert validate_node_config("TrojanServer", config)["valid"] is False
    config["settings"].pop("password")
    config["settings"]["connect"] = False
    assert validate_node_config("TrojanServer", config)["valid"] is False


def test_proxy_dns_chain_can_use_the_same_proxy_client_transport() -> None:
    config = {
        "name": "vless-out",
        "type": "VlessClient",
        "settings": {
            "uuid": "8b6a2f6d-2f4d-4c62-9e45-22e0a4b9d1c3",
            "address": "example.com",
            "port": 443,
            "dns-behaviour": {
                "resolve": True,
                "mode": "chain",
                "servers": ["203.0.113.53:53"],
            },
        },
        "next": "carrier",
    }
    result = validate_node_config("VlessClient", config)
    assert result["valid"] is True



def test_http_client_requires_host_and_split_is_http11_only() -> None:
    ordinary = {
        "name": "http-client",
        "type": "HttpClient",
        "settings": {"host": "example.com", "http-version": 2},
        "next": "tls",
    }
    assert validate_node_config("HttpClient", ordinary)["valid"] is True

    config = {
        "name": "http-client",
        "type": "HttpClient",
        "settings": {"host": "example.com", "http-version": 1, "http1-mode": "split"},
        "next": "tls",
    }
    assert validate_node_config("HttpClient", config)["valid"] is True

    config["settings"]["http-version"] = 2
    result = validate_node_config("HttpClient", config)
    assert result["valid"] is False
    assert any(item["path"] == "settings.http-version" for item in result["errors"])


def test_http_client_rejects_split_with_websocket_and_nested_direct_collision() -> None:
    config = {
        "name": "http-client",
        "type": "HttpClient",
        "settings": {
            "host": "example.com",
            "http-version": 1,
            "http1-mode": "split",
            "websocket": True,
            "split": {
                "upload-method": "POST",
                "upload": {"method": "POST"},
            },
        },
        "next": "transport",
    }
    result = validate_node_config("HttpClient", config)
    paths = {item["path"] for item in result["errors"]}
    assert "settings.websocket" in paths
    assert "settings.split.upload" in paths


def test_http_server_requires_non_empty_settings_and_valid_status() -> None:
    empty = {"name": "http-server", "type": "HttpServer", "settings": {}, "next": "service"}
    assert validate_node_config("HttpServer", empty)["valid"] is False

    config = {
        "name": "http-server",
        "type": "HttpServer",
        "settings": {"status": 200, "http-version": "both"},
        "next": "service",
    }
    assert validate_node_config("HttpServer", config)["valid"] is True
    config["settings"]["status"] = 700
    assert validate_node_config("HttpServer", config)["valid"] is False


def test_tls_client_checks_sni_alpn_and_ech_base64() -> None:
    config = {
        "name": "tls-client",
        "type": "TlsClient",
        "settings": {"sni": "example.com", "alpns": ["h2", "http/1.1"], "verify": True},
        "next": "tcp-out",
    }
    assert validate_node_config("TlsClient", config)["valid"] is True
    config["settings"]["alpns"] = ["h2", "h2"]
    assert validate_node_config("TlsClient", config)["valid"] is False
    config["settings"]["alpns"] = ["h2"]
    config["settings"]["ech-config-list"] = "not-base64!"
    assert validate_node_config("TlsClient", config)["valid"] is False


def test_tls_client_validates_fragment_cut_order_and_record_shaping_probability() -> None:
    config = {
        "name": "tls-client",
        "type": "TlsClient",
        "settings": {
            "sni": "example.com",
            "fragment": {
                "mode": "counter",
                "count": 1,
                "cuts": [[300, 10, 50], [200, 20, 50]],
            },
            "tls13-record-shaping": {
                "scope": {"first-application-records": 2},
                "outcomes": [{"probability": 80}, {"probability": 30}],
            },
        },
        "next": "tcp-out",
    }
    result = validate_node_config("TlsClient", config)
    paths = {item["path"] for item in result["errors"]}
    assert "settings.fragment.cuts" in paths
    assert "settings.tls13-record-shaping.outcomes" in paths




def test_vmess_client_schema_accepts_reference_settings_and_case_insensitive_modes() -> None:
    config = {
        "name": "vmess-out",
        "type": "VmessClient",
        "next": "tls",
        "settings": {
            "id": "waterwall",
            "address": "dest_context->address",
            "port": "line->dest_ctx->port",
            "protocol": "UDP-ASSOCIATE",
            "security": "CHACHA20-POLY1305",
            "dns-behaviour": {
                "resolve": True,
                "mode": "chain",
                "servers": ["1.1.1.1:53"],
            },
            "first-payload-timeout-ms": 0,
            "encrypted-counter-policy": "strict",
            "send-termination": False,
            "packet-encoding": "none",
        },
    }

    result = validate_node_config("VmessClient", config)

    assert result["valid"] is True
    assert result["schema_status"] == "reference-extracted"
    assert result["documentation_version"] == 7


def test_vmess_client_schema_accepts_dns_chain_using_following_transport() -> None:
    config = {
        "name": "vmess-out",
        "type": "VmessClient",
        "next": "tls",
        "settings": {
            "uuid": "5783a3e7e37351cd8642c83782b807c5",
            "target-address": "example.com",
            "port": 443,
            "dns-behaviour": {
                "resolve": True,
                "mode": "chain",
                "servers": ["[2001:4860:4860::8888]:53"],
            },
        },
    }

    result = validate_node_config("VmessClient", config)

    assert result["valid"] is True


def test_vmess_client_rejects_duplicate_aliases_and_unknown_settings() -> None:
    config = {
        "name": "vmess-out",
        "type": "VmessClient",
        "next": "tls",
        "settings": {
            "uuid": "waterwall",
            "id": "waterwall",
            "address": "example.com",
            "target": "other.example",
            "port": 443,
            "protocol": "tcp",
            "proto": "udp",
            "unsupported-setting": True,
        },
    }

    result = validate_node_config("VmessClient", config)

    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert "settings" in paths
    assert "settings.uuid" in paths
    assert "settings.target-address" in paths
    assert "settings.protocol" in paths


def test_vmess_client_checks_exact_short_id_byte_length_and_malformed_uuid() -> None:
    def client(identity: str) -> dict:
        return {
            "name": "vmess-out",
            "type": "VmessClient",
            "next": "carrier",
            "settings": {
                "uuid": identity,
                "address": "example.com",
                "port": 443,
            },
        }

    too_long = validate_node_config("VmessClient", client("a" * 31))
    malformed_uuid = validate_node_config("VmessClient", client("g" + "0" * 31))
    too_many_utf8_bytes = validate_node_config("VmessClient", client(("é" * 15) + "a"))

    assert too_long["valid"] is False
    assert malformed_uuid["valid"] is False
    assert too_many_utf8_bytes["valid"] is False
    assert "a" * 31 not in str(too_long)


def test_vmess_client_rejects_zero_security_with_framing_flags_or_udp() -> None:
    base = {
        "name": "vmess-out",
        "type": "VmessClient",
        "next": "carrier",
        "settings": {
            "uuid": "waterwall",
            "address": "example.com",
            "port": 443,
            "security": "zero",
        },
    }
    fixed_tcp_zero = validate_node_config("VmessClient", base)

    masked = {
        **base,
        "settings": {**base["settings"], "chunk-masking": True},
    }
    masked_result = validate_node_config("VmessClient", masked)

    udp = {
        **base,
        "settings": {**base["settings"], "protocol": "udp"},
    }
    udp_result = validate_node_config("VmessClient", udp)

    assert fixed_tcp_zero["valid"] is True
    assert masked_result["valid"] is False
    assert udp_result["valid"] is False


def test_vmess_client_rejects_packetaddr_for_fixed_tcp_and_auth_length_for_none() -> None:
    tcp_packetaddr = {
        "name": "vmess-out",
        "type": "VmessClient",
        "next": "carrier",
        "settings": {
            "id": "waterwall",
            "address": "example.com",
            "port": 443,
            "packet-encoding": "packetaddr",
        },
    }
    none_auth_length = {
        **tcp_packetaddr,
        "settings": {
            **tcp_packetaddr["settings"],
            "packet-encoding": "none",
            "security": "none",
            "authenticated-length": True,
        },
    }

    packet_result = validate_node_config("VmessClient", tcp_packetaddr)
    auth_length_result = validate_node_config("VmessClient", none_auth_length)

    assert packet_result["valid"] is False
    assert auth_length_result["valid"] is False


def test_vmess_server_schema_accepts_local_and_managed_auth_modes() -> None:
    local = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {
            "uuid": "waterwall",
            "uuids": [{"user-id": "another", "username": "demo"}],
            "users": [{"id": "third", "username": "alice"}],
            "connect": True,
            "udp": True,
            "handshake-timeout-ms": 10000,
            "auth-max-pending": 4096,
            "auth-pending-max-bytes": 67108864,
            "auth-cache-max-bytes": 67108864,
            "replay-max-entries": 262144,
            "fallback-intentional-delay-ms": 7,
            "fallback-intentional-delay-jitter-ms": 1,
            "encrypted-counter-policy": "strict",
            "allowed-security": ["aes-128-gcm", "chacha20-poly1305", "none"],
            "send-termination": True,
            "packetaddr": True,
            "packetaddr-max-destinations": 64,
        },
    }
    managed = {
        "name": "vmess-managed",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {"auth-client-node-name": "auth-db"},
    }

    local_result = validate_node_config("VmessServer", local)
    managed_result = validate_node_config("VmessServer", managed)

    assert local_result["valid"] is True
    assert managed_result["valid"] is True
    assert local_result["schema_status"] == "reference-extracted"
    assert local_result["documentation_version"] == 4


def test_vmess_server_rejects_mixed_auth_sources_and_alias_collisions() -> None:
    config = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {
            "uuid": "waterwall",
            "id": "another",
            "auth-client-node-name": "auth-db",
            "users": ["third"],
            "clients": ["fourth"],
            "fallback": "plain",
            "fallback-node-name": "tls",
        },
    }

    result = validate_node_config("VmessServer", config)

    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert "settings.authentication" in paths
    assert "settings.uuid" in paths
    assert "settings.users" in paths


def test_vmess_server_rejects_duplicate_normalized_ids_and_invalid_short_id_bytes() -> None:
    duplicate = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {
            "uuid": "waterwall",
            "uuids": ["106b9dde356b5769b2f67ea4193ec5f7"],
        },
    }
    overlong = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {"users": ["é" * 16]},
    }

    duplicate_result = validate_node_config("VmessServer", duplicate)
    overlong_result = validate_node_config("VmessServer", overlong)

    assert duplicate_result["valid"] is False
    assert any("Duplicate normalized VMess identity" in item["message"] for item in duplicate_result["errors"])
    assert overlong_result["valid"] is False


def test_vmess_server_rejects_udp_only_zero_security_and_bad_resource_bounds() -> None:
    zero_only = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {
            "uuid": "waterwall",
            "connect": False,
            "udp": True,
            "allowed-security": ["zero"],
        },
    }
    bad_limits = {
        **zero_only,
        "settings": {
            **zero_only["settings"],
            "allowed-security": ["none"],
            "packetaddr-max-destinations": 0,
            "replay-max-entries": 0,
        },
    }

    zero_result = validate_node_config("VmessServer", zero_only)
    limits_result = validate_node_config("VmessServer", bad_limits)

    assert zero_result["valid"] is False
    assert any("raw zero" in item["message"] for item in zero_result["errors"])
    assert limits_result["valid"] is False
    assert any(item["path"] == "settings.packetaddr-max-destinations" for item in limits_result["errors"])
    assert any(item["path"] == "settings.replay-max-entries" for item in limits_result["errors"])


def test_vmess_server_rejects_duplicate_security_modes_and_both_commands_disabled() -> None:
    duplicate = {
        "name": "vmess-in",
        "type": "VmessServer",
        "next": "outbound",
        "settings": {
            "uuid": "waterwall",
            "allowed-security": ["none", "none"],
        },
    }
    disabled = {
        **duplicate,
        "settings": {
            **duplicate["settings"],
            "connect": False,
            "udp": False,
        },
    }

    duplicate_result = validate_node_config("VmessServer", duplicate)
    disabled_result = validate_node_config("VmessServer", disabled)

    assert duplicate_result["valid"] is False
    assert disabled_result["valid"] is False



def test_tls_server_checks_required_files_version_order_and_alpn_aliases() -> None:
    config = {
        "name": "tls-server",
        "type": "TlsServer",
        "settings": {
            "cert-file": "/etc/waterwall/cert.pem",
            "key-file": "/etc/waterwall/key.pem",
            "min-version": "TLSv1.3",
            "max-version": "TLSv1.2",
            "select-alpns": ["h2"],
            "alpns": ["http/1.1"],
        },
        "next": "http-server",
    }
    result = validate_node_config("TlsServer", config)
    paths = {item["path"] for item in result["errors"]}
    assert "settings.min-version" in paths
    assert "settings.select-alpns" in paths


def test_reality_client_schema_accepts_official_settings_and_defaults() -> None:
    config = {
        "name": "reality-out",
        "type": "RealityClient",
        "settings": {
            "sni": "www.example.net",
            "password": "shared-reality-secret",
            "algorithm": "AES-GCM",
            "salt": "site-specific-salt",
            "kdf-iterations": 12000,
            "verify": True,
        },
        "next": "transport",
    }

    result = validate_node_config("RealityClient", config)

    assert result["valid"] is True
    assert result["documentation_version"] == 154
    assert result["schema_status"] == "reference-extracted"
    assert result["runtime_validation_required"] is True


def test_reality_server_schema_accepts_official_settings_and_defaults() -> None:
    config = {
        "name": "reality-in",
        "type": "RealityServer",
        "settings": {
            "destination": "visitor",
            "password": "shared-reality-secret",
            "method": "chacha20poly1305",
            "salt": "site-specific-salt",
            "kdf-iterations": 12000,
            "sniffing-counter": 12,
            "tls12-gcm-server-nonce-policy": "random",
        },
        "next": "protected",
    }

    result = validate_node_config("RealityServer", config)

    assert result["valid"] is True
    assert result["documentation_version"] == 155
    assert result["schema_status"] == "reference-extracted"


def test_reality_secret_byte_limits_and_embedded_nul_are_checked_without_echo() -> None:
    secret = "é" * 17
    client = {
        "name": "reality-out",
        "type": "RealityClient",
        "settings": {"sni": "www.example.net", "password": secret},
        "next": "transport",
    }
    nul_secret = {
        **client,
        "settings": {"sni": "www.example.net", "password": "secret\x00tail"},
    }

    overlong_result = validate_node_config("RealityClient", client)
    nul_result = validate_node_config("RealityClient", nul_secret)

    assert overlong_result["valid"] is False
    assert any("1..32 UTF-8 bytes" in item["message"] for item in overlong_result["errors"])
    assert secret not in str(overlong_result)
    assert nul_result["valid"] is False
    assert any("without NUL" in item["message"] for item in nul_result["errors"])
    assert "secret" not in str(nul_result)


def test_reality_algorithm_kdf_and_server_local_options_are_validated() -> None:
    base = {
        "name": "reality-in",
        "type": "RealityServer",
        "settings": {"destination": "visitor", "password": "shared-reality-secret"},
        "next": "protected",
    }
    invalid = {
        **base,
        "settings": {
            **base["settings"],
            "algorithm": "unsupported",
            "kdf-iterations": 0,
            "sniffing-attempts": 0,
            "tls12-gcm-server-nonce-policy": "guess",
        },
    }

    result = validate_node_config("RealityServer", invalid)

    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert "settings.algorithm" in paths
    assert "settings.kdf-iterations" in paths
    assert "settings.sniffing-attempts" in paths
    assert "settings.tls12-gcm-server-nonce-policy" in paths




def test_quic_client_schema_accepts_official_settings() -> None:
    config = {
        "name": "quic-out",
        "type": "QuicClient",
        "settings": {
            "sni": "quic.example.net",
            "verify": True,
            "ca-file": "/etc/waterwall/roots.pem",
            "protocol": "h3",
        },
        "next": "udp-carrier",
    }

    result = validate_node_config("QuicClient", config)

    assert result["valid"] is True
    assert result["schema_status"] == "reference-extracted"
    assert result["runtime_validation_required"] is True


def test_quic_server_schema_accepts_official_settings() -> None:
    config = {
        "name": "quic-in",
        "type": "QuicServer",
        "settings": {
            "cert-file": "/etc/waterwall/certs/fullchain.pem",
            "key-file": "/etc/waterwall/private/server.key",
            "protocol": "h3",
        },
        "next": "application",
    }

    result = validate_node_config("QuicServer", config)

    assert result["valid"] is True
    assert result["schema_status"] == "reference-extracted"


def test_quic_protocol_requires_printable_ascii_alpn_identifier() -> None:
    base = {
        "name": "quic-out",
        "type": "QuicClient",
        "settings": {"sni": "quic.example.net"},
        "next": "carrier",
    }
    control_char = {
        **base,
        "settings": {**base["settings"], "protocol": "h3\t"},
    }
    non_ascii = {
        **base,
        "settings": {**base["settings"], "protocol": "h3é"},
    }

    control_result = validate_node_config("QuicClient", control_char)
    non_ascii_result = validate_node_config("QuicClient", non_ascii)

    assert control_result["valid"] is False
    assert non_ascii_result["valid"] is False
    assert any("printable ASCII ALPN" in item["message"] for item in control_result["errors"])
    assert any("printable ASCII ALPN" in item["message"] for item in non_ascii_result["errors"])


def test_quic_client_sni_requires_valid_ascii_dns_labels() -> None:
    def client(sni: str) -> dict:
        return {
            "name": "quic-out",
            "type": "QuicClient",
            "settings": {"sni": sni},
            "next": "carrier",
        }

    invalid_empty_label = validate_node_config("QuicClient", client("quic..example.net"))
    invalid_hyphen = validate_node_config("QuicClient", client("-quic.example.net"))
    invalid_unicode = validate_node_config("QuicClient", client("quïc.example.net"))

    assert invalid_empty_label["valid"] is False
    assert invalid_hyphen["valid"] is False
    assert invalid_unicode["valid"] is False


def test_quic_common_buffer_geometry_and_removed_carrier_mode_are_checked() -> None:
    base = {
        "name": "quic-out",
        "type": "QuicClient",
        "settings": {"sni": "quic.example.net"},
        "next": "carrier",
    }
    invalid_buffers = {
        **base,
        "settings": {
            **base["settings"],
            "max-buffered-bytes": 65536,
            "max-buffered-buffers": 65536,
        },
    }
    invalid_window = {
        **base,
        "settings": {
            **base["settings"],
            "max-buffered-bytes": 65536,
            "receive-window-bytes": 131072,
        },
    }
    removed_carrier = {
        **base,
        "settings": {**base["settings"], "carrier-mode": "tcp"},
    }

    buffers_result = validate_node_config("QuicClient", invalid_buffers)
    window_result = validate_node_config("QuicClient", invalid_window)
    carrier_result = validate_node_config("QuicClient", removed_carrier)

    assert buffers_result["valid"] is False
    assert any("descriptor storage" in item["message"] for item in buffers_result["errors"])
    assert window_result["valid"] is False
    assert any("must not exceed max-buffered-bytes" in item["message"] for item in window_result["errors"])
    assert carrier_result["valid"] is False
    assert any("carrier-mode was removed" in item["message"] for item in carrier_result["errors"])




def test_kcp_client_schema_accepts_defaults_without_tunnel_specific_settings() -> None:
    config = {
        "name": "kcp-out",
        "type": "KcpClient",
        "next": "udp-carrier",
    }

    result = validate_node_config("KcpClient", config)

    assert result["valid"] is True
    assert result["schema_status"] == "reference-extracted"
    assert result["runtime_validation_required"] is True


def test_kcp_server_schema_accepts_documented_settings() -> None:
    config = {
        "name": "kcp-in",
        "type": "KcpServer",
        "settings": {
            "fec": True,
            "fec-data-shards": 10,
            "fec-parity-shards": 3,
            "send-mtu": 1500,
            "kcp-nodelay": True,
            "kcp-interval-ms": 10,
            "kcp-resend": 2,
            "kcp-ack-batch": 1,
            "kcp-send-window": 8192,
            "kcp-recv-window": 8192,
            "kcp-initial-cwnd": 4096,
            "ping-interval-ms": 10000,
            "no-recv-timeout-ms": 30000,
            "close-drain-timeout-ms": 30000,
        },
        "next": "application",
    }

    result = validate_node_config("KcpServer", config)

    assert result["valid"] is True
    assert result["schema_status"] == "reference-extracted"


def test_kcp_client_validates_fec_mtu_windows_and_timeout_relationships() -> None:
    config = {
        "name": "kcp-out",
        "type": "KcpClient",
        "settings": {
            "fec": True,
            "fec-data-shards": 200,
            "fec-parity-shards": 56,
            "send-mtu": 120,
            "kcp-send-window": 100,
            "kcp-recv-window": 50,
            "kcp-initial-cwnd": 101,
            "kcp-ack-batch": 51,
            "ping-interval-ms": 10000,
            "no-recv-timeout-ms": 10000,
        },
        "next": "udp-carrier",
    }

    result = validate_node_config("KcpClient", config)

    paths = {item["path"] for item in result["errors"]}
    assert result["valid"] is False
    assert "settings.fec-data-shards" in paths
    assert "settings.send-mtu" in paths
    assert "settings.kcp-initial-cwnd" in paths
    assert "settings.kcp-ack-batch" in paths
    assert "settings.no-recv-timeout-ms" in paths




def test_udp_over_tcp_client_and_server_schemas_accept_nodes_without_settings() -> None:
    client_config = {
        "name": "udp-framing-out",
        "type": "UdpOverTcpClient",
        "next": "tcp-carrier",
    }
    server_config = {
        "name": "udp-framing-in",
        "type": "UdpOverTcpServer",
        "settings": {},
        "next": "udp-service",
    }

    client_result = validate_node_config("UdpOverTcpClient", client_config)
    server_result = validate_node_config("UdpOverTcpServer", server_config)

    assert client_result["valid"] is True
    assert server_result["valid"] is True
    assert client_result["schema_status"] == "reference-extracted"
    assert server_result["schema_status"] == "reference-extracted"
    assert client_result["documentation_version"] == 153
    assert server_result["documentation_version"] == 153


def test_packet_split_stream_schema_requires_two_named_branches_and_rejects_next() -> None:
    config = {
        "name": "splitter",
        "type": "PacketSplitStream",
        "settings": {"up": "upload-entry", "down": "return-entry"},
    }
    result = validate_node_config("PacketSplitStream", config)
    schema = get_node_schema("PacketSplitStream")
    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 153
    assert schema["properties"]["settings"]["required"] == ["up", "down"]
    assert schema["properties"]["next"] is False

    missing_down = {
        **config,
        "settings": {"up": "upload-entry"},
    }
    with_next = {**config, "next": "forbidden-sequential-next"}
    assert validate_node_config("PacketSplitStream", missing_down)["valid"] is False
    assert validate_node_config("PacketSplitStream", with_next)["valid"] is False


def test_packet_split_stream_rejects_equal_and_self_referential_branches() -> None:
    same_target = validate_node_config(
        "PacketSplitStream",
        {
            "name": "splitter",
            "type": "PacketSplitStream",
            "settings": {"up": "same-entry", "down": "same-entry"},
        },
    )
    self_up = validate_node_config(
        "PacketSplitStream",
        {
            "name": "splitter",
            "type": "PacketSplitStream",
            "settings": {"up": "splitter", "down": "return-entry"},
        },
    )
    self_down = validate_node_config(
        "PacketSplitStream",
        {
            "name": "splitter",
            "type": "PacketSplitStream",
            "settings": {"up": "upload-entry", "down": "splitter"},
        },
    )

    assert same_target["valid"] is False
    assert any(item["path"] == "settings.down" for item in same_target["errors"])
    assert self_up["valid"] is False
    assert any(item["path"] == "settings.up" for item in self_up["errors"])
    assert self_down["valid"] is False
    assert any(item["path"] == "settings.down" for item in self_down["errors"])


def test_ip_overrider_schema_accepts_new_multi_rule_format_and_defaults() -> None:
    config = {
        "name": "ip-rewrite",
        "type": "IpOverrider",
        "settings": {
            "up": {
                "source-ip": {"ipv4": ["10.0.0.1", "10.0.0.2"]},
                "dest-ip": {"ipv4": "198.51.100.10"},
            },
            "down": {"source-ip": {"ipv6": "2001:db8::1"}},
        },
        "next": "packet-next",
    }

    result = validate_node_config("IpOverrider", config)
    schema = get_node_schema("IpOverrider")

    assert result["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 153
    settings = schema["properties"]["settings"]
    assert settings["properties"]["chance"]["default"] == 100
    assert settings["properties"]["only120"]["default"] is False
    assert any("IPv6 rewriting is disabled" in item for item in settings["x-waterwall-validation"])


def test_ip_overrider_schema_accepts_legacy_single_rule_format() -> None:
    config = {
        "name": "legacy-ip-rewrite",
        "type": "IpOverrider",
        "settings": {
            "direction": "up",
            "mode": "source-ip",
            "ipv4": "127.1",
            "chance": 25,
            "only120": True,
        },
        "next": "packet-next",
    }

    result = validate_node_config("IpOverrider", config)

    assert result["valid"] is True


def test_ip_overrider_ipv4_precedence_ignores_ipv6_when_ipv4_is_present() -> None:
    result = validate_node_config(
        "IpOverrider",
        {
            "name": "ip-rewrite",
            "type": "IpOverrider",
            "settings": {
                "up": {
                    "source-ip": {
                        "ipv4": "192.0.2.1",
                        "ipv6": "not-an-ipv6-address",
                    }
                }
            },
            "next": "packet-next",
        },
    )

    assert result["valid"] is True


def test_ip_overrider_rejects_bad_address_literals_and_cidr_ranges() -> None:
    invalid_rules = [
        {"ipv4": "192.0.2.0/24"},
        {"ipv4": "example.com"},
        {"ipv4": "999.1.1.1"},
        {"ipv6": "2001:db8::/64"},
        {"ipv6": "example.com"},
    ]
    for rule in invalid_rules:
        result = validate_node_config(
            "IpOverrider",
            {
                "name": "ip-rewrite",
                "type": "IpOverrider",
                "settings": {"up": {"source-ip": rule}},
                "next": "packet-next",
            },
        )
        assert result["valid"] is False, rule


def test_ip_overrider_rejects_invalid_shared_options_and_nested_options() -> None:
    invalid_configs = [
        {"settings": {"chance": 101, "up": {"source-ip": {"ipv4": "192.0.2.1"}}}},
        {"settings": {"only120": "true", "up": {"source-ip": {"ipv4": "192.0.2.1"}}}},
        {"settings": {"up": {"source-ip": {"ipv4": "192.0.2.1", "chance": 50}}}},
        {"settings": {"up": {"dest-ip": {"ipv4": "192.0.2.1", "only120": True}}}},
        {"settings": {"direction": "UP", "mode": "source-ip", "ipv4": "192.0.2.1"}},
    ]
    for item in invalid_configs:
        config = {"name": "ip-rewrite", "type": "IpOverrider", "next": "packet-next", **item}
        assert validate_node_config("IpOverrider", config)["valid"] is False, item

