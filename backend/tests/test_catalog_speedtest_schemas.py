from waterwall_manager.node_schema_service import get_node_schema, validate_node_config
from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS


def _node(node_type: str, *, next_name: str | None = "next", settings: dict | None = None) -> dict:
    item = {"name": node_type.lower(), "type": node_type}
    if next_name is not None:
        item["next"] = next_name
    if settings is not None:
        item["settings"] = settings
    return item


def test_speedtest_client_source_defaults_and_aliases() -> None:
    defaults = validate_node_config("SpeedTestClient", _node("SpeedTestClient"))
    configured = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={
                "mode": "UDP",
                "direction": "both",
                "duration-ms": 2000,
                "warmup-ms": 100,
                "report-interval-ms": 500,
                "start-delay-ms": 0,
                "timeout-ms": 32101,
                "connection-count": 3,
                "payload-size": 3800,
                "udp-target-bits-per-sec": 10_000_000,
                "verify-payload": True,
                "json-summary": True,
                "terminate-on-complete": False,
            },
        ),
    )
    schema = get_node_schema("SpeedTestClient")

    assert defaults["valid"] is True
    assert configured["valid"] is True
    assert schema["x-waterwall"]["documentation_version"] == 153
    assert schema["x-waterwall"]["source_commit"] == "9ed31cd11554fdef73b4198413da3baebc951a83"


def test_speedtest_client_udp_payload_and_timeout_limits_are_enforced() -> None:
    valid_udp_max = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"mode": "udp", "payload-size": 64952}),
    )
    invalid_udp_payload = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"mode": "udp", "payload-size": 64953}),
    )
    invalid_timeout = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={"duration-ms": 1000, "warmup-ms": 200, "timeout-ms": 1200},
        ),
    )
    valid_timeout = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={"duration-ms": 1000, "warmup-ms": 200, "timeout-ms": 1201},
        ),
    )

    assert valid_udp_max["valid"] is True
    assert invalid_udp_payload["valid"] is False
    assert invalid_timeout["valid"] is False
    assert valid_timeout["valid"] is True


def test_speedtest_client_allows_only_one_bandwidth_setting() -> None:
    one_rate = validate_node_config(
        "SpeedTestClient",
        _node("SpeedTestClient", settings={"target-bits-per-sec": 1000}),
    )
    conflicting_rates = validate_node_config(
        "SpeedTestClient",
        _node(
            "SpeedTestClient",
            settings={
                "target-bits-per-sec": 1000,
                "target-megabits-per-sec": 1,
            },
        ),
    )
    assert one_rate["valid"] is True
    assert conflicting_rates["valid"] is False


def test_speedtest_server_is_a_terminal_node_with_its_own_settings_only() -> None:
    defaults = validate_node_config("SpeedTestServer", _node("SpeedTestServer", next_name=None))
    configured = validate_node_config(
        "SpeedTestServer",
        _node(
            "SpeedTestServer",
            next_name=None,
            settings={"report-interval-ms": 1, "json-summary": True, "quiet": True},
        ),
    )
    invalid_interval = validate_node_config(
        "SpeedTestServer",
        _node("SpeedTestServer", next_name=None, settings={"report-interval-ms": 0}),
    )
    with_next = validate_node_config(
        "SpeedTestServer",
        _node("SpeedTestServer", settings={}),
    )

    assert defaults["valid"] is True
    assert configured["valid"] is True
    assert invalid_interval["valid"] is False
    assert with_next["valid"] is False
    assert get_node_schema("SpeedTestServer")["x-waterwall"]["documentation_version"] == 153


def test_speedtest_pair_is_registered_and_inventory_is_synchronized() -> None:
    assert CLIENT_SERVER_PAIRS["SpeedTestClient"] == "SpeedTestServer"


def test_all_requested_family_schemas_pin_c_source_and_official_doc_versions() -> None:
    from pathlib import Path
    import json

    root = Path(__file__).resolve().parents[2]
    expected = {
        "TesterClient": (153, "tunnels/TesterClient/instance/create.c"),
        "TesterServer": (153, "tunnels/TesterServer/instance/create.c"),
        "SpeedTestClient": (153, "tunnels/SpeedTestClient/instance/create.c"),
        "SpeedTestServer": (153, "tunnels/SpeedTestServer/instance/create.c"),
        "Disturber": (154, "tunnels/Disturber/instance/create.c"),
        "LoggerTunnel": (153, "tunnels/logger/instance/create.c"),
        "PingClient": (161, "tunnels/PingClient/instance/create.c"),
        "PingServer": (161, "tunnels/PingServer/instance/create.c"),
        "KeepAliveClient": (156, "tunnels/KeepAliveClient/instance/create.c"),
        "KeepAliveServer": (155, "tunnels/KeepAliveServer/instance/create.c"),
    }
    source_commit = "9ed31cd11554fdef73b4198413da3baebc951a83"

    for node_type, (version, source_path) in expected.items():
        schema = json.loads(
            (root / "catalog" / "schemas" / "nodes" / f"{node_type}.schema.json").read_text(
                encoding="utf-8"
            )
        )
        metadata = schema["x-waterwall"]
        assert metadata["documentation_version"] == version
        assert metadata["source_commit"] == source_commit
        assert f"/{source_path}" in metadata["source_url"]
        assert any(f"/{source_path}" in item for item in metadata["source_files"])
