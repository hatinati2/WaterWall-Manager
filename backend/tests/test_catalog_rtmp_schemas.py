from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _node(node_type: str, *, settings: dict | None = None) -> dict:
    item = {
        "name": node_type.lower(),
        "type": node_type,
        "next": "next",
    }
    if settings is not None:
        item["settings"] = settings
    return item


def test_rtmp_client_schema_requires_application_url_and_accepts_defaults() -> None:
    valid = validate_node_config(
        "RtmpClient",
        _node("RtmpClient", settings={"tc-url": "rtmps://tunnel.example.net:443/waterwall"}),
    )
    missing_url = validate_node_config(
        "RtmpClient",
        _node("RtmpClient", settings={"app": "waterwall"}),
    )
    bad_scheme = validate_node_config(
        "RtmpClient",
        _node("RtmpClient", settings={"tc-url": "https://tunnel.example.net/waterwall"}),
    )

    assert valid["valid"] is True
    assert missing_url["valid"] is False
    assert bad_scheme["valid"] is False
    assert "documentation_version" not in get_node_schema("RtmpClient")["x-waterwall"]


def test_rtmp_server_schema_accepts_omitted_or_empty_settings() -> None:
    omitted = validate_node_config("RtmpServer", _node("RtmpServer"))
    empty = validate_node_config("RtmpServer", _node("RtmpServer", settings={}))

    assert omitted["valid"] is True
    assert empty["valid"] is True
    assert "documentation_version" not in get_node_schema("RtmpServer")["x-waterwall"]


def test_rtmp_schemas_enforce_payload_and_timeout_bounds() -> None:
    invalid = validate_node_config(
        "RtmpServer",
        _node(
            "RtmpServer",
            settings={
                "payload-block-size": 65537,
                "handshake-timeout-ms": 0,
                "send-stall-timeout-ms": -1,
            },
        ),
    )

    assert invalid["valid"] is False
    paths = {item["path"] for item in invalid["errors"]}
    assert "settings.payload-block-size" in paths
    assert "settings.handshake-timeout-ms" in paths
    assert "settings.send-stall-timeout-ms" in paths


def test_rtmp_manager_semantics_enforce_utf8_byte_limits() -> None:
    long_app = validate_node_config(
        "RtmpServer",
        _node("RtmpServer", settings={"app": "é" * 64}),
    )
    long_stream = validate_node_config(
        "RtmpServer",
        _node("RtmpServer", settings={"stream": "é" * 128}),
    )
    long_url = validate_node_config(
        "RtmpClient",
        _node("RtmpClient", settings={"tc-url": "rtmp://example.net/" + "é" * 120}),
    )

    assert long_app["valid"] is False
    assert long_stream["valid"] is False
    assert long_url["valid"] is False
    assert any(item["path"] == "settings.app" for item in long_app["errors"])
    assert any(item["path"] == "settings.stream" for item in long_stream["errors"])
    assert any(item["path"] == "settings.tc-url" for item in long_url["errors"])
