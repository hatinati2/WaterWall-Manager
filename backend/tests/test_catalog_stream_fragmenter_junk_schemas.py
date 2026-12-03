from waterwall_manager.node_schema_service import get_node_schema, validate_node_config


def _fragmenter(settings: dict, *, next_name: str | None = "out") -> dict:
    item = {
        "name": "fragmenter",
        "type": "StreamFragmenter",
        "settings": settings,
    }
    if next_name is not None:
        item["next"] = next_name
    return item


def _junk(settings: dict | None = None, *, next_name: str | None = "out") -> dict:
    item = {"name": "junk", "type": "JunkDatagramSender"}
    if settings is not None:
        item["settings"] = settings
    if next_name is not None:
        item["next"] = next_name
    return item


def test_stream_fragmenter_counter_and_timed_modes_accept_only_their_own_window_field() -> None:
    counter = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 3, "cuts": [[250, 2, 50], [300, 5, 40]]}),
    )
    timed = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "timed", "duration-ms": 100, "cuts": []}),
    )
    missing_count = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "cuts": []}),
    )
    mixed_modes = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "timed", "duration-ms": 100, "count": 2, "cuts": []}),
    )

    assert counter["valid"] is True
    assert timed["valid"] is True
    assert missing_count["valid"] is False
    assert mixed_modes["valid"] is False
    assert "documentation_version" not in get_node_schema("StreamFragmenter")["x-waterwall"]


def test_stream_fragmenter_cuts_have_exact_tuple_shape_and_numeric_bounds() -> None:
    bad_shape = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 1, "cuts": [[10, 2], [20, 2, 30, 40]]}),
    )
    bad_values = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 1, "cuts": [[0, 0, 101]]}),
    )
    too_many = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 1, "cuts": [[i + 1, 0, 0] for i in range(65)]}),
    )

    assert bad_shape["valid"] is False
    assert bad_values["valid"] is False
    assert too_many["valid"] is False


def test_stream_fragmenter_cut_offsets_must_be_strictly_increasing() -> None:
    unsorted = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 2, "cuts": [[250, 2, 50], [250, 5, 40]]}),
    )
    reverse_order = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 2, "cuts": [[300, 2, 50], [250, 5, 40]]}),
    )
    ordered = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 2, "cuts": [[1, 0, 0], [300, 4294967295, 100]]}),
    )

    assert unsorted["valid"] is False
    assert reverse_order["valid"] is False
    assert ordered["valid"] is True
    assert any("strictly increasing" in item["message"] for item in unsorted["errors"])


def test_stream_fragmenter_tls_hello_timeout_is_only_allowed_with_tls_mode() -> None:
    tls_enabled = validate_node_config(
        "StreamFragmenter",
        _fragmenter({
            "mode": "timed",
            "duration-ms": 0,
            "cuts": [],
            "tls-hello-fragment": True,
            "tls-hello-timeout-ms": 500,
        }),
    )
    tls_default_timeout = validate_node_config(
        "StreamFragmenter",
        _fragmenter({
            "mode": "counter",
            "count": 0,
            "cuts": [],
            "tls-hello-fragment": True,
        }),
    )
    timeout_without_tls = validate_node_config(
        "StreamFragmenter",
        _fragmenter({
            "mode": "counter",
            "count": 1,
            "cuts": [],
            "tls-hello-timeout-ms": 500,
        }),
    )
    invalid_timeout = validate_node_config(
        "StreamFragmenter",
        _fragmenter({
            "mode": "counter",
            "count": 1,
            "cuts": [],
            "tls-hello-fragment": True,
            "tls-hello-timeout-ms": 0,
        }),
    )

    assert tls_enabled["valid"] is True
    assert tls_default_timeout["valid"] is True
    assert timeout_without_tls["valid"] is False
    assert invalid_timeout["valid"] is False


def test_stream_fragmenter_rejects_unknown_settings_and_requires_wait_defaults() -> None:
    unknown = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 1, "cuts": [], "duration": "1s"}),
    )
    valid = validate_node_config(
        "StreamFragmenter",
        _fragmenter({"mode": "counter", "count": 0, "cuts": [], "wait-for-est": False}),
    )
    schema = get_node_schema("StreamFragmenter")
    assert unknown["valid"] is False
    assert valid["valid"] is True
    assert schema["properties"]["settings"]["properties"]["wait-for-est"]["default"] is True


def test_junk_datagram_sender_omitted_and_empty_settings_use_defaults() -> None:
    omitted = validate_node_config("JunkDatagramSender", _junk())
    empty = validate_node_config("JunkDatagramSender", _junk({}))

    assert omitted["valid"] is True
    assert empty["valid"] is True
    assert get_node_schema("JunkDatagramSender")["x-waterwall"]["documentation_version"] == 157


def test_junk_datagram_sender_preserves_documented_clamping_and_empty_protocol_list() -> None:
    clamped_values = validate_node_config(
        "JunkDatagramSender",
        _junk({
            "packet-count-perline-min": -5,
            "packet-count-perline-max": -2,
            "resend-again-times": 999,
            "keep-sending-max-ms": -1,
            "selected-protocols": [],
        }),
    )
    aliases = validate_node_config(
        "JunkDatagramSender",
        _junk({"selected-protocols": ["DNS", "quic/http3", "RTP", "all"]}),
    )

    assert clamped_values["valid"] is True
    assert aliases["valid"] is True


def test_junk_datagram_sender_accepts_all_implemented_names_and_rejects_disabled_names() -> None:
    supported = [
        "dns", "dhcp", "ntp", "quic-http3", "rtp-rtcp-srtp",
        "stun-turn-ice", "mdns", "snmp", "syslog", "ipsec-nat-t", "sip",
    ]
    accepted = validate_node_config(
        "JunkDatagramSender",
        _junk({"selected-protocols": supported}),
    )
    disabled = validate_node_config(
        "JunkDatagramSender",
        _junk({"selected-protocols": ["tftp"]}),
    )

    assert accepted["valid"] is True
    assert disabled["valid"] is False


def test_junk_datagram_sender_keeps_next_optional_but_validates_when_present() -> None:
    without_next = validate_node_config("JunkDatagramSender", _junk(next_name=None))
    with_next = validate_node_config("JunkDatagramSender", _junk(next_name="udp-out"))
    invalid_next = validate_node_config("JunkDatagramSender", _junk(next_name=""))

    assert without_next["valid"] is True
    assert with_next["valid"] is True
    assert invalid_next["valid"] is False
