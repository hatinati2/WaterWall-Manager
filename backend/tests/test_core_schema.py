import json
from pathlib import Path


def test_core_schema_covers_process_wide_sections() -> None:
    root = Path(__file__).resolve().parents[2]
    schema = json.loads(
        (root / "catalog" / "core-settings.schema.json").read_text(encoding="utf-8")
    )

    assert set(schema["required"]) == {"configs"}
    assert {"configs", "log", "misc", "dns"} <= set(schema["top_level"])
    assert {"workers", "ram-profile", "mtu", "splice", "tcp-tune"} <= set(schema["misc"])
    assert {"domain-strategy", "servers", "flags", "server-failover"} <= set(schema["dns"])
    assert set(schema["log"]["loggers"]) == {"internal", "core", "network", "dns"}
    assert schema["misc"]["lwip-max-tcp-flows"]["default"] == 655360
    assert schema["misc"]["tcp-stack-receive-budget"]["default"] == "RAM-profile dependent"
    assert schema["documentation_version"] == 165


def test_core_log_catalog_matches_runtime_json_shape() -> None:
    root = Path(__file__).resolve().parents[2]
    schema = json.loads(
        (root / "catalog" / "core-settings.schema.json").read_text(encoding="utf-8")
    )
    log = schema["log"]

    assert log["path"]["default"] == "log/"
    for name in ("internal", "core", "network", "dns"):
        assert set(log["loggers"][name]) == {"loglevel", "file", "console"}
        assert log["loggers"][name]["file"]["default"] == f"{name}.log"


def test_core_dns_supports_legacy_strategy_and_flags_forms() -> None:
    root = Path(__file__).resolve().parents[2]
    schema = json.loads(
        (root / "catalog" / "core-settings.schema.json").read_text(encoding="utf-8")
    )

    assert schema["dns"]["domain-strategy"]["legacy_integer_values"] == [0, 1, 2, 3, 4]
    assert schema["dns"]["flags"]["default"] == ["edns", "stayopen"]
    assert schema["dns"]["servers"]["array_item_constraints"]["must_not_contain"] == ","
