import json
from pathlib import Path


def test_core_schema_covers_process_wide_sections() -> None:
    root = Path(__file__).resolve().parents[2]
    schema = json.loads(
        (root / "catalog" / "core-settings.schema.json").read_text(encoding="utf-8")
    )

    assert set(schema["required"]) == {"configs"}
    assert {"configs", "log", "misc", "dns"} <= set(schema["top_level"])
    assert {"workers", "ram-profile", "mtu", "splice", "tcp-tune"} <= set(
        schema["misc"]
    )
    assert {"domain-strategy", "servers", "flags", "server-failover"} <= set(
        schema["dns"]
    )
    assert {logger["name"] for logger in schema["log"]["loggers"]} == {
        "internal", "core", "network", "dns"
    }
