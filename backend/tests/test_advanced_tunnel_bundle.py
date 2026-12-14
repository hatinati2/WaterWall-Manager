from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from waterwall_manager import main
from waterwall_manager.advanced_tunnel_bundle import (
    ADVANCED_BUNDLE_PREFIX,
    AdvancedTunnelBundleError,
    create_advanced_tunnel_bundle,
    parse_advanced_tunnel_bundle,
)
from waterwall_manager.main import app

client = TestClient(app)


def sample_design() -> dict:
    secret = "shared-design-secret"
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": "edge-client", "label": "Client edge"},
            "server": {"id": "edge-server", "label": "Server edge"},
        },
        "client_config": {
            "name": "client-design",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [{
                "name": "client-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080},
            }],
        },
        "server_config": {
            "name": "server-design",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [{
                "name": "server-entry",
                "type": "TcpListener",
                "settings": {"address": "0.0.0.0", "port": 24787, "shared-secret": secret},
            }],
        },
        "pairs": [{"client_node": "client-entry", "server_node": "server-entry"}],
    }


def test_advanced_bundle_round_trip_preserves_both_graphs_and_pair_mappings() -> None:
    design = sample_design()
    created = create_advanced_tunnel_bundle(design, created_at=1_800_000_000)

    assert created["code"].startswith(ADVANCED_BUNDLE_PREFIX)
    assert "=" not in created["code"]
    parsed = parse_advanced_tunnel_bundle(created["code"], now=1_800_000_001)

    assert parsed["design"] == design
    assert parsed["design"]["client_config"] == design["client_config"]
    assert parsed["design"]["server_config"] == design["server_config"]
    assert parsed["design"]["server_config"]["nodes"][0]["settings"]["shared-secret"] == "shared-design-secret"
    assert parsed["design"]["pairs"] == [{"client_node": "client-entry", "server_node": "server-entry"}]


def test_advanced_bundle_accepts_wrapped_copy_paste_text() -> None:
    code = create_advanced_tunnel_bundle(sample_design(), created_at=1_800_000_000)["code"]
    wrapped = code[:32] + "\n  " + code[32:]

    assert parse_advanced_tunnel_bundle(wrapped, now=1_800_000_001)["version"] == 1


def test_advanced_bundle_rejects_tampering_and_future_timestamp() -> None:
    code = create_advanced_tunnel_bundle(sample_design(), created_at=1_800_000_000)["code"]
    encoded = code[len(ADVANCED_BUNDLE_PREFIX):]
    raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
    envelope = json.loads(raw)
    envelope["design"]["client_config"]["name"] = "tampered-client"
    tampered = ADVANCED_BUNDLE_PREFIX + base64.urlsafe_b64encode(
        json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode()
    ).decode("ascii").rstrip("=")
    with pytest.raises(AdvancedTunnelBundleError, match="changed or corrupted"):
        parse_advanced_tunnel_bundle(tampered, now=1_800_000_001)

    with pytest.raises(AdvancedTunnelBundleError, match="timestamp"):
        parse_advanced_tunnel_bundle(code, now=1_700_000_000)


def test_advanced_bundle_rejects_truncated_payload() -> None:
    code = create_advanced_tunnel_bundle(sample_design(), created_at=1_800_000_000)["code"]

    with pytest.raises(AdvancedTunnelBundleError):
        parse_advanced_tunnel_bundle(code[:-12], now=1_800_000_001)


def test_advanced_bundle_rejects_duplicate_json_keys() -> None:
    raw = b'{"format":"waterwall-manager-advanced-tunnel","format":"duplicate"}'
    code = ADVANCED_BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    with pytest.raises(AdvancedTunnelBundleError, match="JSON"):
        parse_advanced_tunnel_bundle(code, now=1_800_000_001)


def test_advanced_bundle_rejects_invalid_design_shape() -> None:
    invalid = sample_design()
    invalid["server_config"]["nodes"].append({
        "name": "server-entry",
        "type": "TcpConnector",
        "settings": {},
    })
    with pytest.raises(AdvancedTunnelBundleError, match="duplicate node names"):
        create_advanced_tunnel_bundle(invalid, created_at=1_800_000_000)


def test_advanced_export_api_returns_full_design_code_after_compile_validation(monkeypatch) -> None:
    expected = sample_design()
    captured: dict = {}

    def compile_design(payload: dict) -> dict:
        captured.update(payload)
        return {"compiled": True, "errors": [], "warnings": []}

    monkeypatch.setattr(main, "compile_config_pair", compile_design)

    response = client.post("/api/tunnel-bundle/advanced/export", json={"design": expected})

    assert response.status_code == 200
    payload = response.json()
    assert payload["code"].startswith(ADVANCED_BUNDLE_PREFIX)
    assert payload["security_note"].startswith("Base64 is not encryption")
    assert captured["client_endpoint"] == expected["endpoints"]["client"]
    assert captured["server_endpoint"] == expected["endpoints"]["server"]
    assert captured["client_config"] == expected["client_config"]
    assert captured["server_config"] == expected["server_config"]
    assert captured["pairs"] == expected["pairs"]
    assert parse_advanced_tunnel_bundle(payload["code"])["design"] == expected


def test_advanced_import_api_returns_design_only_after_compile_validation(monkeypatch) -> None:
    design = sample_design()
    code = create_advanced_tunnel_bundle(design)["code"]
    monkeypatch.setattr(main, "compile_config_pair", lambda _design: {"compiled": True, "errors": [], "warnings": []})

    response = client.post("/api/tunnel-bundle/advanced/import", json={"code": code})

    assert response.status_code == 200
    payload = response.json()
    assert payload["imported"] is True
    assert payload["design"] == design
    assert payload["validation"] == {
        "valid": True,
        "client_node_count": 1,
        "server_node_count": 1,
        "pair_count": 1,
    }


def test_advanced_export_api_rejects_compile_failure(monkeypatch) -> None:
    monkeypatch.setattr(
        main,
        "compile_config_pair",
        lambda _design: {"compiled": False, "errors": [{"path": "pairs", "message": "invalid pair"}], "warnings": []},
    )
    response = client.post("/api/tunnel-bundle/advanced/export", json={"design": sample_design()})
    assert response.status_code == 422
    assert "invalid pair" in response.json()["errors"][0]["message"]


def test_advanced_import_api_rejects_unexpected_fields() -> None:
    response = client.post("/api/tunnel-bundle/advanced/import", json={"code": "WWM-ADVANCED1:broken", "deploy": True})
    assert response.status_code == 422
