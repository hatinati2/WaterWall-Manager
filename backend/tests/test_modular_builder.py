from fastapi.testclient import TestClient

import waterwall_manager.main as main_module
from waterwall_manager.config_compiler import ConfigCompileError
from waterwall_manager.main import app
from waterwall_manager.node_schema_service import NodeSchemaError
from waterwall_manager.modular_builder import (
    EASY_STREAM_MODULES,
    build_modular_topology,
    list_builder_modules,
)

client = TestClient(app)


def blueprint(modules=None):
    return {
        "client_endpoint": {"id": "edge-a", "label": "Client edge"},
        "server_endpoint": {"id": "edge-b", "label": "Server edge"},
        "client": {
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "remote_address": "203.0.113.20",
            "remote_port": 9443,
        },
        "server": {
            "listen_address": "0.0.0.0",
            "listen_port": 9443,
            "destination_address": "127.0.0.1",
            "destination_port": 443,
        },
        "modules": modules or [],
    }


def test_module_catalog_includes_schema_backed_pairs_and_runtime_gate():
    result = list_builder_modules()

    assert result["catalog_node_count"] == 96
    assert result["module_pair_count"] > 10
    assert result["easy_module_count"] == len(EASY_STREAM_MODULES)
    assert result["runtime_validation_required"] is True
    encryption = next(item for item in result["items"] if item["client_type"] == "EncryptionClient")
    assert encryption["server_type"] == "EncryptionServer"
    assert encryption["composition"] == "easy-tcp-stream"
    assert encryption["client_schema"]["properties"]["settings"]["required"] == ["password"]
    packet_pair = next(item for item in result["items"] if item["client_type"] == "PacketsToStream")
    assert packet_pair["composition"] == "advanced-graph-only"


def test_modular_builder_without_modules_keeps_one_final_server_connector():
    result = build_modular_topology(blueprint())

    assert result["built"] is True
    assert result["topology"]["client_flow"] == ["TcpListener", "TcpConnector"]
    assert result["topology"]["server_flow"] == ["TcpListener", "TcpConnector"]
    assert len(result["artifacts"]["server"]["config"]["nodes"]) == 2


def test_modular_builder_composes_one_encryption_pair():
    result = build_modular_topology(blueprint([{
        "client_type": "EncryptionClient",
        "client_settings": {"password": "short-shared-secret"},
        "server_settings": {"password": "short-shared-secret"},
    }]))

    assert result["built"] is True
    assert result["compiled"] is True
    assert result["pair_manifest"][0]["client_type"] == "EncryptionClient"
    assert result["pair_manifest"][0]["server_type"] == "EncryptionServer"
    assert [item["type"] for item in result["artifacts"]["client"]["config"]["nodes"]] == [
        "TcpListener", "EncryptionClient", "TcpConnector"
    ]
    assert [item["type"] for item in result["artifacts"]["server"]["config"]["nodes"]] == [
        "TcpListener", "EncryptionServer", "TcpConnector"
    ]
    assert result["runtime_validation_required"] is True


def test_modular_builder_reverses_nested_server_modules():
    result = build_modular_topology(blueprint([
        {
            "client_type": "HeaderClient",
            "client_settings": {"data": "src_context->port"},
            "server_settings": {"override": "dest_context->port"},
        },
        {
            "client_type": "MuxClient",
            "client_settings": {"mode": "counter", "connection-capacity": 128},
            "server_settings": {"keepalive": False},
        },
        {
            "client_type": "EncryptionClient",
            "client_settings": {"password": "short-shared-secret"},
            "server_settings": {"password": "short-shared-secret"},
        },
    ]))

    assert result["built"] is True
    assert result["topology"]["client_flow"] == [
        "TcpListener", "HeaderClient", "MuxClient", "EncryptionClient", "TcpConnector"
    ]
    assert result["topology"]["server_flow"] == [
        "TcpListener", "EncryptionServer", "MuxServer", "HeaderServer", "TcpConnector"
    ]
    assert [item["client_type"] for item in result["pair_manifest"]] == [
        "HeaderClient", "MuxClient", "EncryptionClient"
    ]


def test_modular_builder_rejects_advanced_packet_pair_from_linear_composer():
    result = build_modular_topology(blueprint([{
        "client_type": "PacketsToStream",
        "client_settings": {"protocol": "tcp"},
        "server_settings": {},
    }]))

    assert result["built"] is False
    assert result["artifacts"] is None
    assert any(item["path"] == "modules[0].client_type" for item in result["errors"])


def test_modular_builder_rejects_invalid_port_pair_and_wildcard_destination():
    request = blueprint()
    request["client"]["remote_port"] = 9444
    request["server"]["destination_address"] = "0.0.0.0"

    result = build_modular_topology(request)

    assert result["built"] is False
    assert result["artifacts"] is None
    assert {item["path"] for item in result["errors"]} >= {
        "client.remote_port", "server.destination_address"
    }


def test_modular_builder_http_endpoints():
    modules = [{
        "client_type": "EncryptionClient",
        "client_settings": {"password": "short-shared-secret"},
        "server_settings": {"password": "short-shared-secret"},
    }]
    catalog = client.get("/api/builder/modules")
    assert catalog.status_code == 200
    assert catalog.json()["module_pair_count"] > 10

    response = client.post("/api/build/modular", json=blueprint(modules))
    assert response.status_code == 200
    payload = response.json()
    assert payload["built"] is True
    assert payload["modular"] is True



def test_builder_endpoints_return_generic_errors_without_exception_details(monkeypatch):
    def fail_catalog():
        raise NodeSchemaError("private/schema/path.json: internal catalog failure")

    def fail_compile(_body):
        raise ConfigCompileError("internal compiler path /srv/manager/private")

    monkeypatch.setattr(main_module, "list_builder_modules", fail_catalog)
    catalog_response = client.get("/api/builder/modules")

    assert catalog_response.status_code == 503
    assert catalog_response.json() == {"detail": "Builder module catalogue is unavailable"}
    assert "private" not in catalog_response.text
    assert "internal catalog failure" not in catalog_response.text

    monkeypatch.setattr(main_module, "build_modular_topology", fail_compile)
    build_response = client.post("/api/build/modular", json=blueprint())

    assert build_response.status_code == 503
    assert build_response.json() == {
        "detail": "Modular topology compiler or node catalogue is unavailable"
    }
    assert "private" not in build_response.text
    assert "internal compiler path" not in build_response.text
