from __future__ import annotations

import base64
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from waterwall_manager import main
from waterwall_manager.main import app
from waterwall_manager.proxy_transfer import (
    ProxyTransferError,
    create_proxy_transfer,
    decode_proxy_transfer_code,
    fetch_proxy_transfer_payload,
    validate_proxy_endpoint_config,
)
from waterwall_manager.tunnel_store import (
    TunnelTransferNotFound,
    create_proxy_transfer_record,
    get_proxy_transfer_record,
)

TEST_UUID = "11111111-2222-4333-8444-555555555555"
TEST_PASSWORD = "not-a-real-password-for-tests"
BASE_PATH = "/" + "x" * 40


def private_state(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def make_pair(protocol: str = "vless", websocket: bool = False) -> dict:
    if protocol == "vless":
        client_type, server_type = "VlessClient", "VlessServer"
        client_auth = {"uuid": TEST_UUID}
        server_auth = {"uuid": TEST_UUID, "connect": True, "udp": True}
    elif protocol == "vmess":
        client_type, server_type = "VmessClient", "VmessServer"
        client_auth = {"uuid": TEST_UUID, "security": "aes-128-gcm"}
        server_auth = {"uuid": TEST_UUID, "connect": True, "udp": True}
    elif protocol == "trojan":
        client_type, server_type = "TrojanClient", "TrojanServer"
        client_auth = {"password": TEST_PASSWORD}
        server_auth = {"password": TEST_PASSWORD, "connect": True, "udp": True}
    else:
        raise AssertionError(protocol)

    client_app = {
        **client_auth,
        "address": "dest_context->address",
        "port": "dest_context->port",
        "protocol": "dest_context->protocol",
        "dns-behaviour": {"resolve": False},
    } if client_type != "VmessClient" else {
        **client_auth,
        "address": "dest_context->address",
        "port": "dest_context->port",
        "protocol": "dest_context->protocol",
        "dns-behaviour": {"resolve": False},
    }
    client_nodes = [
        {
            "name": "local-socks",
            "type": "TcpUdpListener",
            "settings": {"address": "127.0.0.1", "port": 1080},
            "next": "socks",
        },
        {
            "name": "socks",
            "type": "Socks5Server",
            "settings": {"no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"},
            "next": "proxy",
        },
        {
            "name": "proxy",
            "type": client_type,
            "settings": client_app,
            "next": "tls" if not websocket else "http",
        },
    ]
    if websocket:
        client_nodes.extend([
            {
                "name": "http",
                "type": "HttpClient",
                "settings": {
                    "http-version": 1, "websocket": True,
                    "host": "tunnel.example.test", "path": "/vmess",
                },
                "next": "tls",
            },
            {
                "name": "tls",
                "type": "TlsClient",
                "settings": {
                    "sni": "tunnel.example.test", "verify": True, "alpns": ["http/1.1"],
                },
                "next": "server",
            },
        ])
    else:
        client_nodes.append({
            "name": "tls",
            "type": "TlsClient",
            "settings": {"sni": "tunnel.example.test", "verify": True},
            "next": "server",
        })
    client_nodes.append({
        "name": "server",
        "type": "TcpConnector",
        "settings": {"address": "198.51.100.20", "port": 443, "nodelay": True},
    })

    server_nodes = [
        {
            "name": "entry",
            "type": "TcpListener",
            "settings": {"address": "0.0.0.0", "port": 443, "nodelay": True},
            "next": "tls",
        },
        {
            "name": "tls",
            "type": "TlsServer",
            "settings": {
                "cert-file": "/etc/waterwall/fullchain.pem",
                "key-file": "/etc/waterwall/privkey.pem",
                **({"select-alpns": ["http/1.1"]} if websocket else {}),
            },
            "next": "http" if websocket else "proxy",
        },
    ]
    if websocket:
        server_nodes.append({
            "name": "http",
            "type": "HttpServer",
            "settings": {
                "http-version": 1, "websocket": True,
                "host": "tunnel.example.test", "path": "/vmess",
            },
            "next": "proxy",
        })
    server_nodes.extend([
        {
            "name": "proxy",
            "type": server_type,
            "settings": server_auth,
            "next": "outbound",
        },
        {
            "name": "outbound",
            "type": "TcpUdpConnector",
            "settings": {
                "address": "dest_context->address",
                "port": "dest_context->port",
                "nodelay": True,
            },
        },
    ])
    pairs = [
        {"client_node": "proxy", "server_node": "proxy"},
        {"client_node": "tls", "server_node": "tls"},
    ]
    if websocket:
        pairs.insert(1, {"client_node": "http", "server_node": "http"})
    return {
        "client_config": {
            "name": f"{protocol}-client",
            "config-version": 1,
            "nodes": client_nodes,
        },
        "server_config": {
            "name": f"{protocol}-server",
            "config-version": 1,
            "nodes": server_nodes,
        },
        "pairs": pairs,
    }


def _source_url() -> str:
    return f"https://source.example{BASE_PATH}/api/proxy-transfer/consume"


@pytest.mark.parametrize(
    ("protocol", "websocket", "expected_protocol"),
    [
        ("vless", False, "vless"),
        ("vmess", False, "vmess"),
        ("trojan", False, "trojan"),
        ("vmess", True, "vmess-websocket"),
    ],
)
def test_transfer_code_contains_only_short_lived_bearer_metadata(
    protocol: str,
    websocket: bool,
    expected_protocol: str,
) -> None:
    pair = make_pair(protocol, websocket)
    transfer = create_proxy_transfer(
        pair["client_config"],
        role="client",
        source_url=_source_url(),
        created_at=100_000,
        ttl_seconds=600,
        transfer_id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
        token="A" * 43,
    )

    code = transfer["code"]
    assert code.startswith("WWM-PROXY1:")
    decoded = decode_proxy_transfer_code(code, now_epoch=100_001)
    assert decoded["role"] == "client"
    assert decoded["protocol"] == expected_protocol
    assert decoded["expires_at"] == 100_600

    encoded = code.split(":", 1)[1]
    code_document = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    assert "config" not in code_document
    assert "client_config" not in code_document
    assert "server_config" not in code_document
    assert TEST_UUID not in code
    assert TEST_PASSWORD not in code
    assert "privkey.pem" not in code
    assert transfer["payload"]["config"] == pair["client_config"]


def test_server_transfer_contains_only_server_graph_and_no_client_listener() -> None:
    pair = make_pair("trojan")
    transfer = create_proxy_transfer(
        pair["server_config"],
        role="server",
        source_url=_source_url(),
        created_at=200_000,
    )

    assert transfer["protocol"] == "trojan"
    assert transfer["payload"]["config"] == pair["server_config"]
    assert "Client" not in json.dumps(transfer["payload"]["config"])
    assert "TcpUdpListener" not in json.dumps(transfer["payload"]["config"])
    assert "client_config" not in transfer["payload"]
    assert "key-file" in json.dumps(transfer["payload"]["config"])
    assert "PRIVATE KEY-----" not in json.dumps(transfer["payload"]["config"])


def test_transfer_code_rejects_expiry_tamper_and_invalid_source_urls() -> None:
    pair = make_pair("vless")
    transfer = create_proxy_transfer(
        pair["client_config"],
        role="client",
        source_url=_source_url(),
        created_at=300_000,
        ttl_seconds=60,
    )
    with pytest.raises(ProxyTransferError, match="expired"):
        decode_proxy_transfer_code(transfer["code"], now_epoch=300_060)

    with pytest.raises(ProxyTransferError):
        create_proxy_transfer(
            pair["client_config"],
            role="client",
            source_url="http://source.example/" + BASE_PATH[1:] + "/api/proxy-transfer/consume",
        )


def test_transfer_validation_rejects_unexpected_or_secret_bearing_graphs() -> None:
    pair = make_pair("vless")
    extra_node = json.loads(json.dumps(pair["client_config"]))
    extra_node["nodes"].insert(-1, {
        "name": "extra",
        "type": "TcpConnector",
        "settings": {"address": "198.51.100.21", "port": 443},
        "next": "server",
    })
    with pytest.raises(ProxyTransferError, match="supported"):
        validate_proxy_endpoint_config(extra_node, "client")

    embedded_key = json.loads(json.dumps(pair["server_config"]))
    embedded_key["nodes"][1]["settings"]["key-file"] = "-----BEGIN PRIVATE KEY-----secret"
    with pytest.raises(ProxyTransferError, match="private-key material"):
        validate_proxy_endpoint_config(embedded_key, "server")


def test_transfer_rejects_unexpected_settings_before_export() -> None:
    pair = make_pair("vmess")
    pair["client_config"]["nodes"][2]["settings"]["extra-secret"] = "not-part-of-guided-template"

    with pytest.raises(ProxyTransferError, match="unsupported settings"):
        validate_proxy_endpoint_config(pair["client_config"], "client")


def test_transfer_fetch_rejects_private_source_resolution(monkeypatch) -> None:
    pair = make_pair("vless")
    transfer = create_proxy_transfer(
        pair["client_config"],
        role="client",
        source_url=_source_url(),
        created_at=400_000,
    )
    monkeypatch.setattr(
        "waterwall_manager.proxy_transfer.socket.getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ],
    )
    with pytest.raises(ProxyTransferError, match="public IP"):
        fetch_proxy_transfer_payload(transfer["code"], now_epoch=400_001)


def test_private_transfer_store_redeems_once_and_rejects_wrong_token(tmp_path) -> None:
    state = private_state(tmp_path / "state")
    database = state / "tunnels.sqlite3"
    pair = make_pair("vmess")
    transfer = create_proxy_transfer(
        pair["client_config"],
        role="client",
        source_url=_source_url(),
        created_at=500_000,
        transfer_id="bbbbbbbb-cccc-4ddd-8eee-ffffffffffff",
        token="B" * 43,
    )
    create_proxy_transfer_record(
        database,
        transfer_id=transfer["transfer_id"],
        token_hash=transfer["token_hash"],
        payload=transfer["payload"],
        created_at=transfer["created_at"],
        expires_at=transfer["expires_at"],
        now_epoch=500_001,
    )

    with pytest.raises(TunnelTransferNotFound):
        get_proxy_transfer_record(
            database,
            transfer_id=transfer["transfer_id"],
            token_hash="0" * 64,
            now_epoch=500_002,
        )

    preview = get_proxy_transfer_record(
        database,
        transfer_id=transfer["transfer_id"],
        token_hash=transfer["token_hash"],
        now_epoch=500_002,
    )
    assert preview == transfer["payload"]
    redeemed = get_proxy_transfer_record(
        database,
        transfer_id=transfer["transfer_id"],
        token_hash=transfer["token_hash"],
        consume=True,
        now_epoch=500_003,
    )
    assert redeemed == preview

    with pytest.raises(TunnelTransferNotFound):
        get_proxy_transfer_record(
            database,
            transfer_id=transfer["transfer_id"],
            token_hash=transfer["token_hash"],
            now_epoch=500_004,
        )


def test_export_and_source_redeem_api_stores_only_one_selected_endpoint(tmp_path, monkeypatch) -> None:
    state = private_state(tmp_path / "issuer")
    database = state / "tunnels.sqlite3"
    pair = make_pair("trojan")
    monkeypatch.setattr(main, "_tunnel_database_path", lambda: database)
    monkeypatch.setattr(main.admin_auth, "get_base_path", lambda: BASE_PATH)
    monkeypatch.setattr(main, "validate_config_pair", lambda _payload: {"valid": True})
    monkeypatch.setattr(main, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(app.state, "_test_auth_bypass", True, raising=False)

    client = TestClient(app, base_url="https://source.example")
    response = client.post(
        "/api/proxy-transfer/export",
        json={
            **pair,
            "role": "client",
        },
    )
    assert response.status_code == 200, response.text
    result = response.json()
    code = decode_proxy_transfer_code(result["code"])
    assert code["role"] == "client"
    assert result["protocol"] == "trojan"

    inspected = client.post(
        "/api/proxy-transfer/inspect",
        json={"transfer_id": code["transfer_id"], "token": code["token"]},
    )
    assert inspected.status_code == 200, inspected.text
    assert inspected.json()["transfer"]["role"] == "client"
    assert inspected.json()["transfer"]["config"] == pair["client_config"]

    redeemed = client.post(
        "/api/proxy-transfer/consume",
        json={"transfer_id": code["transfer_id"], "token": code["token"]},
    )
    assert redeemed.status_code == 200, redeemed.text
    assert redeemed.json()["transfer"]["config"] == pair["client_config"]

    replay = client.post(
        "/api/proxy-transfer/consume",
        json={"transfer_id": code["transfer_id"], "token": code["token"]},
    )
    assert replay.status_code == 404


def test_import_registers_only_selected_endpoint_and_never_starts_core(tmp_path, monkeypatch) -> None:
    pair = make_pair("vmess", websocket=True)
    transfer = create_proxy_transfer(
        pair["client_config"],
        role="client",
        source_url=_source_url(),
        created_at=int(time.time()),
    )
    fetched: list[bool] = []
    registered: list[tuple[dict, str]] = []

    def fake_fetch(_code, *, consume=False, now_epoch=None):
        fetched.append(consume)
        return transfer["payload"]

    monkeypatch.setattr(main, "fetch_proxy_transfer_payload", fake_fetch)
    monkeypatch.setattr(main, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(main, "check_core_config_ports", lambda _config, _role: {"status": "clear"})
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda config, role: (
            registered.append((config, role))
            or {
                "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
                "config_sha256": "a" * 64,
                "nodes_sha256": "b" * 64,
                "node_count": len(config["nodes"]),
                "status": {"service": {"config_ready": True, "active_state": "inactive"}},
            }
        ),
    )
    monkeypatch.setattr(
        main,
        "run_core_service_action",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("import must not start Core")),
    )
    monkeypatch.setattr(app.state, "_test_auth_bypass", True, raising=False)
    client = TestClient(app)

    response = client.post(
        "/api/proxy-transfer/import",
        json={"code": transfer["code"], "listen_port": 1081},
    )
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["imported"] is True
    assert result["role"] == "client"
    assert result["protocol"] == "vmess-websocket"
    assert result["runtime_validation_skipped"] is True
    assert fetched == [False, True]

    imported, role = registered[0]
    assert role == "client"
    assert [node["type"] for node in imported["nodes"]] == [
        "TcpUdpListener", "Socks5Server", "VmessClient", "HttpClient", "TlsClient", "TcpConnector"
    ]
    assert imported["nodes"][0]["settings"] == {"address": "127.0.0.1", "port": 1081}
    assert "TcpListener" not in [node["type"] for node in imported["nodes"]]
    assert "key-file" not in json.dumps(imported)


def test_import_port_conflict_does_not_consume_or_register(tmp_path, monkeypatch) -> None:
    pair = make_pair("vless")
    transfer = create_proxy_transfer(
        pair["server_config"],
        role="server",
        source_url=_source_url(),
        created_at=int(time.time()),
    )
    fetched: list[bool] = []
    monkeypatch.setattr(
        main,
        "fetch_proxy_transfer_payload",
        lambda _code, *, consume=False, now_epoch=None: (fetched.append(consume) or transfer["payload"]),
    )
    monkeypatch.setattr(main, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(
        main,
        "check_core_config_ports",
        lambda _config, _role: {"status": "conflict", "conflicts": [{"port": 443}]},
    )
    monkeypatch.setattr(
        main,
        "register_core_config",
        lambda *_args: (_ for _ in ()).throw(AssertionError("conflicting port must not register")),
    )
    monkeypatch.setattr(app.state, "_test_auth_bypass", True, raising=False)
    client = TestClient(app)

    response = client.post(
        "/api/proxy-transfer/import",
        json={"code": transfer["code"], "listen_port": 4443},
    )
    assert response.status_code == 409
    assert fetched == [False]
    assert "remains unused" in response.json()["message"]
