import json
from pathlib import Path

from waterwall_manager.graph_validator import validate_config_graph

EXAMPLES_DIR = Path(__file__).resolve().parent / "fixtures" / "waterwall_examples"


def _load(name: str) -> dict:
    return json.loads((EXAMPLES_DIR / f"{name}.json").read_text(encoding="utf-8"))


def test_official_wireguard_connection_mode_has_separate_data_and_account_control_chains() -> None:
    client = _load("wireguard-client")
    server = _load("wireguard-connection-server")

    client_result = validate_config_graph(client)
    server_result = validate_config_graph(server)

    assert client_result["valid"] is True, (client_result["errors"], client_result["warnings"])
    assert server_result["valid"] is True, (server_result["errors"], server_result["warnings"])

    nodes = {node["name"]: node for node in server["nodes"]}
    wireguard = nodes["vpn"]
    auth_client = nodes["accounts"]
    auth_server = nodes["database"]

    assert wireguard["type"] == "WireGuardServer"
    assert wireguard["settings"]["mode"] == "connection"
    assert wireguard["settings"]["auth-client-node-name"] == auth_client["name"]
    assert "peers" not in wireguard["settings"]
    assert wireguard["next"] == "inner"
    assert auth_client["type"] == "AuthenticationClient"
    assert auth_client["next"] == auth_server["name"]
    assert auth_server["type"] == "AuthenticationServer"
    assert "next" not in auth_server

    auth_client_settings = auth_client["settings"]
    auth_server_entry = auth_server["settings"]["auth-clients"][0]
    assert auth_client_settings["name"] == auth_server_entry["name"]
    assert auth_client_settings["secret"] == auth_server_entry["secret"]
    assert auth_server_entry["allow-user-pull"] is True
    assert auth_server_entry["allow-user-write"] is False

    transitions = server_result["connection_checks"]
    wireguard_outbound = next(
        item for item in transitions
        if item.get("from_type") == "WireGuardServer"
        and item.get("to_type") == "TcpUdpConnector"
    )
    assert wireguard_outbound["status"] == "compatible"
    assert server_result["runtime_validation_required"] is True


def test_wireguard_connection_mode_rejects_static_peer_records() -> None:
    server = _load("wireguard-connection-server")
    wireguard = next(node for node in server["nodes"] if node["type"] == "WireGuardServer")
    wireguard["settings"]["peers"] = [
        {
            "publickey": "GnRcOavdc180YrXak138cZxWlMoEUZL0Mg/ZyWhLBgo=",
            "allowedips": "10.50.0.5/32",
        }
    ]

    result = validate_config_graph(server)

    assert result["valid"] is False
    assert result["schema_nodes_checked"] == result["node_count"]
    assert result["runtime_validation_required"] is True
