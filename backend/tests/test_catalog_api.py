from fastapi.testclient import TestClient

from waterwall_manager.main import app

client = TestClient(app)


def test_catalog_summary_reports_source_and_family_counts() -> None:
    response = client.get("/api/catalog/summary")
    assert response.status_code == 200
    payload = response.json()
    assert payload["node_count"] == 96
    assert payload["family_count"] >= 8
    assert payload["schema_extracted_count"] == 86
    assert payload["schema_runtime_verified_count"] == 0
    assert payload["runtime_probe_required"] is True


def test_catalog_nodes_can_be_filtered_and_paged() -> None:
    response = client.get("/api/catalog/nodes", params={"family": "stream-io", "page_size": 2})
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] >= 5
    assert len(payload["items"]) == 2
    assert all(item["family"] == "stream-io" for item in payload["items"])
    assert payload["page"] == 1
    assert payload["page_size"] == 2


def test_catalog_node_lookup_is_case_insensitive() -> None:
    response = client.get("/api/catalog/nodes/tcplistener")
    assert response.status_code == 200
    assert response.json()["type"] == "TcpListener"


def test_unknown_catalog_node_returns_404() -> None:
    response = client.get("/api/catalog/nodes/DefinitelyNotARealNode")
    assert response.status_code == 404


def test_core_settings_catalog_exposes_all_sections() -> None:
    response = client.get("/api/catalog/core-settings")
    assert response.status_code == 200
    payload = response.json()
    assert payload["required"] == ["configs"]
    assert {"configs", "log", "misc", "dns"} <= set(payload["top_level"])
    assert "workers" in payload["misc"]
    assert "domain-strategy" in payload["dns"]


def test_legacy_nodes_are_separate_from_current_inventory() -> None:
    response = client.get("/api/catalog/legacy")
    assert response.status_code == 200
    items = response.json()["items"]
    assert isinstance(items, list)
    names = {item["type"] for item in items}
    assert "UdpStatelessSocket" not in names
    assert "WireGuardDevice" in names



def test_keepalive_catalog_nodes_expose_extracted_schema_metadata() -> None:
    expected_versions = {"KeepAliveClient": 156, "KeepAliveServer": 155}
    for node_type, version in expected_versions.items():
        response = client.get(f"/api/catalog/nodes/{node_type}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_status"] == "reference-extracted"
        assert payload["schema_documentation_version"] == version


def test_connection_fisher_catalog_nodes_expose_extracted_schema_metadata() -> None:
    expected_versions = {"ConnectionFisherClient": 153, "ConnectionFisherServer": 153}
    for node_type, version in expected_versions.items():
        response = client.get(f"/api/catalog/nodes/{node_type}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_status"] == "reference-extracted"
        assert payload["schema_documentation_version"] == version


def test_blackhole_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/BlackHole")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154


def test_speed_limit_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/SpeedLimit")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 153


def test_disturber_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/Disturber")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154


def test_packet_counter_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/PacketCounter")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154


def test_packet_split_stream_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/PacketSplitStream")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 153


def test_ip_overrider_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/IpOverrider")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 153


def test_wireguard_catalog_nodes_expose_extracted_schema_metadata() -> None:
    expected_versions = {"WireGuardClient": 165, "WireGuardServer": 165}
    for node_type, version in expected_versions.items():
        response = client.get(f"/api/catalog/nodes/{node_type}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_status"] == "reference-extracted"
        assert payload["schema_documentation_version"] == version


def test_tun_device_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/TunDevice")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 170


def test_raw_socket_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/RawSocket")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 164


def test_router_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/Router")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 161


def test_sniff_router_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/SniffRouter")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 155


def test_connection_to_packets_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/ConnectionToPackets")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 163


def test_packets_to_connection_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/PacketsToConnection")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 164


def test_bridge_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/Bridge")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154


def test_soft_ip_limiter_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/SoftIpLimiter")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154


def test_http_proxy_catalog_nodes_expose_extracted_schema_metadata() -> None:
    expected_versions = {"HttpProxyClient": 4, "HttpProxyServer": 4}
    for node_type, version in expected_versions.items():
        response = client.get(f"/api/catalog/nodes/{node_type}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_status"] == "reference-extracted"
        assert payload["schema_documentation_version"] == version


def test_bgp4_client_catalog_node_exposes_extracted_schema_metadata() -> None:
    response = client.get("/api/catalog/nodes/Bgp4Client")
    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_status"] == "reference-extracted"
    assert payload["schema_documentation_version"] == 154

def test_deprecated_udp_stateless_socket_remains_catalogued_but_not_recommended() -> None:
    response = client.get("/api/catalog/nodes/UdpStatelessSocket")
    assert response.status_code == 200
    payload = response.json()
    assert payload["lifecycle_status"] == "deprecated"
    assert payload["recommended_for_new_configs"] is False
    assert "DEPRECATED" in payload["description"]


def test_speedtest_catalog_nodes_expose_source_schema_metadata() -> None:
    for node_type, paired_node in (
        ("SpeedTestClient", "SpeedTestServer"),
        ("SpeedTestServer", "SpeedTestClient"),
    ):
        response = client.get(f"/api/catalog/nodes/{node_type}")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_status"] == "reference-extracted"
        assert payload["schema_documentation_version"] == 153
        assert payload["paired_node"] == paired_node
