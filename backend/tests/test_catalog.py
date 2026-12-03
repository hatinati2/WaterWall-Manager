import json
from pathlib import Path


def test_catalog_contains_unique_documented_nodes() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog_path = root / "catalog" / "waterwall-nodes.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))

    nodes = catalog["nodes"]
    names = [node["type"] for node in nodes]

    assert len(names) == 96
    assert len(names) == len(set(names))
    assert all(node["documentation_url"].startswith("https://") for node in nodes)
    assert sum(node.get("schema_status") == "reference-extracted" for node in nodes) == 88
    deprecated = next(node for node in nodes if node["type"] == "UdpStatelessSocket")
    assert deprecated["lifecycle_status"] == "deprecated"
    assert deprecated["recommended_for_new_configs"] is False
    assert "UdpStatelessSocket" not in {
        item if isinstance(item, str) else item["type"]
        for item in catalog.get("legacy_or_unlisted_types", [])
    }
    assert catalog["source_commit_snapshot"] == "1ce8d08171ffc73bb22db2988fb151a757b80e53"
    assert catalog["core_repository_commit"] == "560377f5f07d4617e86f84649c04755edcd9f031"


def test_paired_nodes_exist_in_catalog() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    names = {node["type"] for node in catalog["nodes"]}

    for node in catalog["nodes"]:
        paired = node["paired_node"]
        if paired is not None:
            assert paired in names



def test_keepalive_inventory_nodes_reference_extracted_schemas() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    expected_versions = {"KeepAliveClient": 156, "KeepAliveServer": 155}
    selected = {
        node["type"]: node
        for node in catalog["nodes"]
        if node["type"] in expected_versions
    }

    assert set(selected) == set(expected_versions)
    for node_type, version in expected_versions.items():
        assert selected[node_type]["schema_status"] == "reference-extracted"
        assert selected[node_type]["schema_documentation_version"] == version


def test_connection_fisher_inventory_nodes_reference_extracted_schemas() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    expected_versions = {"ConnectionFisherClient": 153, "ConnectionFisherServer": 153}
    selected = {
        node["type"]: node
        for node in catalog["nodes"]
        if node["type"] in expected_versions
    }

    assert set(selected) == set(expected_versions)
    for node_type, version in expected_versions.items():
        assert selected[node_type]["schema_status"] == "reference-extracted"
        assert selected[node_type]["schema_documentation_version"] == version


def test_blackhole_inventory_references_its_extracted_terminal_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "BlackHole")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154


def test_speed_limit_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "SpeedLimit")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 153


def test_disturber_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "Disturber")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154


def test_packet_counter_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "PacketCounter")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154


def test_packet_split_stream_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "PacketSplitStream")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 153


def test_ip_overrider_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "IpOverrider")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 153


def test_wireguard_inventory_nodes_reference_extracted_schemas() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    expected_versions = {"WireGuardClient": 165, "WireGuardServer": 165}
    selected = {
        node["type"]: node
        for node in catalog["nodes"]
        if node["type"] in expected_versions
    }

    assert set(selected) == set(expected_versions)
    for node_type, version in expected_versions.items():
        assert selected[node_type]["schema_status"] == "reference-extracted"
        assert selected[node_type]["schema_documentation_version"] == version


def test_tun_device_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "TunDevice")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 170


def test_raw_socket_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "RawSocket")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 164


def test_router_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "Router")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 161


def test_sniff_router_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "SniffRouter")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 155


def test_connection_to_packets_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "ConnectionToPackets")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 163


def test_packets_to_connection_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "PacketsToConnection")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 164


def test_bridge_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "Bridge")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154


def test_soft_ip_limiter_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "SoftIpLimiter")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154


def test_http_proxy_inventory_nodes_reference_extracted_schemas() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    expected_versions = {"HttpProxyClient": 4, "HttpProxyServer": 4}
    selected = {
        node["type"]: node
        for node in catalog["nodes"]
        if node["type"] in expected_versions
    }

    assert set(selected) == set(expected_versions)
    for node_type, version in expected_versions.items():
        assert selected[node_type]["schema_status"] == "reference-extracted"
        assert selected[node_type]["schema_documentation_version"] == version


def test_bgp4_client_inventory_references_its_extracted_schema() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    node = next(item for item in catalog["nodes"] if item["type"] == "Bgp4Client")

    assert node["schema_status"] == "reference-extracted"
    assert node["schema_documentation_version"] == 154

def test_speedtest_inventory_nodes_reference_source_derived_schemas() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog = json.loads(
        (root / "catalog" / "waterwall-nodes.json").read_text(encoding="utf-8")
    )
    expected_versions = {"SpeedTestClient": 153, "SpeedTestServer": 153}
    selected = {
        node["type"]: node
        for node in catalog["nodes"]
        if node["type"] in expected_versions
    }

    assert set(selected) == set(expected_versions)
    for node_type, version in expected_versions.items():
        assert selected[node_type]["schema_status"] == "reference-extracted"
        assert selected[node_type]["schema_documentation_version"] == version
        assert selected[node_type]["paired_node"] in expected_versions
