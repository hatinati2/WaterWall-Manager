import json
from pathlib import Path


def test_catalog_contains_unique_documented_nodes() -> None:
    root = Path(__file__).resolve().parents[2]
    catalog_path = root / "catalog" / "waterwall-nodes.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))

    nodes = catalog["nodes"]
    names = [node["type"] for node in nodes]

    assert len(names) >= 80
    assert len(names) == len(set(names))
    assert all(node["documentation_url"].startswith("https://") for node in nodes)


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
