"""Read-only access to the versioned WaterWall reference catalogs.

The catalog is metadata, not proof that a node or setting is supported by the
WaterWall binary installed on a particular host. Runtime capability probing is
a separate deployment gate.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CATALOG_DIR = REPOSITORY_ROOT / "catalog"


class CatalogError(RuntimeError):
    """Raised when a checked-in reference catalog is missing or malformed."""


@lru_cache(maxsize=4)
def _load_json(filename: str) -> dict[str, Any]:
    # Only filenames selected by the functions below are accepted; callers
    # cannot supply arbitrary paths.
    path = CATALOG_DIR / filename
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CatalogError(f"Unable to load reference catalog: {filename}") from exc
    if not isinstance(value, dict):
        raise CatalogError(f"Reference catalog must contain a JSON object: {filename}")
    return value


@lru_cache(maxsize=1)
def get_node_catalog() -> dict[str, Any]:
    catalog = _load_json("waterwall-nodes.json")
    nodes = catalog.get("nodes")
    if not isinstance(nodes, list):
        raise CatalogError("waterwall-nodes.json is missing its nodes array")

    seen: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            raise CatalogError("Every node catalog entry must be an object")
        node_type = node.get("type")
        if not isinstance(node_type, str) or not node_type:
            raise CatalogError("Every node catalog entry must have a non-empty type")
        if node_type in seen:
            raise CatalogError(f"Duplicate WaterWall node type in catalog: {node_type}")
        seen.add(node_type)
        if not isinstance(node.get("family"), str):
            raise CatalogError(f"Node {node_type} is missing its family")
        if not isinstance(node.get("documentation_url"), str):
            raise CatalogError(f"Node {node_type} is missing its documentation URL")
    return catalog


@lru_cache(maxsize=1)
def get_core_settings_catalog() -> dict[str, Any]:
    schema = _load_json("core-settings.schema.json")
    if not isinstance(schema.get("top_level"), dict):
        raise CatalogError("core-settings.schema.json is missing top_level metadata")
    if not isinstance(schema.get("misc"), dict) or not isinstance(schema.get("dns"), dict):
        raise CatalogError("core-settings.schema.json is missing misc/dns metadata")
    return schema


def get_catalog_summary() -> dict[str, Any]:
    catalog = get_node_catalog()
    nodes = catalog["nodes"]
    family_counts: dict[str, int] = {}
    for node in nodes:
        family = node["family"]
        family_counts[family] = family_counts.get(family, 0) + 1

    return {
        "catalog_name": catalog.get("catalog_name"),
        "documentation_version": catalog.get("documentation_version"),
        "source_repository": catalog.get("source_repository"),
        "source_file": catalog.get("source_file"),
        "node_count": len(nodes),
        "family_count": len(family_counts),
        "families": [
            {"name": name, "count": count}
            for name, count in sorted(family_counts.items())
        ],
        "legacy_count": len(catalog.get("legacy_or_unlisted_types", [])),
        "developer_scaffold_count": len(catalog.get("developer_scaffolds", [])),
        "schema_extracted_count": sum(
            1 for node in nodes if node.get("schema_status") == "reference-extracted"
        ),
        "schema_runtime_verified_count": sum(
            1 for node in nodes if node.get("schema_status") == "verified"
        ),
        "runtime_probe_required": True,
    }


def list_catalog_nodes(
    *,
    query: str = "",
    family: str | None = None,
    page: int = 1,
    page_size: int = 100,
) -> dict[str, Any]:
    catalog = get_node_catalog()
    normalized_query = query.strip().casefold()
    normalized_family = family.strip().casefold() if family else None

    filtered = []
    for node in catalog["nodes"]:
        if normalized_family and node["family"].casefold() != normalized_family:
            continue
        searchable = " ".join(
            str(node.get(key) or "")
            for key in ("type", "family", "description", "common_placement", "paired_node")
        ).casefold()
        if normalized_query and normalized_query not in searchable:
            continue
        filtered.append(node)

    total = len(filtered)
    start = (page - 1) * page_size
    return {
        "items": filtered[start : start + page_size],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }


def get_catalog_node(node_type: str) -> dict[str, Any] | None:
    target = node_type.casefold()
    return next(
        (node for node in get_node_catalog()["nodes"] if node["type"].casefold() == target),
        None,
    )


def get_legacy_nodes() -> list[dict[str, Any]]:
    legacy_types = get_node_catalog().get("legacy_or_unlisted_types", [])
    return [
        item if isinstance(item, dict) else {"type": item}
        for item in legacy_types
    ]