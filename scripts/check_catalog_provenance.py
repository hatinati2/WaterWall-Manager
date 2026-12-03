#!/usr/bin/env python3
"""Offline catalog provenance validation and read-only upstream drift reporting."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BLOB_RE = re.compile(r"^https://github\.com/([^/]+/[^/]+)/blob/([^/]+)/(.+)$")


class ProvenanceError(Exception):
    pass


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProvenanceError(f"Unable to read valid JSON from {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ProvenanceError(f"{path} must contain a JSON object")
    return value


def parse_blob(url: str) -> tuple[str, str, str] | None:
    match = BLOB_RE.fullmatch(url)
    return match.groups() if match else None


def main_pin(repo: str, manifest: dict[str, Any]) -> str | None:
    upstream = manifest.get("upstream_repositories", {})
    item = upstream.get(repo) if isinstance(upstream, dict) else None
    if isinstance(item, dict):
        return item.get("snapshot_commit")
    core = manifest.get("core_settings", {})
    if isinstance(core, dict) and core.get("implementation_repository") == repo:
        return core.get("implementation_commit")
    return None


def schema_source_urls(schema: dict[str, Any]) -> list[str]:
    metadata = schema.get("x-waterwall", {})
    if not isinstance(metadata, dict):
        return []
    urls: list[str] = []
    for field in ("source_url", "source_files"):
        value = metadata.get(field)
        if isinstance(value, str):
            urls.append(value)
        elif isinstance(value, list):
            urls.extend(item for item in value if isinstance(item, str))
    return urls


def schema_source_paths(schema: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str]]:
    result = []
    for url in schema_source_urls(schema):
        parsed = parse_blob(url)
        if parsed and main_pin(parsed[0], manifest):
            result.append((parsed[0], parsed[2]))
    return result


def check_local() -> tuple[list[str], dict[str, set[str]], list[str]]:
    errors: list[str] = []
    tracked: dict[str, set[str]] = {}
    version_skews: list[str] = []
    manifest = read_json(ROOT / "catalog/source-pins.json")
    inventory = read_json(ROOT / "catalog/waterwall-nodes.json")
    core = read_json(ROOT / "catalog/core-settings.schema.json")
    upstreams = manifest.get("upstream_repositories", {})
    for repo, item in upstreams.items():
        pin = item.get("snapshot_commit") if isinstance(item, dict) else None
        if not isinstance(pin, str) or not SHA_RE.fullmatch(pin):
            errors.append(f"{repo}: snapshot_commit must be a full 40-character SHA")

    docs_repo = "radkesvat/WaterWall-Docs"
    code_repo = "radkesvat/WaterWall"
    docs_pin = main_pin(docs_repo, manifest)
    code_pin = main_pin(code_repo, manifest)
    inv_meta = manifest.get("inventory", {})
    if inventory.get("source_commit_snapshot") != docs_pin:
        errors.append("Inventory documentation commit does not match source-pins.json")
    if inventory.get("core_source_commit_snapshot") != code_pin:
        errors.append("Inventory implementation commit does not match source-pins.json")
    if inventory.get("source_file") != inv_meta.get("source_path"):
        errors.append("Inventory source path does not match source-pins.json")
    if inventory.get("documentation_version") != inv_meta.get("source_documentation_version"):
        errors.append("Inventory documentation version does not match source-pins.json")

    source_nodes = inventory.get("nodes", [])
    entries = manifest.get("schemas", {}).get("entries", [])
    expected = manifest.get("schemas", {}).get("expected_count")
    inventory_map = {n.get("type"): n for n in source_nodes if isinstance(n, dict)}
    entry_map = {e.get("node_type"): e for e in entries if isinstance(e, dict)}
    if expected != 96 or len(source_nodes) != 96 or len(entries) != 96:
        errors.append("Inventory and schema manifest must each contain exactly 96 entries")
    if len(inventory_map) != len(source_nodes) or len(entry_map) != len(entries):
        errors.append("Duplicate or missing node type in inventory or schema manifest")
    if set(inventory_map) != set(entry_map):
        errors.append("The schema manifest does not cover exactly the 96 inventory node types")

    for node_type, node in inventory_map.items():
        entry = entry_map.get(node_type)
        if not entry:
            continue
        schema_rel = f"catalog/schemas/nodes/{node_type}.schema.json"
        if entry.get("schema_path") != schema_rel:
            errors.append(f"{node_type}: schema path mismatch")
            continue
        try:
            schema = read_json(ROOT / schema_rel)
        except ProvenanceError as exc:
            errors.append(str(exc))
            continue
        if schema.get("properties", {}).get("type", {}).get("const") != node_type:
            errors.append(f"{node_type}: JSON Schema type const does not match")
        if schema.get("x-waterwall", {}).get("node_type") != node_type:
            errors.append(f"{node_type}: x-waterwall node_type does not match")
        if entry.get("documentation_repository") != docs_repo or entry.get("documentation_commit") != docs_pin:
            errors.append(f"{node_type}: documentation commit is not pinned")
        if entry.get("implementation_repository") != code_repo or entry.get("implementation_commit") != code_pin:
            errors.append(f"{node_type}: implementation commit is not pinned")
        doc_path = f"docs/02-noderefs/{node_type}.mdx"
        if entry.get("documentation_path") != doc_path:
            errors.append(f"{node_type}: documentation path mismatch")
        expected_doc_url = f"https://github.com/{docs_repo}/blob/{docs_pin}/{doc_path}"
        if node.get("documentation_source_url") != expected_doc_url:
            errors.append(f"{node_type}: documentation_source_url is not immutable")
        if node.get("documentation_source_commit") != docs_pin:
            errors.append(f"{node_type}: documentation_source_commit mismatch")
        if node.get("source_url") != entry.get("inventory_source_url"):
            errors.append(f"{node_type}: inventory source URL mismatch")
        parsed = parse_blob(str(node.get("source_url", "")))
        if not parsed or parsed[1] == "main" or parsed[1] != main_pin(parsed[0], manifest):
            errors.append(f"{node_type}: inventory source URL is not pinned to its upstream commit")
        elif parsed:
            tracked.setdefault(parsed[0], set()).add(parsed[2])
        for source_url in schema_source_urls(schema):
            parsed_source = parse_blob(source_url)
            if parsed_source is None:
                errors.append(f"{node_type}: schema source reference is not a GitHub blob URL")
                continue
            source_repo, source_ref, source_path = parsed_source
            if main_pin(source_repo, manifest) is None:
                errors.append(f"{node_type}: schema source repository {source_repo} has no pinned commit")
                continue
            if source_ref != "main" and not SHA_RE.fullmatch(source_ref):
                errors.append(f"{node_type}: schema source reference is neither main nor a full commit SHA")
            tracked.setdefault(source_repo, set()).add(source_path)
        tracked.setdefault(docs_repo, set()).add(doc_path)

        schema_version = schema.get("x-waterwall", {}).get("documentation_version")
        inventory_version = entry.get("inventory_documentation_version")
        if node.get("schema_documentation_version") != inventory_version:
            errors.append(f"{node_type}: inventory documentation version differs from source-pins.json")
        if schema_version is not None and (not isinstance(schema_version, int) or isinstance(schema_version, bool)):
            errors.append(f"{node_type}: schema documentation version must be an integer")
        if inventory_version is not None and (not isinstance(inventory_version, int) or isinstance(inventory_version, bool)):
            errors.append(f"{node_type}: inventory documentation version must be an integer")
        if schema_version is not None and inventory_version is not None and schema_version != inventory_version:
            version_skews.append(f"{node_type}: schema extraction v{schema_version}, inventory reference v{inventory_version}")

    # Verify the source-pinned layer contract table and include its actual
    # implementation/documentation inputs in weekly drift tracking.
    layer_meta = manifest.get("node_layer_contracts", {})
    layer_path = layer_meta.get("path") if isinstance(layer_meta, dict) else None
    if not isinstance(layer_path, str) or not layer_path:
        errors.append("node_layer_contracts.path must identify the layer contract registry")
    else:
        try:
            layer_registry = read_json(ROOT / layer_path)
        except ProvenanceError as exc:
            errors.append(str(exc))
            layer_registry = {}
        layer_source = layer_registry.get("source", {})
        if not isinstance(layer_source, dict):
            layer_source = {}
            errors.append("Layer contract registry source metadata must be an object")
        layer_contracts = layer_registry.get("contracts", {})
        if not isinstance(layer_contracts, dict):
            errors.append("Layer contract registry contracts must be an object")
            layer_contracts = {}
        expected_layer_count = layer_meta.get("expected_count")
        if expected_layer_count != 96 or len(layer_contracts) != expected_layer_count:
            errors.append("Layer contract registry must contain exactly 96 entries")
        if set(layer_contracts) != set(inventory_map):
            errors.append("Layer contract registry must cover exactly the node inventory")
        if (
            layer_source.get("repository") != layer_meta.get("source_repository")
            or layer_source.get("commit") != layer_meta.get("source_commit")
            or layer_meta.get("source_repository") != code_repo
            or layer_meta.get("source_commit") != code_pin
        ):
            errors.append("Layer contract implementation source does not match source-pins.json")
        docs_pin_for_layers = main_pin(docs_repo, manifest)
        if (
            layer_meta.get("documentation_repository") != docs_repo
            or layer_meta.get("documentation_commit") != docs_pin_for_layers
        ):
            errors.append("Layer contract documentation source does not match source-pins.json")
        for node_type, contract in layer_contracts.items():
            if not isinstance(contract, dict):
                errors.append(f"{node_type}: layer contract must be an object")
                continue
            source_path = contract.get("source_path")
            source_kind = contract.get("source_kind")
            if not isinstance(source_path, str) or not source_path:
                errors.append(f"{node_type}: layer contract source_path is missing")
                continue
            if source_kind == "pinned_implementation":
                if not source_path.startswith("tunnels/") or not source_path.endswith("/instance/node.c"):
                    errors.append(f"{node_type}: implementation layer source path is not a node.c file")
                tracked.setdefault(code_repo, set()).add(source_path)
            elif source_kind == "official_documentation":
                if not source_path.startswith("docs/02-noderefs/") or not source_path.endswith(".mdx"):
                    errors.append(f"{node_type}: documentation layer source path is not a node reference")
                tracked.setdefault(docs_repo, set()).add(source_path)
            else:
                errors.append(f"{node_type}: unknown layer contract source kind")

            dynamic_sources = contract.get("dynamic_source_paths", [])
            if not isinstance(dynamic_sources, list):
                errors.append(f"{node_type}: dynamic_source_paths must be an array")
                dynamic_sources = []
            if bool(contract.get("dynamic")) != bool(dynamic_sources):
                errors.append(f"{node_type}: dynamic rule metadata and source paths must be declared together")
            for dynamic_path in dynamic_sources:
                if (
                    not isinstance(dynamic_path, str)
                    or not dynamic_path.startswith("tunnels/")
                    or not dynamic_path.endswith((".c", ".h"))
                ):
                    errors.append(f"{node_type}: invalid dynamic implementation source path")
                    continue
                tracked.setdefault(code_repo, set()).add(dynamic_path)

        dynamic_count = sum(
            1 for item in layer_contracts.values() if isinstance(item, dict) and item.get("dynamic")
        )
        if dynamic_count != layer_meta.get("dynamic_contract_count"):
            errors.append("Layer contract dynamic-node count does not match source-pins.json")

        dynamic_sources = layer_meta.get("dynamic_layer_contract_source_paths", [])
        if not isinstance(dynamic_sources, list) or not dynamic_sources:
            errors.append("Layer contract dynamic source paths must be a non-empty list")
        else:
            if len(set(item for item in dynamic_sources if isinstance(item, str))) != len(dynamic_sources):
                errors.append("Layer contract dynamic source paths must not contain duplicates")
            for source_path in dynamic_sources:
                if (
                    not isinstance(source_path, str)
                    or not source_path
                    or not source_path.startswith("tunnels/")
                    or not source_path.endswith("/instance/create.c")
                       and not source_path.endswith("/instance/chain.c")
                ):
                    errors.append("Layer contract dynamic source path is invalid")
                    continue
                tracked.setdefault(code_repo, set()).add(source_path)

        relation_sources = layer_meta.get("registered_relation_source_paths", [])
        if not isinstance(relation_sources, list) or not relation_sources:
            errors.append("Layer contract registered relation source paths must be a non-empty list")
        else:
            if len(set(item for item in relation_sources if isinstance(item, str))) != len(relation_sources):
                errors.append("Layer contract registered relation source paths must not contain duplicates")
            for source_path in relation_sources:
                if (
                    not isinstance(source_path, str)
                    or not source_path
                    or not (source_path.startswith("ww/") or source_path.startswith("tunnels/"))
                    or not source_path.endswith((".c", ".h"))
                ):
                    errors.append("Layer contract registered relation source path is invalid")
                    continue
                tracked.setdefault(code_repo, set()).add(source_path)

    tracked.setdefault(docs_repo, set()).add(inv_meta.get("source_path", ""))
    core_meta = manifest.get("core_settings", {})
    tracked.setdefault(docs_repo, set()).add(core_meta.get("documentation_path", ""))
    tracked.setdefault(code_repo, set()).add("CMakeLists.txt")
    tracked[code_repo].add("core/")

    expected_core_source = (
        f"https://github.com/{core_meta.get('documentation_repository')}/blob/"
        f"{core_meta.get('documentation_commit')}/{core_meta.get('documentation_path')}"
    )
    if core.get("source") != expected_core_source:
        errors.append("Core Settings source URL is not pinned")
    checks = {
        "source_commit": "documentation_commit",
        "source_path": "documentation_path",
        "source_documentation_version": "documentation_version",
        "core_source_commit": "implementation_commit",
        "core_source_version": "implementation_version",
    }
    for field, manifest_field in checks.items():
        if core.get(field) != core_meta.get(manifest_field):
            errors.append(f"Core Settings {field} does not match source-pins.json")
    if not SHA_RE.fullmatch(str(core_meta.get("implementation_commit", ""))):
        errors.append("Core Settings implementation commit is not a full SHA")

    return errors, tracked, version_skews


def api_json(url: str) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "WaterWall-Manager-catalog-provenance",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise ProvenanceError(f"GitHub API request failed: {exc}") from exc
    if not isinstance(result, dict):
        raise ProvenanceError("GitHub API returned an unexpected response")
    return result


def check_upstream(tracked: dict[str, set[str]]) -> None:
    manifest = read_json(ROOT / "catalog/source-pins.json")
    targets = [
        ("WaterWall-Docs node and Core Settings references", "radkesvat/WaterWall-Docs",
         manifest["upstream_repositories"]["radkesvat/WaterWall-Docs"]["snapshot_commit"]),
        ("WaterWall node implementation references", "radkesvat/WaterWall",
         manifest["upstream_repositories"]["radkesvat/WaterWall"]["snapshot_commit"]),
        ("WaterWall Core Settings implementation baseline 1.6.1", "radkesvat/WaterWall",
         manifest["core_settings"]["implementation_commit"]),
    ]
    heads: dict[str, str] = {}
    rows: list[str] = []
    review: list[str] = []
    for label, repo, pin in targets:
        if repo not in heads:
            head_data = api_json(f"https://api.github.com/repos/{repo}/commits/main")
            heads[repo] = str(head_data.get("sha", ""))
            if not SHA_RE.fullmatch(heads[repo]):
                raise ProvenanceError(f"GitHub did not return a valid main commit for {repo}")
        head = heads[repo]
        if head == pin:
            rows.append(f"| {label} | {pin[:12]} | {head[:12]} | up to date | no |")
            continue
        comparison = api_json(f"https://api.github.com/repos/{repo}/compare/{pin}...{head}")
        files = comparison.get("files")
        names = [f.get("filename") for f in files if isinstance(f, dict) and isinstance(f.get("filename"), str)] if isinstance(files, list) else []
        relevant: list[str] = []
        for name in names:
            if name in tracked.get(repo, set()) or any(p.endswith("/") and name.startswith(p) for p in tracked.get(repo, set())):
                relevant.append(name)
        truncated = files is None or bool(comparison.get("too_large"))
        status = comparison.get("status", "unknown")
        ahead = comparison.get("ahead_by", "?")
        flag = "review" if relevant or truncated else "upstream advanced"
        rows.append(f"| {label} | {pin[:12]} | {head[:12]} | {status}, ahead {ahead}, {len(names)} files | {flag} |")
        if relevant:
            review.append(f"{label}: tracked paths changed: " + ", ".join(relevant[:20]))
        elif truncated:
            review.append(f"{label}: compare file list was truncated; manual review is required.")
        else:
            review.append(f"{label}: upstream advanced, but no tracked path was returned by compare.")

    report = [
        "# WaterWall catalog provenance drift report",
        "",
        "| Source snapshot | Pinned commit | Current main | Compare | Review status |",
        "|---|---|---|---|---|",
        *rows,
        "",
        "An upstream commit advance does not automatically imply a schema change. Review tracked source paths before updating the catalog. This check is read-only and does not execute or validate an installed WaterWall binary.",
    ]
    if review:
        report.extend(["", "## Review items", "", *[f"- {line}" for line in review]])
        print("::warning::Upstream source drift or an incomplete compare result needs review.")
    else:
        report.extend(["", "No tracked source-path changes were detected."])
    text = "\n".join(report) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-upstream", action="store_true", help="Compare pinned commits with upstream main")
    args = parser.parse_args()
    try:
        errors, tracked, version_skews = check_local()
        if errors:
            print("Catalog provenance check failed:", file=sys.stderr)
            for error in errors:
                print(f"- {error}", file=sys.stderr)
            return 1
        count = len(read_json(ROOT / "catalog/source-pins.json")["schemas"]["entries"])
        print(f"Catalog provenance OK: {count} schema pins and Core Settings source metadata.")
        if version_skews:
            print(f"Notice: {len(version_skews)} schema documentation-version differences are preserved for review:")
            for item in version_skews:
                print(f"  - {item}")
        if args.check_upstream:
            check_upstream(tracked)
        return 0
    except ProvenanceError as exc:
        print(f"Catalog provenance error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
