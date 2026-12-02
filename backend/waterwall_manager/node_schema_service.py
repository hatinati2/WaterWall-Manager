"""Versioned JSON Schemas and validation for WaterWall node configurations.

Schemas are extracted from the official per-node documentation. Passing this
validator does not prove that the local WaterWall binary includes that node or
supports the requested feature; the runtime capability probe is a separate gate.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import math
import re
import socket
import uuid as uuidlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from waterwall_manager.catalog_service import CatalogError, get_node_catalog

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
NODE_SCHEMA_DIR = REPOSITORY_ROOT / "catalog" / "schemas" / "nodes"
NODE_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
SUPPORTED_SCHEMA_TYPES = {
    "TcpListener",
    "UdpListener",
    "TcpConnector",
    "UdpConnector",
    "EncryptionClient",
    "EncryptionServer",
    "MuxClient",
    "MuxServer",
    "HeaderClient",
    "HeaderServer",
    "Socks5Client",
    "Socks5Server",
    "VlessClient",
    "VlessServer",
    "VmessClient",
    "VmessServer",
    "TrojanClient",
    "TrojanServer",
    "HttpClient",
    "HttpServer",
    "TlsClient",
    "TlsServer",
    "RealityClient",
    "RealityServer",
    "QuicClient",
    "QuicServer",
    "KcpClient",
    "KcpServer",
    "UdpOverTcpClient",
    "UdpOverTcpServer",
    "WireGuardClient",
    "WireGuardServer",
    "TunDevice",
    "RawSocket",
    "Router",
    "SniffRouter",
    "ConnectionToPackets",
    "PacketsToConnection",
    "Bridge",
    "SoftIpLimiter",
    "HttpProxyClient",
    "HttpProxyServer",
    "Bgp4Client",
}


class NodeSchemaError(RuntimeError):
    """Raised when a checked-in node schema cannot be loaded or validated."""


def _safe_schema_path(node_type: str) -> Path:
    if not NODE_TYPE_PATTERN.fullmatch(node_type):
        raise NodeSchemaError("Invalid WaterWall node type identifier")
    return NODE_SCHEMA_DIR / f"{node_type}.schema.json"


@lru_cache(maxsize=64)
def get_node_schema(node_type: str) -> dict[str, Any] | None:
    path = _safe_schema_path(node_type)
    if not path.is_file():
        return None
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NodeSchemaError(f"Unable to load schema for {node_type}") from exc
    if not isinstance(schema, dict) or schema.get("x-waterwall", {}).get("node_type") != node_type:
        raise NodeSchemaError(f"Schema identity mismatch for {node_type}")
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # jsonschema.SchemaError; keep the boundary defensive.
        raise NodeSchemaError(f"Invalid JSON Schema for {node_type}") from exc
    return schema


def list_node_schemas() -> dict[str, Any]:
    try:
        nodes = get_node_catalog()["nodes"]
    except CatalogError as exc:
        raise NodeSchemaError("WaterWall node catalog is unavailable") from exc

    items: list[dict[str, Any]] = []
    for node in nodes:
        node_type = node["type"]
        schema = get_node_schema(node_type)
        if schema is None:
            continue
        metadata = schema.get("x-waterwall", {})
        items.append(
            {
                "type": node_type,
                "family": node["family"],
                "paired_node": metadata.get("paired_node", node.get("paired_node")),
                "documentation_version": metadata.get("documentation_version"),
                "schema_status": metadata.get("schema_status", "unknown"),
                "runtime_support": metadata.get("runtime_support", "must-probe-installed-build"),
                "schema_url": f"/api/catalog/schemas/{node_type}",
            }
        )
    return {
        "items": items,
        "schema_count": len(items),
        "catalog_node_count": len(nodes),
        "runtime_probe_required": True,
    }


def _issue(path: list[Any], message: str) -> dict[str, str]:
    location = ".".join(str(part) for part in path if part != "$")
    return {"path": location, "message": message}


def _validator_for(schema: dict[str, Any]) -> Draft202012Validator:
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_node_config(node_type: str, node_obj: dict[str, Any]) -> dict[str, Any]:
    schema = get_node_schema(node_type)
    if schema is None:
        raise KeyError(node_type)

    validator = _validator_for(schema)
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    for error in validator.iter_errors(node_obj):
        errors.append(_issue(list(error.absolute_path), error.message))

    # Additional semantic checks derived from x-waterwall-validation notes.
    settings = node_obj.get("settings")
    if isinstance(settings, dict):
        if node_type in {"WireGuardClient", "WireGuardServer"}:
            privatekey = settings.get("privatekey")
            if isinstance(privatekey, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", privatekey):
                errors.append(_issue(["settings", "privatekey"], "WireGuard private key must be canonical Base64 of 32 bytes (44 chars ending in =)"))
            peers = settings.get("peers")
            if isinstance(peers, list):
                for idx, peer in enumerate(peers):
                    if isinstance(peer, dict):
                        pk = peer.get("publickey")
                        if isinstance(pk, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pk):
                            errors.append(_issue(["settings", "peers", idx, "publickey"], "WireGuard public key must be canonical Base64 of 32 bytes (44 chars ending in =)"))
                        psk = peer.get("presharedkey")
                        if isinstance(psk, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", psk):
                            errors.append(_issue(["settings", "peers", idx, "presharedkey"], "WireGuard preshared key must be canonical Base64 of 32 bytes (44 chars ending in =)"))

        if node_type == "WireGuardClient":
            if isinstance(peers, list) and len(peers) != 1:
                errors.append(_issue(["settings", "peers"], "WireGuardClient peers array must contain exactly one peer"))

        if node_type == "WireGuardServer":
            mode = settings.get("mode")
            if mode == "packet" and not isinstance(peers, list):
                errors.append(_issue(["settings", "peers"], "WireGuardServer packet mode requires non-empty peers array"))
            if mode == "connection" and isinstance(peers, list) and len(peers) > 0:
                errors.append(_issue(["settings", "peers"], "WireGuardServer connection mode must not contain peers"))
            if mode == "connection" and not settings.get("auth-client-node-name"):
                errors.append(_issue(["settings", "auth-client-node-name"], "WireGuardServer connection mode requires auth-client-node-name"))

        if node_type == "TunDevice":
            device_ip = settings.get("device-ip")
            if isinstance(device_ip, str) and not re.fullmatch(r"([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}", device_ip):
                errors.append(_issue(["settings", "device-ip"], "device-ip must be a valid IPv4 CIDR string (e.g., 10.10.0.1/24)"))
            dns = settings.get("dns")
            if isinstance(dns, list):
                for idx, entry in enumerate(dns):
                    if not isinstance(entry, str) or not re.fullmatch(r"([0-9]{1,3}\.){3}[0-9]{1,3}", entry):
                        errors.append(_issue(["settings", "dns", idx], "DNS entry must be a valid IPv4 address"))

        if node_type == "RawSocket":
            capture_ips = settings.get("capture-ips") or settings.get("capture-ip") or settings.get("listen-ips")
            if capture_ips is not None:
                cfm = settings.get("capture-filter-mode")
                if cfm != "source-ip":
                    errors.append(_issue(["settings", "capture-filter-mode"], "capture-filter-mode must be 'source-ip' when capture ranges are configured; 'dest-ip' is not implemented"))

        if node_type == "Router":
            rules = settings.get("rules")
            if isinstance(rules, list) and len(rules) == 0:
                warnings.append(_issue(["settings", "rules"], "Router with empty rules array is a configuration error"))
            for idx, rule in enumerate(rules) if isinstance(rules, list) else []:
                if not isinstance(rule, dict):
                    continue
                if "target" not in rule:
                    errors.append(_issue(["settings", "rules", idx], "Every rule must contain a 'target' (name of existing node, not the Router itself)"))
                condition_keys = set(rule.keys()) - {"target"}
                if not condition_keys:
                    errors.append(_issue(["settings", "rules", idx], "Every rule must contain at least one condition (conditions AND, rules first-match-wins)"))
                for cond in condition_keys:
                    if cond in ("source-ips", "destination-ip"):
                        vals = rule[cond]
                        if isinstance(vals, list):
                            for v in vals:
                                if isinstance(v, str) and v.startswith("geoip:") or v.startswith("!geoip:"):
                                    if not settings.get("geoip-db-path"):
                                        errors.append(_issue(["settings", "rules", idx, cond], f"geoip token requires geoip-db-path in settings"))
                    if cond in ("destination-domain",) and isinstance(vals, list):
                        for v in vals:
                            if isinstance(v, str) and v.startswith("geosite:"):
                                if not settings.get("geosite-db-path"):
                                    errors.append(_issue(["settings", "rules", idx, cond], f"geosite token requires geosite-db-path in settings"))
                    if cond == "protocol":
                        vals = rule[cond] if isinstance(rule[cond], list) else [rule[cond]]
                        for v in vals:
                            if v not in ("http1", "tls", "bittorrent"):
                                errors.append(_issue(["settings", "rules", idx, cond], f"protocol value '{v}' invalid; must be http1, tls, or bittorrent"))
                    if cond == "attributes":
                        vals = rule[cond] if isinstance(rule[cond], list) else [rule[cond]]
                        for v in vals:
                            if v != "http_upgrade_present":
                                errors.append(_issue(["settings", "rules", idx, cond], f"attributes value '{v}' invalid; only http_upgrade_present is supported"))
                    if cond == "line-mark" and isinstance(rule[cond], str):
                        if not re.fullmatch(r"[0-9a-fA-F]{32}", rule[cond]):
                            errors.append(_issue(["settings", "rules", idx, cond], "line-mark must be exactly 32 hex digits"))

        if node_type == "SniffRouter":
            routes = settings.get("routes")
            if isinstance(routes, list):
                for idx, route in enumerate(routes):
                    if not isinstance(route, dict):
                        continue
                    if "next" not in route and "target" not in route:
                        errors.append(_issue(["settings", "routes", idx], "Every route must contain 'next' (or 'target')"))
                    det = route.get("detection")
                    if det == "reverse" or (isinstance(det, list) and "reverse" in det):
                        if not settings.get("reverse-secret"):
                            errors.append(_issue(["settings", "routes", idx], "reverse detection requires reverse-secret in settings"))
            if isinstance(routes, list):
                for idx, route in enumerate(routes):
                    if not isinstance(route, dict):
                        continue
                    has_domain = "domains" in route or "domain" in route
                    det = route.get("detection")
                    is_reverse_only = det == "reverse" or (isinstance(det, list) and det == ["reverse"])
                    if not has_domain and not is_reverse_only:
                        errors.append(_issue(["settings", "routes", idx], "Route must have domain pattern(s) or detection: reverse"))

        if node_type == "SoftIpLimiter":
            identifier = settings.get("identifier")
            if identifier == "vless":
                pass
            elif identifier == "trojan":
                pass
            elif identifier is not None:
                errors.append(_issue(["settings", "identifier"], "identifier must be 'vless' or 'trojan'"))
            limit = settings.get("simultaneous-user-limit")
            if isinstance(limit, int) and not (1 <= limit <= 6):
                errors.append(_issue(["settings", "simultaneous-user-limit"], "simultaneous-user-limit must be 1-6"))
            tolerance = settings.get("tolerance-ms")
            if isinstance(tolerance, int) and tolerance < 1:
                errors.append(_issue(["settings", "tolerance-ms"], "tolerance-ms must be >= 1"))

        if node_type == "HttpProxyClient":
            if settings.get("mode") == "http":
                bm = settings.get("body-mode")
                if bm == "fixed" and "content-length" not in settings:
                    errors.append(_issue(["settings", "content-length"], "content-length required for body-mode: fixed"))
                if bm == "none" and "content-length" in settings:
                    errors.append(_issue(["settings", "content-length"], "content-length invalid with body-mode: none"))
                if settings.get("method") == "HEAD" and bm != "none":
                    errors.append(_issue(["settings", "body-mode"], "HEAD requires body-mode: none"))
            if "username" in settings and "password" not in settings:
                errors.append(_issue(["settings", "password"], "password must be supplied with username"))
            if "password" in settings and "username" not in settings:
                errors.append(_issue(["settings", "username"], "username must be supplied with password"))

        if node_type == "HttpProxyServer":
            auth_modes = sum([
                settings.get("no-auth") is True,
                isinstance(settings.get("users"), list) and len(settings.get("users", [])) > 0,
                bool(settings.get("auth-client-node-name"))
            ])
            if auth_modes != 1:
                errors.append(_issue(["settings"], "Choose EXACTLY ONE authentication mode: no-auth:true, local users, or auth-client-node-name"))

    return {"errors": errors, "warnings": warnings}