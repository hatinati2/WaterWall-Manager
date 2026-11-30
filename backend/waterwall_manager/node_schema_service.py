"""Versioned JSON Schemas and validation for WaterWall node configurations.

Schemas are extracted from the official per-node documentation. Passing this
validator does not prove that the local WaterWall binary includes that node or
supports the requested feature; the runtime capability probe is a separate gate.
"""
from __future__ import annotations

import ipaddress
import json
import re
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
    "TrojanClient",
    "TrojanServer",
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
    location = ".".join(str(part) for part in path) or "$"
    return {"path": location, "message": message}


def _semantic_checks(node_type: str, config: dict[str, Any]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    settings = config.get("settings")
    if not isinstance(settings, dict):
        return errors

    def add(path: str, message: str) -> None:
        errors.append({"path": path, "message": message})

    if node_type in {"TcpListener", "UdpListener"}:
        port_range = settings.get("port-range")
        if (
            isinstance(port_range, list)
            and len(port_range) == 2
            and all(type(value) is int for value in port_range)
            and port_range[0] > port_range[1]
        ):
            add("settings.port-range", "The first port must be less than or equal to the second port.")

    if node_type in {"TcpConnector", "UdpConnector"}:
        destination_sets = []
        for key in ("addresses", "adresses"):
            value = settings.get(key)
            if isinstance(value, list):
                destination_sets.extend((f"settings.{key}[{index}]", item) for index, item in enumerate(value))
        if node_type == "UdpConnector":
            candidates = [("settings.port", settings.get("port"))]
            candidates.extend((f"{path}.port", item.get("port")) for path, item in destination_sets if isinstance(item, dict))
            for path, value in candidates:
                if isinstance(value, str) and value.isdigit() and not 1 <= int(value) <= 65535:
                    add(path, "Numeric UDP port strings must be in the range 1 through 65535.")
                if isinstance(value, str):
                    match = re.fullmatch(r"random\((\d+),(\d+)\)", value)
                    if match:
                        lower, upper = map(int, match.groups())
                        if not (1 <= lower <= upper <= 65535):
                            add(path, "random(min,max) requires 1 <= min <= max <= 65535.")
        dns = settings.get("dns-behaviour")
        if isinstance(dns, dict) and dns.get("resolve") is True:
            mode = dns.get("mode", "native")
            if mode == "native" and ("servers" in dns or "dns-next" in dns):
                add("settings.dns-behaviour", "Native mode uses core DNS and rejects servers and dns-next.")
            if mode == "direct" and "servers" not in dns:
                add("settings.dns-behaviour.servers", "Direct mode requires one or more DNS server endpoints.")
            if mode == "chain":
                if "servers" not in dns:
                    add("settings.dns-behaviour.servers", "Chain mode requires DNS server endpoints.")
                if not dns.get("dns-next"):
                    add("settings.dns-behaviour.dns-next", "Chain mode requires the name of a separate DNS branch.")
            servers = dns.get("servers")
            if isinstance(servers, list):
                for index, endpoint in enumerate(servers):
                    if not isinstance(endpoint, str) or not endpoint.strip():
                        add(f"settings.dns-behaviour.servers[{index}]", "DNS endpoint must be a non-empty string.")
                    else:
                        host = endpoint
                        port_text = None
                        if endpoint.startswith("["):
                            closing = endpoint.find("]")
                            if closing < 0:
                                host = ""
                            else:
                                host = endpoint[1:closing]
                                suffix = endpoint[closing + 1 :]
                                if suffix:
                                    if not suffix.startswith(":"):
                                        host = ""
                                    else:
                                        port_text = suffix[1:]
                        elif endpoint.count(":") == 1:
                            host, port_text = endpoint.rsplit(":", 1)
                        try:
                            ipaddress.ip_address(host)
                        except ValueError:
                            add(f"settings.dns-behaviour.servers[{index}]", "Use a numeric IPv4, IPv4:port, or [IPv6]:port endpoint.")
                        if port_text is not None and (not port_text.isdigit() or not 1 <= int(port_text) <= 65535):
                            add(f"settings.dns-behaviour.servers[{index}]", "DNS endpoint port must be between 1 and 65535.")

    if node_type == "Socks5Client":
        address_aliases = [key for key in ("address", "target-address", "target") if key in settings]
        if len(address_aliases) != 1:
            add("settings.address", "Configure exactly one of address, target-address, or target.")
        user_aliases = [key for key in ("user", "username") if key in settings]
        pass_aliases = [key for key in ("pass", "password") if key in settings]
        if len(user_aliases) > 1:
            add("settings.user", "Use only one of user or username.")
        if len(pass_aliases) > 1:
            add("settings.pass", "Use only one of pass or password.")
        if bool(user_aliases) != bool(pass_aliases):
            add("settings.credentials", "SOCKS username and password must be configured together.")
        for key in user_aliases + pass_aliases:
            value = settings.get(key)
            if isinstance(value, str) and len(value.encode("utf-8")) > 255:
                add(f"settings.{key}", "SOCKS credentials must not exceed 255 UTF-8 bytes.")

    if node_type in {"VlessClient", "TrojanClient"}:
        address_aliases = [key for key in ("target-address", "address", "target") if key in settings]
        if len(address_aliases) != 1:
            add("settings.target-address", "Configure exactly one target address alias.")
        if node_type == "VlessClient":
            uuid_aliases = [key for key in ("uuid", "id", "user-id") if key in settings]
            if len(uuid_aliases) != 1:
                add("settings.uuid", "Configure exactly one of uuid, id, or user-id.")
        if node_type == "TrojanClient":
            password_aliases = [key for key in ("password", "pass", "sha224", "password-sha224", "password_sha224") if key in settings]
            if len(password_aliases) != 1:
                add("settings.password", "Configure exactly one raw password alias or one SHA224 alias.")
            if password_aliases:
                alias = password_aliases[0]
                value = settings.get(alias)
                if isinstance(value, str) and alias in {"password", "pass"} and not value.strip():
                    add(f"settings.{alias}", "Trojan password must not be empty.")
        if "protocol" in settings and "proto" in settings:
            add("settings.protocol", "Use only one of protocol or its compatibility alias proto.")

    if node_type in {"Socks5Client", "VlessClient", "TrojanClient"}:
        dns = settings.get("dns-behaviour")
        if isinstance(dns, dict) and dns.get("resolve") is True:
            mode = dns.get("mode", "native")
            if mode == "native" and ("servers" in dns or "dns-next" in dns):
                add("settings.dns-behaviour", "Native mode uses core DNS and rejects servers and dns-next.")
            if mode == "direct":
                if "servers" not in dns:
                    add("settings.dns-behaviour.servers", "Direct mode requires one or more DNS server endpoints.")
                if "dns-next" in dns:
                    add("settings.dns-behaviour.dns-next", "dns-next is only valid for chain mode.")
            if mode == "chain" and "servers" not in dns:
                add("settings.dns-behaviour.servers", "Chain mode requires DNS server endpoints.")
            servers = dns.get("servers")
            if isinstance(servers, list):
                for index, endpoint in enumerate(servers):
                    path = f"settings.dns-behaviour.servers[{index}]"
                    if not isinstance(endpoint, str) or not endpoint.strip():
                        add(path, "DNS endpoint must be a non-empty string.")
                        continue
                    host = endpoint
                    port_text = None
                    if endpoint.startswith("["):
                        closing = endpoint.find("]")
                        if closing < 0:
                            host = ""
                        else:
                            host = endpoint[1:closing]
                            suffix = endpoint[closing + 1 :]
                            if suffix:
                                if not suffix.startswith(":"):
                                    host = ""
                                else:
                                    port_text = suffix[1:]
                    elif endpoint.count(":") == 1:
                        host, port_text = endpoint.rsplit(":", 1)
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        add(path, "Use a numeric IPv4, IPv4:port, or [IPv6]:port endpoint.")
                    if port_text is not None and (not port_text.isdigit() or not 1 <= int(port_text) <= 65535):
                        add(path, "DNS endpoint port must be between 1 and 65535.")

    if node_type in {"Socks5Server", "VlessServer", "TrojanServer"}:
        if node_type == "Socks5Server":
            auth_client = settings.get("auth-client-node-name")
            no_auth = settings.get("no-auth") is True
            if bool(auth_client) == no_auth:
                add("settings.authentication", "Choose authenticated mode with auth-client-node-name or set no-auth=true, but not both.")
            connect = settings.get("connect", True)
            udp = settings.get("udp", False)
            if udp and not (settings.get("ipv4") or settings.get("udp-ipv4")):
                add("settings.ipv4", "UDP ASSOCIATE requires ipv4 or udp-ipv4 as the reachable BND.ADDR returned to clients.")
        else:
            auth_key = "auth-client-node-name"
            auth_local_keys = (
                ("uuid", "id", "uuids", "users", "clients")
                if node_type == "VlessServer"
                else ("password", "pass", "passwords", "users", "clients")
            )
            auth_sources = [key for key in auth_local_keys if key in settings]
            auth_client = settings.get(auth_key)
            if bool(auth_client) == bool(auth_sources):
                add("settings.authentication", "Choose exactly one authentication mode: auth-client-node-name or local credentials.")
            if len(auth_sources) > 1:
                add("settings.authentication", "Configure only one local authentication source.")
            connect = settings.get("connect", True)
            udp = settings.get("udp", True)
        if connect is False and udp is False:
            add("settings.connect", "At least one of connect or udp must be enabled.")

    if node_type == "VlessServer":
        local_ids: list[str] = []
        for key in ("uuid", "id"):
            value = settings.get(key)
            if isinstance(value, str):
                local_ids.append(value.replace("-", "").casefold())
        for key in ("uuids", "users", "clients"):
            entries = settings.get(key)
            if not isinstance(entries, list):
                continue
            for index, item in enumerate(entries):
                value = item if isinstance(item, str) else next(
                    (item.get(candidate) for candidate in ("uuid", "id", "user-id") if isinstance(item, dict) and candidate in item),
                    None,
                )
                if not isinstance(value, str):
                    add(f"settings.{key}[{index}]", "Each local VLESS user must provide one UUID, id, or user-id.")
                    continue
                canonical = value.replace("-", "").casefold()
                if canonical in local_ids:
                    add(f"settings.{key}[{index}]", "Duplicate VLESS UUID in local authentication entries.")
                local_ids.append(canonical)

    if node_type == "TrojanServer":
        local_passwords: list[str] = []
        for key in ("password", "pass"):
            value = settings.get(key)
            if isinstance(value, str):
                local_passwords.append(value)
        entries = settings.get("passwords")
        if isinstance(entries, list):
            local_passwords.extend(value for value in entries if isinstance(value, str))
        local_users = settings.get("users", settings.get("clients"))
        if isinstance(local_users, list):
            for index, user in enumerate(local_users):
                if isinstance(user, str):
                    if not user:
                        add(f"settings.users[{index}]", "Trojan user password must not be empty.")
                    else:
                        local_passwords.append(user)
                elif isinstance(user, dict):
                    values = [user.get(key) for key in ("password", "pass") if key in user]
                    if len(values) != 1 or not isinstance(values[0], str) or not values[0]:
                        add(f"settings.users[{index}]", "Each user object must provide one non-empty password or pass value.")
                    else:
                        local_passwords.append(values[0])
        if len(local_passwords) != len(set(local_passwords)):
            add("settings.passwords", "Duplicate local Trojan passwords are not allowed.")
        if "sweep-interval-ms" in settings and not settings.get("auth-client-node-name"):
            add("settings.sweep-interval-ms", "This setting is only forwarded to UserController in database authentication mode.")

    if node_type in {"EncryptionClient", "EncryptionServer"}:
        password = settings.get("password")
        iterations = settings.get("kdf-iterations", 12000)
        packet_mode = settings.get("packet-mode", False)
        salt = settings.get("salt", "waterwall-encryption")
        if isinstance(salt, str) and len(salt.encode("utf-8")) > 32:
            add("settings.salt", "Salt must be at most 32 UTF-8 bytes.")
        if (
            isinstance(password, str)
            and packet_mode is False
            and type(iterations) is int
            and iterations > 1
            and len(password.encode("utf-8")) > 32
        ):
            add("settings.password", "On normal lines with more than one KDF iteration, password must be at most 32 UTF-8 bytes.")

    if node_type in {"MuxClient", "MuxServer"}:
        pause = settings.get("parent-write-buffer-pause-threshold", 134217728)
        resume = settings.get("parent-write-buffer-resume-threshold", 4194304)
        limit = settings.get("parent-write-buffer-limit", 536870912)
        if all(type(value) is int for value in (pause, resume, limit)) and not (0 <= resume < pause < limit):
            add(
                "settings.parent-write-buffer-*",
                "Effective values must satisfy 0 <= resume threshold < pause threshold < hard limit.",
            )
    if node_type == "MuxServer":
        initial = settings.get("initial-child-idle-timeout-ms", 10000)
        active = settings.get("active-child-idle-timeout-ms", 300000)
        if type(initial) is int and type(active) is int and active < initial:
            add("settings.active-child-idle-timeout-ms", "Active idle timeout must be at least the initial idle timeout.")
        high = settings.get("memory-high-watermark-percent", 85)
        low = settings.get("memory-low-watermark-percent", 80)
        if type(high) is int and type(low) is int and low >= high:
            add("settings.memory-low-watermark-percent", "Memory low watermark must be lower than the high watermark.")
        max_children = settings.get("max-children", 10000)
        max_live = settings.get("max-live-children", 0)
        if type(max_children) is int and type(max_live) is int and max_live != 0 and max_children > max_live:
            add("settings.max-children", "max-children cannot exceed a non-zero max-live-children limit.")

    return errors


def validate_node_config(node_type: str, config: dict[str, Any]) -> dict[str, Any]:
    schema = get_node_schema(node_type)
    if schema is None:
        raise KeyError(node_type)

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [
        _issue(list(error.absolute_path), error.message)
        for error in validator.iter_errors(config)
    ]
    errors.extend(_semantic_checks(node_type, config))

    allowed_root = set(schema.get("properties", {}))
    warnings: list[dict[str, str]] = []
    for key in sorted(set(config) - allowed_root):
        warnings.append(
            _issue([key], "Unknown top-level key is preserved; confirm support in the installed WaterWall build.")
        )
    settings_schema = schema.get("properties", {}).get("settings", {})
    allowed_settings = set(settings_schema.get("properties", {}))
    node_settings = config.get("settings")
    if isinstance(node_settings, dict):
        for key in sorted(set(node_settings) - allowed_settings):
            warnings.append(
                _issue(["settings", key], "Unknown setting is preserved for Expert JSON; confirm runtime support.")
            )

    errors.sort(key=lambda item: (item["path"], item["message"]))
    warnings.sort(key=lambda item: (item["path"], item["message"]))
    return {
        "valid": not errors,
        "node_type": node_type,
        "errors": errors,
        "warnings": warnings,
        "documentation_version": schema.get("x-waterwall", {}).get("documentation_version"),
        "schema_status": schema.get("x-waterwall", {}).get("schema_status"),
        "runtime_validation_required": True,
        "message": (
            "Reference schema checks passed. The installed WaterWall binary still needs a capability/runtime validation."
            if not errors
            else "The node configuration contains reference-schema or semantic validation errors."
        ),
    }
