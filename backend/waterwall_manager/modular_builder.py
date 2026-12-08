"""Schema-backed modular, two-endpoint WaterWall builder.

This first composer release constructs one linear TCP-stream chain per endpoint.
It deliberately rejects nodes that need packet/datagram carriers, multiple
branches, or endpoint-specific control paths; those belong in the advanced
graph composer rather than being guessed into a TCP chain.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from waterwall_manager.catalog_service import get_catalog_node, get_node_catalog
from waterwall_manager.config_compiler import compile_config_pair
from waterwall_manager.node_schema_service import get_node_schema
from waterwall_manager.pair_validator import CLIENT_SERVER_PAIRS

# These middleware pairs have a linear stream-chain placement understood by
# the current composer. The advanced subset needs additional operator input.
EASY_STREAM_MODULES = {
    "EncryptionClient",
    "HeaderClient",
    "MuxClient",
    "ObfuscatorClient",
}
ADVANCED_STREAM_MODULES = {
    *EASY_STREAM_MODULES,
    "TlsClient",
    "RealityClient",
}
MAX_MODULES = 16
MAX_HOST_LENGTH = 255


def _issue(path: str, message: str) -> dict[str, str]:
    return {"path": path, "message": message}


def _object(value: Any, path: str, errors: list[dict[str, str]]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(_issue(path, "An object is required."))
        return {}
    return value


def _address(
    data: dict[str, Any],
    field: str,
    path: str,
    errors: list[dict[str, str]],
    *,
    connector: bool = False,
) -> str:
    value = data.get(field)
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > MAX_HOST_LENGTH
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "/" in value
    ):
        errors.append(_issue(
            f"{path}.{field}",
            "Use a non-empty address or hostname (up to 255 characters, without spaces or URL paths).",
        ))
        return ""
    normalized = value.strip()
    if connector:
        try:
            parsed = ipaddress.ip_address(normalized)
        except ValueError:
            parsed = None
        if parsed is not None and parsed.is_unspecified:
            errors.append(_issue(
                f"{path}.{field}",
                "Use a concrete reachable IP address or hostname for an outbound connector; wildcard addresses are listener binds.",
            ))
    return normalized


def _port(
    data: dict[str, Any],
    field: str,
    path: str,
    errors: list[dict[str, str]],
) -> int:
    value = data.get(field)
    if type(value) is not int or not 1 <= value <= 65535:
        errors.append(_issue(f"{path}.{field}", "Port must be an integer from 1 to 65535."))
        return 1
    return value


def list_builder_modules() -> dict[str, Any]:
    """Return all schema-backed Client/Server node pairs and their placement gate."""
    catalog = get_node_catalog()
    items: list[dict[str, Any]] = []
    for node in catalog["nodes"]:
        client_type = node["type"]
        server_type = CLIENT_SERVER_PAIRS.get(client_type)
        if not server_type:
            continue
        server_entry = get_catalog_node(server_type)
        client_schema = get_node_schema(client_type)
        server_schema = get_node_schema(server_type)
        if not server_entry or client_schema is None or server_schema is None:
            continue
        if client_type in EASY_STREAM_MODULES:
            placement = "easy-tcp-stream"
            placement_message = "Can be automatically placed in a linear TCP stream chain."
        elif client_type in ADVANCED_STREAM_MODULES:
            placement = "advanced-tcp-stream"
            placement_message = "Available in Advanced mode; review both endpoint settings carefully."
        else:
            placement = "advanced-graph-only"
            placement_message = (
                "This pair needs a dedicated packet/datagram, branch, endpoint, or control-chain layout. "
                "It is listed here but is not inserted into a linear TCP chain."
            )
        client_metadata = client_schema.get("x-waterwall", {})
        server_metadata = server_schema.get("x-waterwall", {})
        items.append({
            "client_type": client_type,
            "server_type": server_type,
            "family": node["family"],
            "description": node["description"],
            "common_placement": node["common_placement"],
            "documentation_url": node["documentation_url"],
            "client_schema": client_schema,
            "server_schema": server_schema,
            "client_schema_status": client_metadata.get("schema_status", "unknown"),
            "server_schema_status": server_metadata.get("schema_status", "unknown"),
            "runtime_support": "must-probe-installed-build",
            "composition": placement,
            "composition_message": placement_message,
        })
    return {
        "catalog_documentation_version": catalog.get("documentation_version"),
        "catalog_node_count": len(catalog["nodes"]),
        "module_pair_count": len(items),
        "easy_module_count": sum(item["composition"] == "easy-tcp-stream" for item in items),
        "advanced_stream_module_count": sum(item["composition"] == "advanced-tcp-stream" for item in items),
        "items": items,
        "runtime_validation_required": True,
        "scope": (
            "The complete node catalogue and schemas describe documented configuration fields, not installed-binary support. "
            "This composer currently auto-builds only the listed linear TCP-stream middleware pairs. "
            "Packet/datagram carriers, Router branches, TUN/raw-socket chains, and multi-path modules need dedicated graph layouts."
        ),
    }


def _config(name: str, nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": nodes,
    }


def _module_node(name: str, node_type: str, settings: dict[str, Any], next_name: str | None) -> dict[str, Any]:
    value: dict[str, Any] = {"name": name, "type": node_type, "settings": settings}
    if next_name is not None:
        value["next"] = next_name
    return value


def build_modular_topology(request: dict[str, Any]) -> dict[str, Any]:
    """Compose Client/Server middleware pairs, then validate/compile both graphs."""
    errors: list[dict[str, str]] = []
    client_endpoint = request.get("client_endpoint")
    server_endpoint = request.get("server_endpoint")
    if not isinstance(client_endpoint, dict):
        errors.append(_issue("client_endpoint", "A Client endpoint object is required."))
        client_endpoint = {}
    if not isinstance(server_endpoint, dict):
        errors.append(_issue("server_endpoint", "A Server endpoint object is required."))
        server_endpoint = {}

    client = _object(request.get("client"), "client", errors)
    server = _object(request.get("server"), "server", errors)
    client_listen_address = _address(client, "listen_address", "client", errors)
    client_listen_port = _port(client, "listen_port", "client", errors)
    remote_address = _address(client, "remote_address", "client", errors, connector=True)
    remote_port = _port(client, "remote_port", "client", errors)
    server_listen_address = _address(server, "listen_address", "server", errors)
    server_listen_port = _port(server, "listen_port", "server", errors)
    destination_address = _address(server, "destination_address", "server", errors, connector=True)
    destination_port = _port(server, "destination_port", "server", errors)

    if remote_port != server_listen_port:
        errors.append(_issue(
            "client.remote_port",
            "Must match server.listen_port so the Client connector reaches the Server listener.",
        ))

    modules = request.get("modules")
    if not isinstance(modules, list):
        errors.append(_issue("modules", "modules must be an array of paired Client/Server modules."))
        modules = []
    elif len(modules) > MAX_MODULES:
        errors.append(_issue("modules", f"Select no more than {MAX_MODULES} modules in one linear chain."))

    normalized_modules: list[dict[str, Any]] = []
    for index, value in enumerate(modules[:MAX_MODULES]):
        path = f"modules[{index}]"
        if not isinstance(value, dict):
            errors.append(_issue(path, "Each module must be an object."))
            continue
        client_type = value.get("client_type")
        if not isinstance(client_type, str) or client_type not in ADVANCED_STREAM_MODULES:
            errors.append(_issue(
                f"{path}.client_type",
                "This node pair is not supported by the current linear TCP composer. Use the advanced graph editor for packet, datagram, branch, or control-chain nodes.",
            ))
            continue
        expected_server = CLIENT_SERVER_PAIRS.get(client_type)
        client_entry = get_catalog_node(client_type)
        server_entry = get_catalog_node(expected_server) if expected_server else None
        client_schema = get_node_schema(client_type)
        server_schema = get_node_schema(expected_server) if expected_server else None
        if not client_entry or not server_entry or client_schema is None or server_schema is None:
            errors.append(_issue(f"{path}.client_type", "The selected pair does not have complete reference schemas in this catalogue version."))
            continue
        client_settings = value.get("client_settings", {})
        server_settings = value.get("server_settings", {})
        if not isinstance(client_settings, dict):
            errors.append(_issue(f"{path}.client_settings", "Client settings must be an object."))
            client_settings = {}
        if not isinstance(server_settings, dict):
            errors.append(_issue(f"{path}.server_settings", "Server settings must be an object."))
            server_settings = {}
        normalized_modules.append({
            "client_type": client_type,
            "server_type": expected_server,
            "client_settings": client_settings,
            "server_settings": server_settings,
            "client_schema": client_schema,
            "server_schema": server_schema,
        })

    if errors:
        return {
            "built": False,
            "compiled": False,
            "modular": True,
            "artifacts": None,
            "pair_manifest": [],
            "errors": sorted(errors, key=lambda item: (item["path"], item["message"])),
            "warnings": [],
            "runtime_validation_required": True,
            "message": "Modular build stopped. Correct the highlighted fields first.",
        }

    client_nodes: list[dict[str, Any]] = [{
        "name": "local-entry",
        "type": "TcpListener",
        "settings": {"address": client_listen_address, "port": client_listen_port, "nodelay": True},
    }]
    server_nodes: list[dict[str, Any]] = [{
        "name": "remote-entry",
        "type": "TcpListener",
        "settings": {"address": server_listen_address, "port": server_listen_port, "nodelay": True},
    }]
    pair_mappings: list[dict[str, str]] = []

    for index, module in enumerate(normalized_modules, start=1):
        client_name = f"module-{index}-client"
        server_name = f"module-{index}-server"
        client_nodes.append(_module_node(
            client_name, module["client_type"], module["client_settings"], None
        ))
        server_nodes.append(_module_node(
            server_name, module["server_type"], module["server_settings"], None
        ))
        pair_mappings.append({"client_node": client_name, "server_node": server_name})

    client_nodes.append({
        "name": "remote-transport",
        "type": "TcpConnector",
        "settings": {"address": remote_address, "port": remote_port, "nodelay": True},
    })
    server_nodes.append({
        "name": "local-service",
        "type": "TcpConnector",
        "settings": {"address": destination_address, "port": destination_port, "nodelay": True},
    })

    # Client modules are traversed in operator order; the Server decrypts/
    # unwraps in the reverse order so nested transformations are correctly paired.
    for index in range(len(client_nodes) - 1):
        client_nodes[index]["next"] = client_nodes[index + 1]["name"]
    server_middle_nodes = server_nodes[1:-1]
    reverse_server_modules = list(reversed(server_middle_nodes))
    ordered_server_nodes = [server_nodes[0], *reverse_server_modules, server_nodes[-1]]
    for index in range(len(ordered_server_nodes) - 1):
        ordered_server_nodes[index]["next"] = ordered_server_nodes[index + 1]["name"]

    # Pair names refer to the same module identity even though Server nodes
    # appear in reverse path order.
    server_name_by_module = {
        index: f"module-{index}-server"
        for index in range(1, len(normalized_modules) + 1)
    }
    pair_mappings = [
        {"client_node": f"module-{index}-client", "server_node": server_name_by_module[index]}
        for index in range(1, len(normalized_modules) + 1)
    ]

    compilation = compile_config_pair({
        "client_endpoint": client_endpoint,
        "server_endpoint": server_endpoint,
        "client_config": _config("waterwall-modular-client", client_nodes),
        "server_config": _config("waterwall-modular-server", ordered_server_nodes),
        "pairs": pair_mappings,
    })
    selected = [
        {"client_type": module["client_type"], "server_type": module["server_type"]}
        for module in normalized_modules
    ]
    warnings = list(compilation.get("warnings", []))
    warnings.append(_issue(
        "runtime",
        "Schema, graph and pair checks do not prove support in either installed Core. Run isolated startup validation on the exact build at each endpoint before deployment.",
    ))
    warnings.append(_issue(
        "composition",
        "This release composes linear TCP-stream chains only. UDP/datagram/packet, TUN/raw-socket, Router branches and multipath layouts are not generated by this composer.",
    ))
    return {
        **compilation,
        "built": compilation.get("compiled") is True,
        "modular": True,
        "selected_modules": selected,
        "topology": {
            "client_flow": [node["type"] for node in client_nodes],
            "server_flow": [node["type"] for node in ordered_server_nodes],
        },
        "warnings": warnings,
        "message": (
            "Two modular config artifacts were generated in memory. Review both and validate them with the exact installed WaterWall builds."
            if compilation.get("compiled") is True
            else "The composed graphs did not pass validation; no config artifacts were produced."
        ),
    }
