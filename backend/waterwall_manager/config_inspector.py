"""Read-only, secret-redacting inspection of an installed WaterWall config.

The inspector reads only a systemd-discovered core config and JSON files
explicitly referenced by its `configs` array. Files are opened component by
component with O_NOFOLLOW, bounded by size/count limits, and constrained to the
service working directory or the core config directory. Raw config values,
node names and credentials are never returned.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from waterwall_manager.graph_validator import GraphValidationError, validate_config_graph

MAX_JSON_FILE_BYTES = 1024 * 1024
MAX_TOTAL_JSON_BYTES = 4 * 1024 * 1024
MAX_CONFIG_FILES = 16
MAX_NODES_PER_FILE = 256
MAX_PATH_COMPONENTS = 64
NODE_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")
SAFE_SETTING_TOKEN = re.compile(r"^[A-Za-z0-9_.+-]{1,48}$")
HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

ADDRESS_KEYS = {
    "address",
    "host",
    "listen-address",
    "local-address",
    "remote-address",
    "server-address",
    "bind-address",
    "sni",
    "server-name",
}
PORT_KEYS = {
    "port",
    "ports",
    "listen-port",
    "local-port",
    "remote-port",
    "server-port",
    "destination-port",
    "dest-port",
}
TOKEN_KEYS = {"network", "protocol", "mode", "transport"}
BOOLEAN_KEYS = {"udp", "enable-udp", "enabled", "reuse-port"}
INTEGER_KEYS = {"mtu"}
PORT_RANGE_KEYS = {"port-range"}
MAX_PORT_VALUES_PER_FIELD = 256


class _ConfigReadError(Exception):
    """A safe, non-sensitive failure category for config file reads."""

    def __init__(self, status: str):
        super().__init__(status)
        self.status = status


def _read_regular_file_nofollow(path_value: str, max_bytes: int) -> bytes:
    """Open an absolute file without following symlinks in any path component."""
    if not path_value or not path_value.startswith("/") or "\x00" in path_value:
        raise _ConfigReadError("unsafe_path")
    raw_parts = path_value.split("/")
    if any(part in {".", ".."} for part in raw_parts):
        raise _ConfigReadError("unsafe_path")

    path = Path(path_value)
    parts = path.parts
    if len(parts) < 2 or len(parts) > MAX_PATH_COMPONENTS + 1:
        raise _ConfigReadError("unsafe_path")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise _ConfigReadError("safe_open_unavailable")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    current_fd: int | None = None
    target_fd: int | None = None
    try:
        current_fd = os.open("/", directory_flags)
        for component in parts[1:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd

        target_fd = os.open(parts[-1], file_flags, dir_fd=current_fd)
        info = os.fstat(target_fd)
        if not stat.S_ISREG(info.st_mode):
            raise _ConfigReadError("not_regular_file")
        if info.st_size > max_bytes:
            raise _ConfigReadError("file_too_large")

        data = bytearray()
        while len(data) <= max_bytes:
            chunk = os.read(target_fd, min(65536, max_bytes + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > max_bytes:
            raise _ConfigReadError("file_too_large")
        return bytes(data)
    except _ConfigReadError:
        raise
    except PermissionError as exc:
        raise _ConfigReadError("permission_denied") from exc
    except FileNotFoundError as exc:
        raise _ConfigReadError("not_found") from exc
    except OSError as exc:
        # ELOOP, ENOTDIR and other path/open failures are intentionally opaque.
        raise _ConfigReadError("unreadable_or_unsafe") from exc
    finally:
        if target_fd is not None:
            os.close(target_fd)
        if current_fd is not None:
            os.close(current_fd)


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def _resolve_config_reference(
    reference: str,
    working_directory: str | None,
    allowed_roots: list[Path],
) -> Path:
    """Resolve a core.json config entry under an explicitly allowed directory."""
    if (
        not isinstance(reference, str)
        or not reference
        or len(reference) > 4096
        or "\x00" in reference
        or "$" in reference
        or "~" in reference
    ):
        raise _ConfigReadError("invalid_reference")

    raw_parts = reference.split("/")
    if any(part in {".", ".."} for part in raw_parts):
        raise _ConfigReadError("unsafe_path")

    candidate = Path(reference)
    if not candidate.is_absolute():
        base = Path(working_directory) if working_directory else Path("/")
        if not base.is_absolute():
            raise _ConfigReadError("unsafe_working_directory")
        candidate = base / candidate

    candidate = Path(os.path.normpath(str(candidate)))
    if not candidate.is_absolute():
        raise _ConfigReadError("unsafe_path")
    if candidate.suffix.casefold() != ".json":
        raise _ConfigReadError("unsupported_file_type")
    if not any(_path_is_within(candidate, root) for root in allowed_roots):
        raise _ConfigReadError("outside_allowed_root")
    return candidate


def _parse_json_bytes(data: bytes) -> dict[str, Any]:
    try:
        value = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _ConfigReadError("invalid_json") from exc
    if not isinstance(value, dict):
        raise _ConfigReadError("invalid_json_shape")
    return value


def _safe_host(value: Any) -> str | None:
    """Return only a syntactically safe host, stripping URI user-info and ports."""
    if not isinstance(value, str) or not value or len(value) > 512:
        return None
    candidate = value.strip()
    if not candidate or any(ord(char) < 32 or char.isspace() for char in candidate):
        return None
    # Accept a raw IPv6 literal before urlsplit, which otherwise treats the
    # first colon as a port separator unless the literal is bracketed.
    raw_ip = candidate[1:-1] if candidate.startswith("[") and candidate.endswith("]") else candidate
    try:
        return str(ipaddress.ip_address(raw_ip.split("%", 1)[0]))
    except ValueError:
        pass

    try:
        parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
        host = parsed.hostname
    except ValueError:
        return None
    if not host or len(host) > 253:
        return None

    # Drop IPv6 zone identifiers; they can contain host-local interface details.
    host_for_validation = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(host_for_validation)
        return host_for_validation
    except ValueError:
        if not HOSTNAME_PATTERN.fullmatch(host_for_validation):
            return None
        if host_for_validation.startswith(".") or host_for_validation.endswith(".."):
            return None
        return host_for_validation


def _safe_settings(settings: Any) -> dict[str, Any]:
    """Project settings through strict allowlists; never serialize arbitrary values."""
    if not isinstance(settings, dict):
        return {}

    safe: dict[str, Any] = {}
    addresses: list[dict[str, str]] = []
    ports: list[dict[str, Any]] = []
    protocols: dict[str, str] = {}
    flags: dict[str, bool] = {}
    integers: dict[str, int] = {}

    for raw_key, value in settings.items():
        if not isinstance(raw_key, str):
            continue
        key = raw_key.casefold().replace("_", "-")
        if key in ADDRESS_KEYS:
            host = _safe_host(value)
            if host:
                addresses.append({"field": key, "host": host})
        elif key in PORT_KEYS and type(value) is int and 1 <= value <= 65535:
            ports.append({"field": key, "port": value})
        elif key in PORT_KEYS and isinstance(value, list):
            valid_ports = [
                port for port in value[:MAX_PORT_VALUES_PER_FIELD]
                if type(port) is int and 1 <= port <= 65535
            ]
            if valid_ports:
                ports.append({"field": key, "ports": valid_ports})
        elif key in PORT_RANGE_KEYS and isinstance(value, list) and len(value) == 2:
            lower, upper = value
            if (
                type(lower) is int
                and type(upper) is int
                and 1 <= lower <= upper <= 65535
            ):
                ports.append({"field": key, "range": [lower, upper]})
        elif key in TOKEN_KEYS and isinstance(value, str) and SAFE_SETTING_TOKEN.fullmatch(value):
            protocols[key] = value
        elif key in BOOLEAN_KEYS and type(value) is bool:
            flags[key] = value
        elif key in INTEGER_KEYS and type(value) is int and 68 <= value <= 65535:
            integers[key] = value

    if addresses:
        safe["addresses"] = addresses[:16]
    if ports:
        safe["ports"] = ports[:16]
    if protocols:
        safe["protocols"] = protocols
    if flags:
        safe["flags"] = flags
    if integers:
        safe["numeric"] = integers
    return safe


def _summarize_node(node: Any, index: int) -> dict[str, Any] | None:
    if not isinstance(node, dict):
        return None
    raw_type = node.get("type")
    node_type = raw_type if isinstance(raw_type, str) and NODE_TYPE_PATTERN.fullmatch(raw_type) else "Unknown"
    lowered = node_type.casefold()
    if "listener" in lowered:
        kind = "listener"
    elif "connector" in lowered:
        kind = "connector"
    else:
        kind = "node"
    if node_type.endswith("Client"):
        role = "client"
    elif node_type.endswith("Server"):
        role = "server"
    else:
        role = "unspecified"

    # Node names and next-target labels are deliberately not returned.
    return {
        "index": index,
        "type": node_type,
        "kind": kind,
        "role": role,
        "settings": _safe_settings(node.get("settings")),
        "has_next": isinstance(node.get("next"), (str, list)) and bool(node.get("next")),
    }


def _graph_validation_summary(
    document: dict[str, Any],
    nodes: list[Any],
    truncated: bool,
) -> dict[str, Any]:
    """Run the graph/schema validator but return counts only, never raw issues."""
    validation_document = dict(document)
    validation_document["nodes"] = nodes[:MAX_NODES_PER_FILE]
    try:
        validation = validate_config_graph(validation_document)
    except GraphValidationError:
        return {
            "checked": False,
            "complete": not truncated,
            "valid": None,
            "errors": 0,
            "warnings": 0,
            "schema_nodes_checked": 0,
        }

    return {
        "checked": True,
        "complete": not truncated,
        "valid": validation["valid"] if not truncated else None,
        "errors": len(validation.get("errors", [])),
        "warnings": len(validation.get("warnings", [])),
        "schema_nodes_checked": validation.get("schema_nodes_checked", 0),
    }


def _inspect_node_file(
    reference_index: int,
    path: Path,
    total_bytes_read: int,
) -> tuple[dict[str, Any], int]:
    data = b""
    try:
        remaining = MAX_TOTAL_JSON_BYTES - total_bytes_read
        if remaining <= 0:
            raise _ConfigReadError("total_size_limit")
        data = _read_regular_file_nofollow(
            str(path),
            min(MAX_JSON_FILE_BYTES, remaining),
        )
        parsed = _parse_json_bytes(data)
        raw_nodes = parsed.get("nodes")
        if not isinstance(raw_nodes, list):
            raise _ConfigReadError("missing_nodes_array")
        truncated = len(raw_nodes) > MAX_NODES_PER_FILE
        graph_validation = _graph_validation_summary(parsed, raw_nodes, truncated)
        nodes: list[dict[str, Any]] = []
        for index, raw_node in enumerate(raw_nodes[:MAX_NODES_PER_FILE], start=1):
            summary = _summarize_node(raw_node, index)
            if summary is not None:
                nodes.append(summary)

        node_type_counts: dict[str, int] = {}
        edge_count = 0
        for node in nodes:
            node_type_counts[node["type"]] = node_type_counts.get(node["type"], 0) + 1
            if node["has_next"]:
                edge_count += 1
            # has_next is useful internally for graph statistics but labels never leave the inspector.
            node.pop("has_next", None)

        return (
            {
                "index": reference_index,
                "status": "partial" if truncated else "read",
                "graph_validation": graph_validation,
                "node_count": len(nodes),
                "edge_count": edge_count,
                "node_types": [
                    {"type": node_type, "count": count}
                    for node_type, count in sorted(node_type_counts.items())
                ],
                "nodes": nodes,
                "truncated": truncated,
            },
            len(data),
        )
    except _ConfigReadError as exc:
        return (
            {
                "index": reference_index,
                "status": exc.status,
                "node_count": 0,
                "edge_count": 0,
                "node_types": [],
                "nodes": [],
                "truncated": False,
                "graph_validation": {
                    "checked": False,
                    "complete": False,
                    "valid": None,
                    "errors": 0,
                    "warnings": 0,
                    "schema_nodes_checked": 0,
                },
            },
            len(data),
        )


def inspect_service_config(service: dict[str, Any]) -> dict[str, Any]:
    """Inspect one discovered service's core/node JSON files without exposing secrets."""
    unit = service.get("unit")
    config_path = service.get("config_path")
    working_directory = service.get("working_directory")

    base_result: dict[str, Any] = {
        "unit": unit if isinstance(unit, str) else None,
        "status": "unavailable",
        "available": False,
        "read_only": True,
        "secrets_redacted": True,
        "core_config": None,
        "files": [],
        "summary": {
            "files_referenced": 0,
            "files_read": 0,
            "nodes": 0,
            "edge_count": 0,
            "node_types": [],
            "listeners": 0,
            "connectors": 0,
            "graphs_checked": 0,
            "graphs_valid": 0,
            "graphs_invalid": 0,
            "graphs_unavailable": 0,
            "graph_errors": 0,
            "graph_warnings": 0,
        },
        "warnings": [],
    }

    if not isinstance(config_path, str) or not Path(config_path).is_absolute():
        base_result["status"] = "config_path_unavailable"
        base_result["warnings"].append(
            "A clear absolute --config path was not available in the service metadata."
        )
        return base_result

    core_file = Path(config_path)
    if core_file.suffix.casefold() != ".json":
        base_result["status"] = "unsupported_config_type"
        base_result["warnings"].append(
            "The discovered --config target is not a JSON file."
        )
        return base_result
    core_parent = core_file.parent
    allowed_roots = [core_parent]
    if isinstance(working_directory, str) and Path(working_directory).is_absolute():
        working_root = Path(os.path.normpath(working_directory))
        if working_root not in allowed_roots:
            allowed_roots.append(working_root)

    try:
        core_data = _read_regular_file_nofollow(str(core_file), MAX_JSON_FILE_BYTES)
        core = _parse_json_bytes(core_data)
    except _ConfigReadError as exc:
        base_result["status"] = exc.status
        base_result["warnings"].append(
            "The service core config could not be read safely by the Manager account."
        )
        return base_result

    config_refs = core.get("configs")
    if not isinstance(config_refs, list) or not config_refs:
        base_result["status"] = "invalid_core_config"
        base_result["warnings"].append(
            "The core JSON does not contain a non-empty configs array."
        )
        return base_result

    refs_truncated = len(config_refs) > MAX_CONFIG_FILES
    selected_refs = config_refs[:MAX_CONFIG_FILES]
    files: list[dict[str, Any]] = []
    total_bytes_read = len(core_data)
    for index, reference in enumerate(selected_refs, start=1):
        try:
            path = _resolve_config_reference(
                reference,
                working_directory if isinstance(working_directory, str) else None,
                allowed_roots,
            )
        except _ConfigReadError as exc:
            files.append(
                {
                    "index": index,
                    "status": exc.status,
                    "node_count": 0,
                    "edge_count": 0,
                    "node_types": [],
                    "nodes": [],
                    "truncated": False,
                    "graph_validation": {
                        "checked": False,
                        "complete": False,
                        "valid": None,
                        "errors": 0,
                        "warnings": 0,
                        "schema_nodes_checked": 0,
                    },
                }
            )
            continue

        file_summary, bytes_read = _inspect_node_file(index, path, total_bytes_read)
        total_bytes_read += bytes_read
        files.append(file_summary)

    read_files = [item for item in files if item["status"] in {"read", "partial"}]
    all_nodes = [node for item in read_files for node in item["nodes"]]
    all_type_counts: dict[str, int] = {}
    for node in all_nodes:
        all_type_counts[node["type"]] = all_type_counts.get(node["type"], 0) + 1

    listeners = sum(1 for node in all_nodes if node["kind"] == "listener")
    connectors = sum(1 for node in all_nodes if node["kind"] == "connector")
    graph_results = [item.get("graph_validation", {}) for item in read_files]
    graphs_checked = sum(1 for graph in graph_results if graph.get("checked"))
    graphs_valid = sum(
        1 for graph in graph_results
        if graph.get("checked") and graph.get("complete") and graph.get("valid") is True
    )
    graphs_invalid = sum(
        1 for graph in graph_results
        if graph.get("checked") and graph.get("complete") and graph.get("valid") is False
    )
    graphs_unavailable = len(graph_results) - graphs_checked
    graph_errors = sum(graph.get("errors", 0) for graph in graph_results)
    graph_warnings = sum(graph.get("warnings", 0) for graph in graph_results)

    failed_files = len(files) - len(read_files)
    truncated = refs_truncated or any(item["truncated"] for item in files)
    complete = failed_files == 0 and not truncated and len(files) == len(config_refs)

    base_result.update(
        {
            "status": "inspected" if complete else "partial" if read_files else "unavailable",
            "available": bool(read_files),
            "core_config": core_file.name,
            "files": files,
            "summary": {
                "files_referenced": len(config_refs),
                "files_read": len(read_files),
                "nodes": len(all_nodes),
                "edge_count": sum(item["edge_count"] for item in read_files),
                "node_types": [
                    {"type": node_type, "count": count}
                    for node_type, count in sorted(all_type_counts.items())
                ],
                "listeners": listeners,
                "connectors": connectors,
                "graphs_checked": graphs_checked,
                "graphs_valid": graphs_valid,
                "graphs_invalid": graphs_invalid,
                "graphs_unavailable": graphs_unavailable,
                "graph_errors": graph_errors,
                "graph_warnings": graph_warnings,
            },
            "complete": complete,
            "warnings": [],
        }
    )

    if failed_files:
        base_result["warnings"].append(
            f"{failed_files} referenced node config file(s) could not be read or were outside the allowed directories."
        )
    if truncated:
        base_result["warnings"].append(
            "A configured file or node-count limit was reached; the inspection is incomplete."
        )
    if not read_files:
        base_result["warnings"].append(
            "No referenced node config file was read. Check file permissions and configured paths."
        )
    if graphs_invalid:
        base_result["warnings"].append(
            f"Graph validation found {graph_errors} error(s); raw messages and node labels are withheld."
        )
    if graphs_unavailable:
        base_result["warnings"].append(
            f"Graph validation was unavailable for {graphs_unavailable} readable file(s)."
        )
    if graph_warnings:
        base_result["warnings"].append(
            f"Reference validation produced {graph_warnings} warning(s); only counts are shown."
        )
    base_result["warnings"].append(
        "Graph checks use the checked-in reference schemas and do not prove support in the installed WaterWall binary or tunnel connectivity."
    )
    base_result["warnings"].append(
        "Only allowlisted address, port and non-secret transport fields are shown. Node names and credentials are not returned."
    )
    return base_result
