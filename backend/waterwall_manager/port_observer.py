"""Read-only observation of configured TCP/UDP listener ports.

The observer compares only ports from a secret-redacted config inspection with
the current network namespace's procfs socket tables. It does not bind sockets,
scan PIDs, inspect process command lines, or attribute sockets to an owner.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

MAX_TABLE_BYTES = 1024 * 1024
MAX_TABLE_ROWS = 65536
MAX_LISTENER_NODES = 128
MAX_OBSERVED_PORTS = 16
PORT_TOKEN = re.compile(r"^[0-9A-Fa-f]{4}$")
ADDRESS_TOKEN = re.compile(r"^(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{32})$")

TABLES = (
    ("tcp", "ipv4", "tcp"),
    ("tcp", "ipv6", "tcp6"),
    ("udp", "ipv4", "udp"),
    ("udp", "ipv6", "udp6"),
)


def _read_table(path: Path) -> str | None:
    try:
        with path.open("rb") as stream:
            payload = stream.read(MAX_TABLE_BYTES + 1)
        if len(payload) > MAX_TABLE_BYTES:
            return None
        return payload.decode("ascii", errors="strict")
    except (OSError, UnicodeError, ValueError):
        return None


def _parse_socket_table(content: str, protocol: str) -> set[int]:
    """Return local ports for TCP LISTEN sockets or bound UDP sockets."""
    ports: set[int] = set()
    for row_index, line in enumerate(content.splitlines()):
        if row_index > MAX_TABLE_ROWS:
            break
        fields = line.split()
        if len(fields) < 4 or not fields[0].endswith(":"):
            continue

        local = fields[1]
        address, separator, raw_port = local.rpartition(":")
        if (
            not separator
            or not ADDRESS_TOKEN.fullmatch(address)
            or not PORT_TOKEN.fullmatch(raw_port)
        ):
            continue

        port = int(raw_port, 16)
        if not 1 <= port <= 65535:
            continue

        state = fields[3].upper()
        if protocol == "tcp" and state != "0A":
            continue
        # UDP sockets can be unconnected or connected; any nonzero local port
        # represents a socket reservation in this network namespace.
        ports.add(port)
    return ports


def _parse_established_tcp_by_local_port(content: str) -> dict[int, int]:
    """Count TCP ESTABLISHED rows by local port without exposing peer or PID data."""
    counts: dict[int, int] = {}
    for row_index, line in enumerate(content.splitlines()):
        if row_index > MAX_TABLE_ROWS:
            break
        fields = line.split()
        if len(fields) < 4 or fields[3].upper() != "01":
            continue

        address, separator, raw_port = fields[1].rpartition(":")
        if (
            not separator
            or not ADDRESS_TOKEN.fullmatch(address)
            or not PORT_TOKEN.fullmatch(raw_port)
        ):
            continue
        port = int(raw_port, 16)
        if 1 <= port <= 65535:
            counts[port] = counts.get(port, 0) + 1
    return counts


def _collect_socket_tables(proc_root: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {
        "tcp": {
            "ports": set(),
            "established_by_local_port": {},
            "families": {"ipv4": False, "ipv6": False},
        },
        "udp": {
            "ports": set(),
            "families": {"ipv4": False, "ipv6": False},
        },
    }

    for protocol, family, filename in TABLES:
        content = _read_table(proc_root / "net" / filename)
        if content is None:
            continue
        lines = content.splitlines()
        if not lines or not lines[0].strip().startswith("sl "):
            continue
        parsed = _parse_socket_table(content, protocol)
        result[protocol]["families"][family] = True
        result[protocol]["ports"].update(parsed)
        if protocol == "tcp":
            established = _parse_established_tcp_by_local_port(content)
            counts = result["tcp"]["established_by_local_port"]
            for port, count in established.items():
                counts[port] = counts.get(port, 0) + count

    for protocol in ("tcp", "udp"):
        families = result[protocol]["families"]
        result[protocol]["complete"] = all(families.values())
        result[protocol]["available"] = any(families.values())
        result[protocol]["status"] = (
            "complete"
            if result[protocol]["complete"]
            else "partial"
            if result[protocol]["available"]
            else "unavailable"
        )
    return result


def _normalise_port_spec(spec: Any) -> dict[str, Any] | None:
    if not isinstance(spec, dict) or not isinstance(spec.get("field"), str):
        return None
    field = spec["field"][:48]

    value = spec.get("port")
    if type(value) is int and 1 <= value <= 65535:
        return {
            "field": field,
            "kind": "single",
            "configured_port_count": 1,
            "ports": [value],
            "range": None,
        }

    values = spec.get("ports")
    if isinstance(values, list):
        ports = sorted(
            {
                item
                for item in values[:256]
                if type(item) is int and 1 <= item <= 65535
            }
        )
        if ports:
            return {
                "field": field,
                "kind": "list",
                "configured_port_count": len(ports),
                "ports": ports,
                "range": None,
            }

    port_range = spec.get("range")
    if (
        isinstance(port_range, list)
        and len(port_range) == 2
        and type(port_range[0]) is int
        and type(port_range[1]) is int
        and 1 <= port_range[0] <= port_range[1] <= 65535
    ):
        lower, upper = port_range
        return {
            "field": field,
            "kind": "range",
            "configured_port_count": upper - lower + 1,
            "ports": None,
            "range": [lower, upper],
        }
    return None


def _observed_ports(
    spec: dict[str, Any],
    occupied: set[int],
) -> tuple[list[int], int]:
    if spec["kind"] == "range":
        lower, upper = spec["range"]
        matches = sorted(port for port in occupied if lower <= port <= upper)
        return matches[:MAX_OBSERVED_PORTS], len(matches)

    matches = sorted(set(spec["ports"]) & occupied)
    return matches[:MAX_OBSERVED_PORTS], len(matches)


def observe_listener_ports(
    config_report: dict[str, Any],
    proc_root: Path = Path("/proc"),
) -> dict[str, Any]:
    """Compare configured TCP/UDP Listener ports with current procfs socket tables."""
    unit = config_report.get("unit")
    files = config_report.get("files")
    config_available = bool(config_report.get("available")) and isinstance(files, list)

    base: dict[str, Any] = {
        "unit": unit if isinstance(unit, str) else None,
        "status": "unavailable",
        "available": False,
        "read_only": True,
        "owner_attribution": "not_attempted",
        "listeners": [],
        "summary": {
            "listeners_checked": 0,
            "listeners_with_observed_ports": 0,
            "listeners_without_observed_ports": 0,
            "listeners_partial": 0,
            "listeners_unavailable": 0,
        },
        "warnings": [],
    }

    if not config_available:
        base["status"] = "config_unavailable"
        base["warnings"].append(
            "A readable, redacted config inspection was not available for this service."
        )
        return base

    socket_tables = _collect_socket_tables(proc_root)
    listeners: list[dict[str, Any]] = []
    truncated = False

    for config_file in files:
        if not isinstance(config_file, dict) or config_file.get("status") not in {"read", "partial"}:
            continue
        nodes = config_file.get("nodes")
        if not isinstance(nodes, list):
            continue
        for node in nodes:
            if not isinstance(node, dict):
                continue
            node_type = node.get("type")
            if node_type not in {"TcpListener", "UdpListener"} or node.get("kind") != "listener":
                continue

            settings = node.get("settings")
            if not isinstance(settings, dict):
                continue
            port_specs = settings.get("ports")
            if not isinstance(port_specs, list):
                continue

            protocol = "tcp" if node_type == "TcpListener" else "udp"
            table = socket_tables[protocol]
            addresses = settings.get("addresses")
            bind_addresses = [
                item["host"]
                for item in addresses[:16]
                if isinstance(item, dict)
                and item.get("field") in {"address", "host", "listen-address", "local-address", "bind-address"}
                and isinstance(item.get("host"), str)
            ] if isinstance(addresses, list) else []

            for raw_spec in port_specs:
                spec = _normalise_port_spec(raw_spec)
                if spec is None:
                    continue
                if len(listeners) >= MAX_LISTENER_NODES:
                    truncated = True
                    break

                observed, observed_count = _observed_ports(spec, table["ports"])
                if observed_count:
                    presence = "present"
                elif table["complete"]:
                    presence = "not_observed"
                elif table["available"]:
                    presence = "partial"
                else:
                    presence = "unavailable"

                if protocol == "tcp":
                    established_by_port = table["established_by_local_port"]
                    if spec["kind"] == "range":
                        lower, upper = spec["range"]
                        established_count = sum(
                            count
                            for port, count in established_by_port.items()
                            if lower <= port <= upper
                        )
                    else:
                        configured_ports = set(spec["ports"])
                        established_count = sum(
                            count
                            for port, count in established_by_port.items()
                            if port in configured_ports
                        )
                    established_report = {
                        "status": table["status"],
                        "observed_count": established_count if table["available"] else None,
                        "complete": table["complete"],
                        "scope": "network_namespace_local_port",
                        "owner_attribution": "not_attempted",
                    }
                else:
                    established_report = {
                        "status": "not_applicable",
                        "observed_count": None,
                        "complete": False,
                        "scope": "tcp_only",
                        "owner_attribution": "not_attempted",
                    }

                listeners.append(
                    {
                        "node_index": node.get("index"),
                        "node_type": node_type,
                        "protocol": protocol,
                        "bind_addresses": bind_addresses,
                        "port_field": spec["field"],
                        "port_kind": spec["kind"],
                        "configured_port": spec["ports"][0] if spec["kind"] == "single" else None,
                        "configured_ports": spec["ports"] if spec["kind"] == "list" else None,
                        "configured_range": spec["range"],
                        "configured_port_count": spec["configured_port_count"],
                        "presence": presence,
                        "observed_port_count": observed_count,
                        "observed_ports": observed,
                        "socket_table_status": table["status"],
                        "socket_table_families": dict(table["families"]),
                        "established_connections": established_report,
                    }
                )
            if truncated:
                break
        if truncated:
            break

    summary = {
        "listeners_checked": len(listeners),
        "listeners_with_observed_ports": sum(
            1 for item in listeners if item["presence"] == "present"
        ),
        "listeners_without_observed_ports": sum(
            1 for item in listeners if item["presence"] == "not_observed"
        ),
        "listeners_partial": sum(
            1 for item in listeners if item["presence"] == "partial"
        ),
        "listeners_unavailable": sum(
            1 for item in listeners if item["presence"] == "unavailable"
        ),
    }
    config_complete = config_report.get("complete") is True
    tables_complete = all(
        socket_tables[protocol]["complete"] for protocol in ("tcp", "udp")
    )
    status = (
        "no_listener_ports"
        if not listeners and config_complete and tables_complete
        else "complete"
        if config_complete and tables_complete and not truncated
        else "partial"
        if listeners or config_report.get("available")
        else "unavailable"
    )

    base.update(
        {
            "status": status,
            "available": bool(listeners) or bool(config_report.get("available")),
            "listeners": listeners,
            "summary": summary,
            "socket_tables": {
                protocol: {
                    "status": socket_tables[protocol]["status"],
                    "families": socket_tables[protocol]["families"],
                }
                for protocol in ("tcp", "udp")
            },
            "config_complete": config_complete,
            "truncated": truncated,
            "warnings": [
                "A port present in the socket table may belong to this WaterWall service or another local process; owner attribution is deliberately not attempted.",
                "Established TCP counts are matched by local port across the current network namespace; they are not attributed to this service and may include other sockets.",
                "A partial TCP socket-table read produces a partial observed count, not an exact total. UDP has no TCP-style established state.",
                "The comparison uses port numbers only and does not prove that the local bind address matches the configured address.",
                "A port not observed is not guaranteed to be free; the snapshot covers only the Manager process's current network namespace.",
                "No socket is bound or tested. The report is observational and can become stale immediately after collection.",
            ],
        }
    )
    if truncated:
        base["warnings"].append(
            f"Only the first {MAX_LISTENER_NODES} configured listener port(s) were inspected."
        )
    if not listeners:
        base["warnings"].append(
            "No supported TcpListener/UdpListener port setting was extracted from the readable node configs."
        )
    return base
