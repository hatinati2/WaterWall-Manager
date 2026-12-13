from __future__ import annotations

import json
from pathlib import Path

from waterwall_manager.port_observer import (
    _collect_socket_tables,
    _parse_socket_table,
    observe_listener_ports,
)


def write_table(proc_root: Path, name: str, content: str) -> None:
    path = proc_root / "net" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="ascii")


def empty_tables(proc_root: Path) -> None:
    for name in ("tcp", "tcp6", "udp", "udp6"):
        write_table(proc_root, name, "sl local_address rem_address st tx_queue rx_queue\n")


def config_report(*nodes: dict, complete: bool = True) -> dict:
    return {
        "unit": "waterwall.service",
        "available": True,
        "complete": complete,
        "files": [
            {
                "status": "read",
                "nodes": list(nodes),
            }
        ],
    }


def listener(index: int, node_type: str, field: str, value: dict, address: str = "0.0.0.0") -> dict:
    return {
        "index": index,
        "type": node_type,
        "kind": "listener",
        "settings": {
            "addresses": [{"field": "address", "host": address}],
            "ports": [{"field": field, **value}],
        },
    }


def test_parse_socket_table_counts_only_tcp_listeners_and_bound_udp_ports() -> None:
    tcp = (
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:20FB 00000000:0000 0A 00000000:00000000\n"
        "1: 0100007F:20FC 0100007F:1234 01 00000000:00000000\n"
    )
    udp = (
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:14E9 00000000:0000 07 00000000:00000000\n"
    )

    assert _parse_socket_table(tcp, "tcp") == {8443}
    assert _parse_socket_table(udp, "udp") == {5353}


def test_established_tcp_parser_counts_only_established_rows_by_local_port() -> None:
    tcp = (
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:20FB 00000000:0000 0A 00000000:00000000\n"
        "1: 00000000:20FB 0100007F:1234 01 00000000:00000000\n"
        "2: 00000000:20FB 0100007F:1235 01 00000000:00000000\n"
        "3: 00000000:20FC 0100007F:1236 02 00000000:00000000\n"
    )

    from waterwall_manager.port_observer import _parse_established_tcp_by_local_port

    assert _parse_established_tcp_by_local_port(tcp) == {8443: 2}


def test_observer_matches_tcp_and_udp_listener_ports_without_attributing_owners(tmp_path) -> None:
    empty_tables(tmp_path)
    write_table(
        tmp_path,
        "tcp",
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:20FB 00000000:0000 0A 00000000:00000000\n"
        "1: 00000000:20FB 0100007F:1234 01 00000000:00000000\n"
        "2: 00000000:20FB 0100007F:1235 01 00000000:00000000\n"
        "3: 00000000:20FC 0100007F:1236 02 00000000:00000000\n",
    )
    write_table(
        tmp_path,
        "tcp6",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    write_table(
        tmp_path,
        "udp",
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:14E9 00000000:0000 07 00000000:00000000\n",
    )
    write_table(
        tmp_path,
        "udp6",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    report = config_report(
        listener(1, "TcpListener", "port", {"port": 8443}),
        listener(2, "UdpListener", "port", {"port": 5353}, "127.0.0.1"),
    )

    result = observe_listener_ports(report, tmp_path)
    serialized = json.dumps(result)

    assert result["status"] == "complete"
    assert result["summary"]["listeners_checked"] == 2
    assert result["summary"]["listeners_with_observed_ports"] == 2
    assert result["listeners"][0]["presence"] == "present"
    assert result["listeners"][1]["presence"] == "present"
    assert result["listeners"][0]["observed_ports"] == [8443]
    assert result["listeners"][1]["observed_ports"] == [5353]
    assert result["listeners"][0]["established_connections"] == {
        "status": "complete",
        "observed_count": 2,
        "complete": True,
        "scope": "network_namespace_local_port",
        "owner_attribution": "not_attempted",
    }
    assert result["listeners"][1]["established_connections"]["status"] == "not_applicable"
    assert result["listeners"][1]["established_connections"]["observed_count"] is None
    assert result["owner_attribution"] == "not_attempted"
    assert "pid" not in serialized.casefold()
    assert "commandline" not in serialized.casefold()


def test_observer_handles_listener_port_arrays_and_ranges(tmp_path) -> None:
    empty_tables(tmp_path)
    write_table(
        tmp_path,
        "tcp",
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:1F41 00000000:0000 0A 00000000:00000000\n"
        "1: 00000000:1F49 00000000:0000 0A 00000000:00000000\n",
    )
    write_table(tmp_path, "tcp6", "sl local_address rem_address st tx_queue rx_queue\n")
    write_table(tmp_path, "udp", "sl local_address rem_address st tx_queue rx_queue\n")
    write_table(tmp_path, "udp6", "sl local_address rem_address st tx_queue rx_queue\n")

    result = observe_listener_ports(
        config_report(
            listener(1, "TcpListener", "port", {"ports": [8001, 8009, 9000]}),
            listener(2, "TcpListener", "port-range", {"range": [8000, 8010]}),
        ),
        tmp_path,
    )

    assert result["listeners"][0]["observed_ports"] == [8001, 8009]
    assert result["listeners"][0]["observed_port_count"] == 2
    assert result["listeners"][1]["configured_port_count"] == 11
    assert result["listeners"][1]["observed_ports"] == [8001, 8009]
    assert result["listeners"][1]["observed_port_count"] == 2


def test_unobserved_port_is_not_reported_as_free_when_one_family_is_unavailable(tmp_path) -> None:
    write_table(
        tmp_path,
        "tcp",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    write_table(
        tmp_path,
        "udp",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    write_table(
        tmp_path,
        "udp6",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    result = observe_listener_ports(
        config_report(listener(1, "TcpListener", "port", {"port": 8443})),
        tmp_path,
    )

    assert result["listeners"][0]["presence"] == "partial"
    assert result["status"] == "partial"


def test_unavailable_socket_tables_are_not_misreported_as_unoccupied(tmp_path) -> None:
    result = observe_listener_ports(
        config_report(listener(1, "UdpListener", "port", {"port": 5353})),
        tmp_path,
    )

    assert result["status"] == "partial"
    assert result["listeners"][0]["presence"] == "unavailable"


def test_incomplete_or_unavailable_config_is_not_inspected() -> None:
    result = observe_listener_ports(
        {
            "unit": "waterwall.service",
            "available": False,
            "files": [],
        },
        Path("/proc"),
    )

    assert result["status"] == "config_unavailable"
    assert result["listeners"] == []


def test_non_listener_nodes_are_not_treated_as_bind_sockets(tmp_path) -> None:
    empty_tables(tmp_path)
    connector = {
        "index": 1,
        "type": "TcpConnector",
        "kind": "connector",
        "settings": {
            "addresses": [{"field": "address", "host": "remote.example"}],
            "ports": [{"field": "port", "port": 443}],
        },
    }
    result = observe_listener_ports(config_report(connector), tmp_path)

    assert result["listeners"] == []
    assert result["summary"]["listeners_checked"] == 0
    assert result["status"] == "no_listener_ports"


def test_invalid_socket_table_header_is_unavailable_not_empty(tmp_path) -> None:
    write_table(tmp_path, "tcp", "not a proc socket table\n")
    snapshot = _collect_socket_tables(tmp_path)

    assert snapshot["tcp"]["status"] == "unavailable"
    assert snapshot["tcp"]["ports"] == set()



def test_established_tcp_count_is_partial_when_one_address_family_is_unavailable(tmp_path) -> None:
    write_table(
        tmp_path,
        "tcp",
        "sl local_address rem_address st tx_queue rx_queue\n"
        "0: 00000000:20FB 0100007F:1234 01 00000000:00000000\n",
    )
    write_table(
        tmp_path,
        "udp",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )
    write_table(
        tmp_path,
        "udp6",
        "sl local_address rem_address st tx_queue rx_queue\n",
    )

    result = observe_listener_ports(
        config_report(listener(1, "TcpListener", "port", {"port": 8443})),
        tmp_path,
    )
    connection_report = result["listeners"][0]["established_connections"]

    assert connection_report["status"] == "partial"
    assert connection_report["observed_count"] == 1
    assert connection_report["complete"] is False
