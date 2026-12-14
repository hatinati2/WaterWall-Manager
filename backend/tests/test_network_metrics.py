from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from waterwall_manager import network_metrics
from waterwall_manager.network_metrics import (
    NETWORK_HISTORY_RETENTION_SECONDS,
    NetworkMetricsInvalid,
    NetworkMetricsUnavailable,
    collect_network_metrics,
    parse_proc_net_dev,
    read_proc_net_dev,
)


def private_database(tmp_path: Path) -> Path:
    tmp_path.chmod(0o700)
    return tmp_path / "network-metrics.sqlite3"


def proc_net_dev_content(*interfaces: tuple[str, int, int]) -> str:
    lines = [
        "Inter-|   Receive                                                |  Transmit",
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
    ]
    for name, rx_bytes, tx_bytes in interfaces:
        counters = [0] * 16
        counters[0] = rx_bytes
        counters[8] = tx_bytes
        lines.append(f"{name}: " + " ".join(str(value) for value in counters))
    return "\n".join(lines) + "\n"


def write_proc_net_dev(path: Path, *interfaces: tuple[str, int, int]) -> None:
    path.write_text(proc_net_dev_content(*interfaces), encoding="ascii")


def test_parse_proc_net_dev_extracts_only_bounded_interface_names_and_byte_counters() -> None:
    parsed = parse_proc_net_dev(
        proc_net_dev_content(
            ("eth0", 123456, 654321),
            ("eth0:1", 10, 20),
            ("lo", 100, 200),
        )
    )

    assert parsed == {
        "status": "complete",
        "available": True,
        "counters": {
            "eth0": {"rx_bytes": 123456, "tx_bytes": 654321},
            "eth0:1": {"rx_bytes": 10, "tx_bytes": 20},
            "lo": {"rx_bytes": 100, "tx_bytes": 200},
        },
        "interface_count": 3,
        "truncated": False,
        "warnings": [],
    }


def test_invalid_or_oversized_interface_tables_fail_closed() -> None:
    with pytest.raises(NetworkMetricsInvalid):
        parse_proc_net_dev("not procfs\n")
    with pytest.raises(NetworkMetricsInvalid):
        parse_proc_net_dev("x" * (network_metrics.MAX_PROC_NET_DEV_BYTES + 1))


def test_unreadable_proc_net_dev_is_reported_as_unavailable(tmp_path: Path) -> None:
    result = read_proc_net_dev(tmp_path / "missing-net-dev")

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["counters"] == {}


def test_first_sample_persists_counters_without_inventing_a_rate(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))

    result = collect_network_metrics(
        database,
        proc_net_dev_path=proc_file,
        now_epoch_ns=100_000_000_000,
    )

    assert result["available"] is True
    assert result["history_persisted"] is True
    assert result["history_count"] == 1
    assert result["interfaces"] == [{
        "name": "eth0",
        "rx_bytes": 1000,
        "tx_bytes": 2000,
        "rx_bytes_per_second": None,
        "tx_bytes_per_second": None,
        "rate_status": "warming_up",
    }]
    assert result["history"][-1]["interfaces"] == [
        {"name": "eth0", "rx_bytes": 1000, "tx_bytes": 2000}
    ]
    assert os.stat(database).st_mode & 0o777 == 0o600


def test_second_sample_calculates_rx_tx_rates_from_counter_deltas(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=100_000_000_000)

    write_proc_net_dev(proc_file, ("eth0", 1500, 2700))
    result = collect_network_metrics(
        database,
        proc_net_dev_path=proc_file,
        now_epoch_ns=110_000_000_000,
    )

    assert result["sample_interval_seconds"] == 10.0
    assert result["interfaces"][0]["rx_bytes_per_second"] == 50.0
    assert result["interfaces"][0]["tx_bytes_per_second"] == 70.0
    assert result["interfaces"][0]["rate_status"] == "ready"
    assert len(result["history"]) == 2


def test_counter_reset_and_new_interface_do_not_report_negative_or_guessed_rates(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 5000, 9000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=100_000_000_000)

    write_proc_net_dev(proc_file, ("eth0", 10, 20), ("ens5", 400, 500))
    result = collect_network_metrics(
        database,
        proc_net_dev_path=proc_file,
        now_epoch_ns=110_000_000_000,
    )

    by_name = {item["name"]: item for item in result["interfaces"]}
    assert by_name["eth0"]["rate_status"] == "counter_reset"
    assert by_name["eth0"]["rx_bytes_per_second"] is None
    assert by_name["ens5"]["rate_status"] == "new_interface"
    assert by_name["ens5"]["tx_bytes_per_second"] is None


def test_long_gap_marks_rates_stale_and_history_remains_bounded(tmp_path: Path, monkeypatch) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    monkeypatch.setattr(network_metrics, "MAX_NETWORK_HISTORY_SAMPLES", 3)

    for index in range(5):
        write_proc_net_dev(proc_file, ("eth0", 1000 + index * 100, 2000 + index * 100))
        result = collect_network_metrics(
            database,
            proc_net_dev_path=proc_file,
            now_epoch_ns=(100 + index * 301) * 1_000_000_000,
            history_limit=3,
        )

    assert result["interfaces"][0]["rate_status"] == "stale"
    assert result["interfaces"][0]["rx_bytes_per_second"] is None
    assert result["history_count"] == 3
    assert len(result["history"]) == 3
    assert result["history_max_samples"] == 3


def test_old_samples_are_removed_by_retention_policy(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    first_at = 100_000_000_000
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=first_at)

    recent_at = first_at + (NETWORK_HISTORY_RETENTION_SECONDS + 1) * 1_000_000_000
    write_proc_net_dev(proc_file, ("eth0", 2000, 3000))
    result = collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=recent_at)

    assert result["history_count"] == 1
    assert len(result["history"]) == 1
    assert result["interfaces"][0]["rate_status"] == "stale"


def test_invalid_history_limit_is_rejected_before_sampling(tmp_path: Path) -> None:
    with pytest.raises(NetworkMetricsInvalid):
        collect_network_metrics(
            private_database(tmp_path),
            history_limit=network_metrics.MAX_NETWORK_HISTORY_RESPONSE + 1,
        )


def test_database_symlinks_and_non_private_directories_are_rejected(tmp_path: Path) -> None:
    private = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 10, 20))
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"")
    link = tmp_path / "link.sqlite3"
    link.symlink_to(target)

    with pytest.raises(NetworkMetricsUnavailable):
        collect_network_metrics(link, proc_net_dev_path=proc_file)

    tmp_path.chmod(0o755)
    with pytest.raises(NetworkMetricsUnavailable):
        collect_network_metrics(private, proc_net_dev_path=proc_file)


def test_partial_interface_rows_are_exposed_as_partial_not_silently_complete() -> None:
    content = proc_net_dev_content(("eth0", 10, 20)) + "bad row\n"
    result = parse_proc_net_dev(content)

    assert result["status"] == "partial"
    assert result["available"] is True
    assert result["counters"] == {"eth0": {"rx_bytes": 10, "tx_bytes": 20}}
    assert result["warnings"]



def test_interface_limit_is_bounded_and_reported_as_partial(monkeypatch) -> None:
    monkeypatch.setattr(network_metrics, "MAX_NETWORK_INTERFACES", 1)
    result = parse_proc_net_dev(
        proc_net_dev_content(
            ("eth0", 10, 20),
            ("ens5", 30, 40),
        )
    )

    assert result["status"] == "partial"
    assert result["truncated"] is True
    assert result["interface_count"] == 1
    assert list(result["counters"]) == ["eth0"]
    assert result["warnings"]



def test_network_metrics_rejects_timestamp_outside_sqlite_integer_range_before_sampling(
    tmp_path: Path,
    monkeypatch,
) -> None:
    database = private_database(tmp_path)
    monkeypatch.setattr(
        network_metrics,
        "read_proc_net_dev",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("procfs must not be read for an invalid sample clock")
        ),
    )

    with pytest.raises(NetworkMetricsInvalid, match="sample clock"):
        collect_network_metrics(database, now_epoch_ns=2**63)

    assert not database.exists()



def test_network_metrics_fails_closed_when_persisted_timestamp_is_invalid(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(
        database,
        proc_net_dev_path=proc_file,
        now_epoch_ns=100_000_000_000,
    )
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE network_samples SET observed_at_ns = ?",
            ("private-timestamp-sentinel",),
        )

    write_proc_net_dev(proc_file, ("eth0", 1500, 2700))
    with pytest.raises(NetworkMetricsUnavailable, match="Stored network metrics history is invalid") as unavailable:
        collect_network_metrics(
            database,
            proc_net_dev_path=proc_file,
            now_epoch_ns=110_000_000_000,
        )

    assert "private-timestamp-sentinel" not in str(unavailable.value)


def test_network_metrics_rolls_back_new_sample_when_older_history_snapshot_is_corrupt(
    tmp_path: Path,
) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=100_000_000_000)
    write_proc_net_dev(proc_file, ("eth0", 1500, 2700))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=110_000_000_000)

    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            UPDATE network_samples
            SET counters_json = ?
            WHERE sample_id = (SELECT MIN(sample_id) FROM network_samples)
            """,
            ("private-snapshot-sentinel",),
        )

    write_proc_net_dev(proc_file, ("eth0", 2000, 3000))
    with pytest.raises(NetworkMetricsUnavailable) as unavailable:
        collect_network_metrics(
            database,
            proc_net_dev_path=proc_file,
            now_epoch_ns=120_000_000_000,
        )

    assert "private-snapshot-sentinel" not in str(unavailable.value)
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT COUNT(*) FROM network_samples").fetchone()[0] == 2


def test_network_metrics_rejects_oversized_persisted_snapshot(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=100_000_000_000)

    oversized_valid_json = '{"eth0":{"rx_bytes":1,"tx_bytes":2}}' + (
        " " * network_metrics.MAX_NETWORK_SNAPSHOT_BYTES
    )
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE network_samples SET counters_json = ?",
            (oversized_valid_json,),
        )

    with pytest.raises(NetworkMetricsUnavailable, match="Stored network metrics history is invalid"):
        collect_network_metrics(
            database,
            proc_net_dev_path=proc_file,
            now_epoch_ns=110_000_000_000,
        )


def test_network_metrics_rejects_deeply_nested_persisted_snapshot(tmp_path: Path) -> None:
    database = private_database(tmp_path)
    proc_file = tmp_path / "net-dev"
    write_proc_net_dev(proc_file, ("eth0", 1000, 2000))
    collect_network_metrics(database, proc_net_dev_path=proc_file, now_epoch_ns=100_000_000_000)

    deeply_nested_json = "[" * 2_000 + "0" + "]" * 2_000
    assert len(deeply_nested_json) < network_metrics.MAX_NETWORK_SNAPSHOT_BYTES
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE network_samples SET counters_json = ?",
            (deeply_nested_json,),
        )

    with pytest.raises(NetworkMetricsUnavailable, match="Stored network metrics history is invalid"):
        collect_network_metrics(
            database,
            proc_net_dev_path=proc_file,
            now_epoch_ns=110_000_000_000,
        )
