from __future__ import annotations

import os
import sqlite3
from pathlib import Path

import pytest

from waterwall_manager.operations_history import (
    OperationsHistoryInvalid,
    OperationsHistoryUnavailable,
    list_operations_history,
    record_operations_sample,
)


def private_directory(tmp_path: Path) -> Path:
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    return directory


def sample(
    *,
    uptime: int = 1000,
    host_memory: float = 30,
    state: str = "active",
    restarts: int = 0,
    cpu_usec: int = 1_000_000,
    quota: float | None = 2.0,
    core_memory: float = 25,
    core_memory_bytes: int = 1024,
) -> dict:
    return {
        "host": {
            "uptime_seconds": uptime,
            "memory_used_percent": host_memory,
        },
        "service": {
            "active_state": state,
            "restart_count": restarts,
        },
        "core": {
            "cpu_usage_usec": cpu_usec,
            "cpu_quota_cores": quota,
            "memory_usage_percent": core_memory,
            "memory_current_bytes": core_memory_bytes,
        },
    }


def test_history_derives_core_cpu_and_quota_from_consecutive_samples(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(cpu_usec=1_000_000), now_epoch=1000)
    report = record_operations_sample(
        database,
        sample(cpu_usec=3_500_000),
        now_epoch=1005,
    )

    newest = report["items"][0]
    assert newest["core_cpu_cores_used"] == 0.5
    assert newest["core_cpu_quota_percent"] == 25.0
    assert report["sample_count"] == 2


def test_long_gap_and_cpu_counter_reset_do_not_create_cpu_rate(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(cpu_usec=5_000_000), now_epoch=1000)
    report = record_operations_sample(
        database,
        sample(cpu_usec=1_000_000),
        now_epoch=1600,
    )

    assert report["items"][0]["core_cpu_cores_used"] is None
    assert report["items"][0]["core_cpu_quota_percent"] is None
    assert any(event["code"] == "core_cpu_counter_reset" for event in report["events"])


def test_restart_increase_and_uptime_reset_are_recorded_without_false_precision(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(uptime=5000, restarts=2), now_epoch=1000)
    report = record_operations_sample(
        database,
        sample(uptime=12, restarts=3),
        now_epoch=1015,
    )

    codes = {event["code"] for event in report["events"]}
    assert "core_restart_observed" in codes
    assert "host_uptime_reset" in codes


def test_restart_counter_decrease_is_not_counted_as_a_restart(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(restarts=9), now_epoch=1000)
    report = record_operations_sample(
        database,
        sample(restarts=0),
        now_epoch=1010,
    )

    codes = [event["code"] for event in report["events"]]
    assert "core_restart_counter_reset" in codes
    assert "core_restart_observed" not in codes


def test_active_alerts_are_raised_and_cleared_on_threshold_crossing(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    first = record_operations_sample(
        database,
        sample(state="failed", host_memory=95, core_memory=92),
        now_epoch=1000,
    )
    active_codes = {alert["code"] for alert in first["alerts"]}
    assert active_codes == {
        "core_service_failed",
        "host_memory_high",
        "core_memory_high",
    }
    assert len([event for event in first["events"] if event["code"] == "alert_raised"]) == 3

    second = record_operations_sample(
        database,
        sample(state="active", host_memory=50, core_memory=40),
        now_epoch=1015,
    )
    assert second["alerts"] == []
    assert len([event for event in second["events"] if event["code"] == "alert_cleared"]) == 3


def test_inactive_core_creates_warning_but_missing_core_does_not(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    report = record_operations_sample(
        database,
        sample(state="inactive"),
        now_epoch=1000,
    )
    assert report["alerts"][0]["code"] == "core_service_not_active"
    assert report["alerts"][0]["severity"] == "warning"

    no_core = {
        "host": {"uptime_seconds": 1010, "memory_used_percent": 20},
        "service": {"active_state": None, "restart_count": None},
        "core": {
            "cpu_usage_usec": None,
            "cpu_quota_cores": None,
            "memory_usage_percent": None,
            "memory_current_bytes": None,
        },
    }
    report = record_operations_sample(database, no_core, now_epoch=1015)
    assert report["alerts"] == []


def test_history_is_private_and_rejects_symlink_database(tmp_path: Path) -> None:
    directory = private_directory(tmp_path)
    database = directory / "operations.sqlite3"
    record_operations_sample(database, sample(), now_epoch=1000)
    assert os.stat(database).st_mode & 0o777 == 0o600

    target = directory / "target.sqlite3"
    target.write_bytes(b"")
    link = directory / "link.sqlite3"
    link.symlink_to(target)
    with pytest.raises(OperationsHistoryUnavailable):
        list_operations_history(link)


def test_history_rejects_non_private_directory_and_invalid_sample(tmp_path: Path) -> None:
    directory = private_directory(tmp_path)
    database = directory / "operations.sqlite3"
    invalid = sample()
    invalid["host"]["memory_used_percent"] = 101
    with pytest.raises(OperationsHistoryInvalid):
        record_operations_sample(database, invalid, now_epoch=1000)

    directory.chmod(0o755)
    with pytest.raises(OperationsHistoryUnavailable):
        list_operations_history(database)


def test_history_is_bounded_by_retention_and_response_limit(tmp_path: Path, monkeypatch) -> None:
    from waterwall_manager import operations_history

    database = private_directory(tmp_path) / "operations.sqlite3"
    monkeypatch.setattr(operations_history, "MAX_OPERATION_SAMPLES", 3)
    for index in range(5):
        record_operations_sample(
            database,
            sample(uptime=1000 + index),
            now_epoch=1000 + index,
        )
    report = list_operations_history(database, limit=2, now_epoch=1005)
    assert report["sample_count"] == 3
    assert len(report["items"]) == 2
    assert report["sample_limit"] == 2



def test_history_rejects_numeric_values_too_large_for_float_conversion(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    invalid = sample(host_memory=10**10000)

    with pytest.raises(OperationsHistoryInvalid, match="host memory percentage"):
        record_operations_sample(database, invalid, now_epoch=1000)

    assert not database.exists()


def test_history_rejects_timestamp_outside_sqlite_integer_range(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"

    with pytest.raises(OperationsHistoryInvalid, match="clock value"):
        record_operations_sample(database, sample(), now_epoch=2**63)

    assert not database.exists()



def test_history_fails_closed_when_persisted_sample_has_invalid_numeric_data(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(), now_epoch=1000)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE operations_samples SET host_memory_used_percent = ?",
            ("private-sample-sentinel",),
        )

    with pytest.raises(OperationsHistoryUnavailable) as unavailable:
        list_operations_history(database, now_epoch=1001)

    assert "private-sample-sentinel" not in str(unavailable.value)


def test_history_fails_closed_on_unknown_persisted_event_code(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(restarts=0), now_epoch=1000)
    record_operations_sample(database, sample(restarts=1), now_epoch=1010)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE operations_events SET event_code = ? WHERE event_code = ?",
            ("private-event-sentinel", "core_restart_observed"),
        )

    with pytest.raises(OperationsHistoryUnavailable) as unavailable:
        list_operations_history(database, now_epoch=1011)

    assert "private-event-sentinel" not in str(unavailable.value)


def test_history_fails_closed_on_unknown_persisted_alert_code(tmp_path: Path) -> None:
    database = private_directory(tmp_path) / "operations.sqlite3"
    record_operations_sample(database, sample(state="failed"), now_epoch=1000)
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE operations_alerts SET alert_code = ? WHERE alert_code = ?",
            ("private-alert-sentinel", "core_service_failed"),
        )

    with pytest.raises(OperationsHistoryUnavailable) as unavailable:
        list_operations_history(database, now_epoch=1001)

    assert "private-alert-sentinel" not in str(unavailable.value)
