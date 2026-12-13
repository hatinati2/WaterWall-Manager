from __future__ import annotations

import json
import zipfile
from io import BytesIO

from waterwall_manager.diagnostics_bundle import MAX_BUNDLE_BYTES, build_diagnostics_bundle


def build_bundle(
    *,
    host_metrics: object = None,
    manager_service: object = None,
    core_cgroup_metrics: object = None,
    core_process_metrics: object = None,
    core_status: object = None,
    tunnel_report: object = None,
    operations_report: object = None,
    audit_report: object = None,
) -> bytes:
    return build_diagnostics_bundle(
        app_version="0.1.0",
        generated_at="2026-12-14T12:00:00+00:00",
        host_metrics=host_metrics if host_metrics is not None else {},
        manager_service=manager_service if manager_service is not None else {},
        core_cgroup_metrics=core_cgroup_metrics if core_cgroup_metrics is not None else {},
        core_process_metrics=core_process_metrics if core_process_metrics is not None else {},
        core_status=core_status if core_status is not None else {},
        tunnel_report=tunnel_report if tunnel_report is not None else {},
        operations_report=operations_report if operations_report is not None else {},
        audit_report=audit_report if audit_report is not None else {},
    )


def unpack_bundle(payload: bytes) -> dict:
    with zipfile.ZipFile(BytesIO(payload)) as archive:
        assert set(archive.namelist()) == {"diagnostic.json", "README.txt"}
        document = json.loads(archive.read("diagnostic.json"))
        readme = archive.read("README.txt")
    assert len(payload) <= MAX_BUNDLE_BYTES
    return {"document": document, "readme": readme}


def test_diagnostics_bundle_skips_unhashable_audit_fields_and_oversized_timestamps() -> None:
    document = unpack_bundle(build_bundle(
        audit_report={
            "total": 4,
            "retention_days": 90,
            "items": [
                {"event_type": ["login.failed"], "outcome": "failure", "occurred_at": 1_800_000_000},
                {"event_type": "login.failed", "outcome": {"failure": True}, "occurred_at": 1_800_000_001},
                {"event_type": "login.failed", "outcome": "failure", "occurred_at": 10**10000},
                {
                    "event_type": "login.succeeded",
                    "outcome": "success",
                    "occurred_at": 1_800_000_003,
                    "client_ref": "sensitive-client-reference",
                    "remote_address": "198.51.100.77",
                },
            ],
        },
    ))["document"]

    audit = document["administrator_audit_summary"]
    assert audit["total"] == 4
    assert audit["latest_event_at"] == 1_800_000_003
    assert audit["counts"] == [
        {"event_type": "login.failed", "outcome": "failure", "count": 1},
        {"event_type": "login.succeeded", "outcome": "success", "count": 1},
    ]
    assert "sensitive-client-reference" not in repr(document)
    assert "198.51.100.77" not in repr(document)


def test_diagnostics_bundle_sanitizes_huge_and_non_finite_numeric_inputs() -> None:
    document = unpack_bundle(build_bundle(
        host_metrics={
            "available": True,
            "host": {
                "cpu_logical_count": 10**10000,
                "load_average_1m_5m_15m": [float("nan"), float("inf"), float("-inf")],
                "uptime_seconds": 10**10000,
                "memory_total_bytes": 16 * 1024**3,
                "memory_available_bytes": 10**10000,
                "memory_used_bytes": 6 * 1024**3,
                "memory_used_percent": 37.5,
            },
            "manager_process": {
                "available": True,
                "vmrss_bytes": 10**10000,
                "vmsize_bytes": 4096,
                "threads": 10**10000,
                "open_file_descriptors": 20,
            },
        },
        audit_report={
            "total": 1,
            "retention_days": 90,
            "items": [{
                "event_type": "login.failed",
                "outcome": "failure",
                "occurred_at": 10**10000,
            }],
        },
    ))["document"]

    assert document["host"]["cpu_logical_count"] is None
    assert document["host"]["load_average_1m_5m_15m"] == [None, None, None]
    assert document["host"]["uptime_seconds"] is None
    assert document["host"]["memory_total_bytes"] == 16 * 1024**3
    assert document["host"]["memory_available_bytes"] is None
    assert document["host"]["memory_used_percent"] == 37.5
    assert document["manager_process"]["rss_bytes"] is None
    assert document["manager_process"]["threads"] is None
    assert document["administrator_audit_summary"]["latest_event_at"] is None
    assert document["administrator_audit_summary"]["counts"] == [
        {"event_type": "login.failed", "outcome": "failure", "count": 1},
    ]


def test_diagnostics_bundle_bounds_history_events_and_alerts_and_drops_unknown_fields() -> None:
    tunnel_history = [
        {
            "mode": "multi",
            "current": index == 0,
            "created_at": 1_800_000_000 + index,
            "tunnel_count": 2,
            "node_count": 8,
            "unexpected_secret": f"tunnel-secret-{index}",
        }
        for index in range(15)
    ]
    alerts = [
        {
            "code": "host_memory_high",
            "severity": "warning",
            "first_seen": 1_800_000_000 + index,
            "last_seen": 1_800_000_010 + index,
            "numeric_value": 90,
            "private_note": f"alert-secret-{index}",
        }
        for index in range(25)
    ]
    events = [
        {
            "code": "core_state_changed",
            "occurred_at": 1_800_000_000 + index,
            "severity": "info",
            "numeric_value": index,
            "raw_message": f"event-secret-{index}",
        }
        for index in range(40)
    ]
    document = unpack_bundle(build_bundle(
        tunnel_report={"history": tunnel_history},
        operations_report={
            "sample_count": 5,
            "retention_days": 7,
            "items": [],
            "alerts": alerts,
            "events": events,
            "raw_database_dump": "must-not-be-exported",
        },
        audit_report={
            "total": 110,
            "retention_days": 90,
            "items": [
                {
                    "event_type": "login.failed",
                    "outcome": "failure",
                    "occurred_at": 1_800_000_000 + index,
                    "credential": f"audit-secret-{index}",
                }
                for index in range(110)
            ],
        },
    ))["document"]

    assert document["configuration_history"]["generation_count"] == 9
    assert len(document["configuration_history"]["generations"]) == 9
    assert len(document["operations_history"]["active_alerts"]) == 20
    assert len(document["operations_history"]["recent_events"]) == 30
    assert document["administrator_audit_summary"]["counts"] == [
        {"event_type": "login.failed", "outcome": "failure", "count": 100},
    ]
    serialized = json.dumps(document, sort_keys=True)
    for secret in (
        "tunnel-secret-", "alert-secret-", "event-secret-", "audit-secret-",
        "must-not-be-exported", "private_note", "raw_message", "raw_database_dump",
    ):
        assert secret not in serialized



def test_empty_fallback_reports_are_marked_unavailable() -> None:
    document = unpack_bundle(build_bundle(
        operations_report={},
        audit_report={},
    ))["document"]

    assert document["operations_history"] == {"available": False}
    assert document["administrator_audit_summary"] == {
        "available": False,
        "total": 0,
        "counts": [],
    }
