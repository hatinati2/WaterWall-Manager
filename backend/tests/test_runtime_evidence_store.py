from __future__ import annotations

import json

import pytest

from waterwall_manager.runtime_evidence_store import (
    MAX_RUNTIME_EVIDENCE_RECORDS,
    RUNTIME_EVIDENCE_RETENTION_SECONDS,
    RuntimeEvidenceInvalid,
    RuntimeEvidenceUnavailable,
    list_runtime_evidence,
    record_runtime_evidence,
)


def private_database(tmp_path):
    tmp_path.chmod(0o700)
    return tmp_path / "runtime-evidence.sqlite3"


def fingerprint(digest: str = "a" * 64, version: str = "1.46.96") -> dict:
    return {
        "algorithm": "sha256",
        "binary_sha256": digest,
        "waterwall_version": version,
        "platform": {
            "system": "Linux",
            "machine": "x86_64",
            "python_platform": "linux",
        },
    }


def endpoint(node_type: str, *, passed: bool = True) -> dict:
    status = "startup_window_passed" if passed else "startup_not_confirmed"
    return {
        "startup_status": status,
        "graph_startup_observed": passed,
        "node_types_truncated": False,
        "node_type_evidence": [{
            "node_type": node_type,
            "status": "observed_in_combined_graph_startup" if passed else "not_confirmed",
            "method": "combined_graph_startup",
            "independently_validated": False,
        }],
    }


def runtime_result(*, digest: str = "a" * 64, status: str = "startup_window_passed") -> dict:
    passed = status == "startup_window_passed"
    return {
        "status": status,
        "core_build_fingerprint": fingerprint(digest),
        "message": "This raw message must not be persisted.",
        "client_config": {"settings": {"password": "top-secret"}},
        "server_config": {"settings": {"privatekey": "private-key-material"}},
        "capability_probe": {
            "status": "graph_startup_observed" if passed else "not_confirmed",
            "scope": "raw scope text is not part of the stored record",
            "endpoints": {
                "client": endpoint("TcpListener", passed=passed),
                "server": endpoint("TcpConnector", passed=passed),
            },
        },
    }


def test_runtime_evidence_round_trip_stores_only_sanitized_build_bound_metadata(tmp_path) -> None:
    database = private_database(tmp_path)
    stored = record_runtime_evidence(database, runtime_result(), now_epoch=1_800_000_000)

    assert stored["core_build_fingerprint"] == fingerprint()
    assert stored["endpoints"]["client"]["node_type_evidence"][0] == {
        "node_type": "TcpListener",
        "status": "observed_in_combined_graph_startup",
        "method": "combined_graph_startup",
        "independently_validated": False,
    }
    listed = list_runtime_evidence(database, binary_sha256="a" * 64, now_epoch=1_800_000_001)
    assert listed["total"] == 1
    assert listed["items"] == [stored]
    encoded = json.dumps(listed)
    assert "top-secret" not in encoded
    assert "private-key-material" not in encoded
    assert "raw message" not in encoded
    assert "scope text" not in encoded
    assert "client_config" not in encoded
    assert listed["retention_days"] == 90


def test_runtime_evidence_is_filtered_by_exact_core_sha256(tmp_path) -> None:
    database = private_database(tmp_path)
    first = record_runtime_evidence(database, runtime_result(digest="a" * 64), now_epoch=1_800_000_000)
    second = record_runtime_evidence(database, runtime_result(digest="b" * 64), now_epoch=1_800_000_001)

    only_first = list_runtime_evidence(database, binary_sha256="a" * 64, now_epoch=1_800_000_002)
    all_builds = list_runtime_evidence(database, limit=10, now_epoch=1_800_000_002)

    assert only_first["items"] == [first]
    assert only_first["total"] == 1
    assert all_builds["items"] == [second, first]
    assert all_builds["total"] == 2


def test_runtime_evidence_retention_removes_records_older_than_ninety_days(tmp_path) -> None:
    database = private_database(tmp_path)
    start = 1_800_000_000
    old = record_runtime_evidence(database, runtime_result(), now_epoch=start)
    recent = record_runtime_evidence(
        database,
        runtime_result(digest="b" * 64),
        now_epoch=start + RUNTIME_EVIDENCE_RETENTION_SECONDS + 1,
    )

    listed = list_runtime_evidence(
        database,
        now_epoch=start + RUNTIME_EVIDENCE_RETENTION_SECONDS + 2,
    )
    assert listed["items"] == [recent]
    assert listed["total"] == 1
    assert old["evidence_id"] not in json.dumps(listed)


def test_runtime_evidence_history_is_bounded_to_five_hundred_records(tmp_path) -> None:
    database = private_database(tmp_path)
    start = 1_800_000_000
    for index in range(MAX_RUNTIME_EVIDENCE_RECORDS + 1):
        record_runtime_evidence(
            database,
            runtime_result(),
            now_epoch=start + index,
        )
    listed = list_runtime_evidence(database, limit=100, now_epoch=start + 1000)
    assert listed["total"] == MAX_RUNTIME_EVIDENCE_RECORDS
    assert len(listed["items"]) == 100


@pytest.mark.parametrize("bad_digest", ["A" * 64, "a" * 63, "../" + "a" * 61, None])
def test_runtime_evidence_rejects_invalid_fingerprint(bad_digest, tmp_path) -> None:
    database = private_database(tmp_path)
    result = runtime_result()
    result["core_build_fingerprint"]["binary_sha256"] = bad_digest
    with pytest.raises(RuntimeEvidenceInvalid):
        record_runtime_evidence(database, result, now_epoch=1_800_000_000)


def test_runtime_evidence_refuses_to_store_node_observations_as_independent_validation(tmp_path) -> None:
    database = private_database(tmp_path)
    result = runtime_result()
    result["capability_probe"]["endpoints"]["client"]["node_type_evidence"][0]["independently_validated"] = True
    with pytest.raises(RuntimeEvidenceInvalid):
        record_runtime_evidence(database, result, now_epoch=1_800_000_000)


def test_runtime_evidence_rejects_path_like_node_labels(tmp_path) -> None:
    database = private_database(tmp_path)
    result = runtime_result()
    result["capability_probe"]["endpoints"]["client"]["node_type_evidence"][0]["node_type"] = "../../etc/shadow"
    with pytest.raises(RuntimeEvidenceInvalid):
        record_runtime_evidence(database, result, now_epoch=1_800_000_000)


def test_runtime_evidence_rejects_non_private_state_directory(tmp_path) -> None:
    database = tmp_path / "runtime-evidence.sqlite3"
    tmp_path.chmod(0o755)
    with pytest.raises(RuntimeEvidenceUnavailable, match="directory must be private"):
        record_runtime_evidence(database, runtime_result(), now_epoch=1_800_000_000)


def test_runtime_evidence_rejects_unfingerprinted_runtime_results(tmp_path) -> None:
    database = private_database(tmp_path)
    result = runtime_result()
    result.pop("core_build_fingerprint")
    with pytest.raises(RuntimeEvidenceInvalid):
        record_runtime_evidence(database, result, now_epoch=1_800_000_000)
