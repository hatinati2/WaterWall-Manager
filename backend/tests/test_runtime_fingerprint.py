from __future__ import annotations

import copy

import pytest

from waterwall_manager.agents.runtime_fingerprint import (
    RuntimeFingerprintError,
    compare_runtime_fingerprints,
    normalize_runtime_probe,
)


def probe_result(
    *,
    digest: str = "a" * 64,
    version: str = "1.46.96",
    machine: str = "x86_64",
) -> dict:
    platform = {
        "system": "Linux",
        "machine": machine,
        "python_platform": "linux",
    }
    return {
        "status": "ready",
        "binary": {
            "path": "/opt/private/manager-owned/Waterwall",
            "sha256": digest,
        },
        "probe": {
            "status": "success",
            "version": version,
            "stdout": "private-probe-output-sentinel",
            "stderr": "",
        },
        "platform": platform,
        "capabilities": {
            "binary_fingerprint": "sha256_computed",
            "version_probe": "documented_and_probed",
        },
        "build_fingerprint": {
            "algorithm": "sha256",
            "sha256": digest,
            "version": version,
            "platform": platform,
        },
    }


def test_normalize_runtime_probe_returns_only_consistent_build_identity() -> None:
    result = normalize_runtime_probe(probe_result())

    assert result == {
        "status": "ready",
        "core_build_fingerprint": {
            "algorithm": "sha256",
            "binary_sha256": "a" * 64,
            "waterwall_version": "1.46.96",
            "platform": {
                "system": "Linux",
                "machine": "x86_64",
                "python_platform": "linux",
            },
        },
        "node_support": "unknown",
        "evidence_scope": "exact_executable_identity_only",
    }


def test_normalized_probe_never_exposes_executable_paths_or_raw_output() -> None:
    normalized = normalize_runtime_probe(probe_result())

    assert "/opt/private" not in repr(normalized)
    assert "private-probe-output-sentinel" not in repr(normalized)
    assert "stdout" not in normalized
    assert "path" not in normalized["core_build_fingerprint"]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda result: result["binary"].update(sha256="not-a-digest"),
        lambda result: result["build_fingerprint"].update(sha256="b" * 64),
        lambda result: result["build_fingerprint"].update(version="1.2.3"),
        lambda result: result["build_fingerprint"].update(platform={"system": "Linux"}),
        lambda result: result["capabilities"].update(version_probe="not-verified"),
        lambda result: result["probe"].update(status="timeout"),
        lambda result: result["platform"].update(machine=""),
    ],
)
def test_normalize_runtime_probe_rejects_inconsistent_identity(mutator) -> None:
    result = probe_result()
    mutator(result)

    with pytest.raises(RuntimeFingerprintError):
        normalize_runtime_probe(result)


def test_non_ready_probe_is_sanitized_without_paths_or_errors() -> None:
    normalized = normalize_runtime_probe({
        "status": "fingerprint_failed",
        "binary": {"configured_or_candidate_path": "/private/path/sentinel"},
        "errors": [{"message": "secret diagnostic sentinel"}],
    })

    assert normalized == {
        "status": "unavailable",
        "probe_status": "fingerprint_failed",
        "core_build_fingerprint": None,
        "node_support": "unknown",
    }
    assert "sentinel" not in repr(normalized)


def test_non_string_probe_status_fails_closed() -> None:
    assert normalize_runtime_probe({"status": {"unexpected": True}})["probe_status"] == "unavailable"


def test_compare_identical_builds_keeps_node_support_unknown() -> None:
    identity = normalize_runtime_probe(probe_result())
    comparison = compare_runtime_fingerprints(identity, copy.deepcopy(identity))

    assert comparison == {
        "status": "version_match",
        "version_match": True,
        "binary_sha256_match": True,
        "platform_match": True,
        "exact_build_identity_match": True,
        "node_support": "unknown",
    }


@pytest.mark.parametrize(
    ("remote", "expected_status", "expected_key", "expected_value"),
    [
        (probe_result(version="1.46.97"), "version_mismatch", "version_match", False),
        (probe_result(digest="b" * 64), "version_match", "binary_sha256_match", False),
        (probe_result(machine="aarch64"), "version_match", "platform_match", False),
    ],
)
def test_compare_builds_reports_version_and_per_host_identity_differences(
    remote: dict,
    expected_status: str,
    expected_key: str,
    expected_value: bool,
) -> None:
    local = normalize_runtime_probe(probe_result())
    comparison = compare_runtime_fingerprints(local, normalize_runtime_probe(remote))

    assert comparison["status"] == expected_status
    assert comparison[expected_key] is expected_value
    assert comparison["exact_build_identity_match"] is False
    assert comparison["node_support"] == "unknown"


def test_compare_unavailable_probe_is_not_comparable() -> None:
    local = normalize_runtime_probe(probe_result())
    remote = normalize_runtime_probe({"status": "not_found"})
    comparison = compare_runtime_fingerprints(local, remote)

    assert comparison == {
        "status": "not_comparable",
        "version_match": None,
        "binary_sha256_match": None,
        "platform_match": None,
        "exact_build_identity_match": False,
        "node_support": "unknown",
    }


def test_normalizer_does_not_mutate_probe_input() -> None:
    source = probe_result()
    before = copy.deepcopy(source)

    normalize_runtime_probe(source)

    assert source == before
