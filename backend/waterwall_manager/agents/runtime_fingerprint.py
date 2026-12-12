"""Sanitize and compare exact Manager-owned WaterWall executable identities.

A version string and executable digest identify a build; neither proves node,
setting, graph, protocol, or end-to-end tunnel support.
"""
from __future__ import annotations

import re
from typing import Any

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}\Z")
_PLATFORM_FIELDS = ("system", "machine", "python_platform")


class RuntimeFingerprintError(ValueError):
    """Raised when a runtime probe cannot be normalized as a trusted build identity."""


def normalize_runtime_probe(result: object) -> dict[str, Any]:
    """Return only a stable version/hash/platform identity, never paths or raw output."""
    if not isinstance(result, dict):
        raise RuntimeFingerprintError("Runtime probe result must be an object")

    status = result.get("status")
    if status != "ready":
        safe_status = status if isinstance(status, str) and status in {
            "not_found",
            "not_executable",
            "unsafe_binary",
            "fingerprint_failed",
            "probe_failed",
            "ownership_unverified",
        } else "unavailable"
        return {
            "status": "unavailable",
            "probe_status": safe_status,
            "core_build_fingerprint": None,
            "node_support": "unknown",
        }

    binary = result.get("binary")
    probe = result.get("probe")
    platform = result.get("platform")
    build = result.get("build_fingerprint")
    capabilities = result.get("capabilities")
    if not all(isinstance(item, dict) for item in (binary, probe, platform, build, capabilities)):
        raise RuntimeFingerprintError("Ready runtime probe is missing required identity fields")

    digest = binary.get("sha256")
    version = probe.get("version")
    platform_info = {field: platform.get(field) for field in _PLATFORM_FIELDS}
    if (
        not isinstance(digest, str)
        or _SHA256_PATTERN.fullmatch(digest) is None
        or not isinstance(version, str)
        or _VERSION_PATTERN.fullmatch(version) is None
        or probe.get("status") != "success"
        or capabilities.get("binary_fingerprint") != "sha256_computed"
        or capabilities.get("version_probe") != "documented_and_probed"
        or any(
            not isinstance(value, str) or not value or len(value) > 64
            for value in platform_info.values()
        )
        or build.get("algorithm") != "sha256"
        or build.get("sha256") != digest
        or build.get("version") != version
        or build.get("platform") != platform_info
    ):
        raise RuntimeFingerprintError("Runtime probe build identity is inconsistent or incomplete")

    return {
        "status": "ready",
        "core_build_fingerprint": {
            "algorithm": "sha256",
            "binary_sha256": digest,
            "waterwall_version": version,
            "platform": platform_info,
        },
        "node_support": "unknown",
        "evidence_scope": "exact_executable_identity_only",
    }


def compare_runtime_fingerprints(
    local: dict[str, Any],
    remote: dict[str, Any],
) -> dict[str, Any]:
    """Compare two normalized exact build identities without inferring node support."""
    local_ready = local.get("status") == "ready"
    remote_ready = remote.get("status") == "ready"
    if not local_ready or not remote_ready:
        return {
            "status": "not_comparable",
            "version_match": None,
            "binary_sha256_match": None,
            "platform_match": None,
            "exact_build_identity_match": False,
            "node_support": "unknown",
        }

    local_fingerprint = local["core_build_fingerprint"]
    remote_fingerprint = remote["core_build_fingerprint"]
    version_match = (
        local_fingerprint["waterwall_version"] == remote_fingerprint["waterwall_version"]
    )
    binary_match = (
        local_fingerprint["binary_sha256"] == remote_fingerprint["binary_sha256"]
    )
    platform_match = local_fingerprint["platform"] == remote_fingerprint["platform"]
    exact_match = version_match and binary_match and platform_match
    return {
        # Different architectures may have different official binaries. Only
        # the declared WaterWall version is compared as a pair-level gate;
        # exact digests and platforms remain separately visible evidence.
        "status": "version_match" if version_match else "version_mismatch",
        "version_match": version_match,
        "binary_sha256_match": binary_match,
        "platform_match": platform_match,
        "exact_build_identity_match": exact_match,
        "node_support": "unknown",
    }
