"""Safe, read-only discovery of a local WaterWall executable.

Only the documented --version command is executed. The normal config launch
path starts runtime subsystems and can change host networking settings, so this
module deliberately does not attempt a config "dry run".
"""
from __future__ import annotations

import hashlib
import os
import platform
import re
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

BINARY_ENV = "WATERWALL_BINARY"
VERSION_TIMEOUT_SECONDS = 3.0
OUTPUT_LIMIT = 1024
VERSION_PATTERN = re.compile(
    r"\bwaterwall\s+version\s+([0-9][a-z0-9.+_-]*)\b",
    re.IGNORECASE,
)

# Bounded, conventional locations only. We do not scan the filesystem or trust
# the service process's ambient PATH when deciding which executable to run.
DEFAULT_BINARY_CANDIDATES = (
    Path("/usr/local/bin/Waterwall"),
    Path("/usr/local/bin/WaterWall"),
    Path("/usr/local/bin/waterwall"),
    Path("/usr/bin/Waterwall"),
    Path("/usr/bin/WaterWall"),
    Path("/usr/bin/waterwall"),
    Path("/opt/waterwall/Waterwall"),
    Path("/opt/waterwall/WaterWall"),
    Path("/opt/waterwall/bin/Waterwall"),
    Path("/opt/waterwall/bin/WaterWall"),
)


def _platform_info() -> dict[str, str]:
    return {
        "system": platform.system(),
        "machine": platform.machine(),
        "python_platform": sys.platform,
    }


def _issue(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": message}


def _select_candidate(
    environ: Mapping[str, str],
    candidates: Sequence[Path],
) -> tuple[Path | None, dict[str, str] | None]:
    configured = environ.get(BINARY_ENV, "").strip()
    if configured:
        path = Path(configured).expanduser()
        if not path.is_absolute():
            return None, _issue(
                "invalid_binary_path",
                f"{BINARY_ENV} must contain an absolute path.",
            )
        return path, None

    for candidate in candidates:
        if candidate.is_file():
            return candidate, None
    return None, None


def _resolve_executable(candidate: Path) -> tuple[Path | None, dict[str, str] | None]:
    try:
        resolved = candidate.resolve(strict=True)
        info = resolved.stat()
    except FileNotFoundError:
        return None, _issue("binary_not_found", "The configured WaterWall binary does not exist.")
    except (OSError, RuntimeError):
        return None, _issue(
            "binary_unavailable",
            "The configured WaterWall path could not be resolved.",
        )

    if not stat.S_ISREG(info.st_mode):
        return None, _issue(
            "not_regular_file",
            "The configured WaterWall path is not a regular file.",
        )
    if not os.access(resolved, os.X_OK):
        return None, _issue("not_executable", "The configured WaterWall file is not executable.")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return None, _issue(
            "unsafe_permissions",
            "The WaterWall binary is group-writable or world-writable; refusing to execute it.",
        )

    # Do not execute a binary owned by an unrelated account. Root-owned installs
    # and user-local installs owned by the Manager service account are accepted.
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else info.st_uid
    if info.st_uid not in {0, effective_uid}:
        return None, _issue(
            "unexpected_owner",
            "The WaterWall binary is not owned by root or the Manager service account.",
        )

    return resolved, None


def _same_file_identity(first: os.stat_result, second: os.stat_result) -> bool:
    """Compare metadata that detects replacement or mutation of the probed executable."""
    fields = (
        "st_dev",
        "st_ino",
        "st_mode",
        "st_uid",
        "st_gid",
        "st_size",
        "st_nlink",
        "st_mtime_ns",
        "st_ctime_ns",
    )
    return all(getattr(first, field, None) == getattr(second, field, None) for field in fields)


def _fingerprint_binary(binary: Path) -> tuple[str, os.stat_result]:
    """Hash a regular executable incrementally and reject changes during the read."""
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise OSError("The WaterWall executable is not a regular file.")
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(stream.fileno())

    path_after = binary.stat()
    if not _same_file_identity(before, after) or not _same_file_identity(after, path_after):
        raise RuntimeError("The WaterWall executable changed while it was being fingerprinted.")
    return digest.hexdigest(), after


def _probe_version(binary: Path) -> dict[str, Any]:
    start = time.monotonic()
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            [str(binary), "--version"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(binary.parent),
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            shell=False,
            start_new_session=(os.name != "nt"),
        )
        stdout, stderr = process.communicate(timeout=VERSION_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        if process is not None:
            try:
                if os.name == "nt":
                    process.kill()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                try:
                    process.kill()
                except OSError:
                    pass
            stdout, stderr = process.communicate()
        else:
            stdout, stderr = "", ""
        return {
            "status": "timeout",
            "attempted": True,
            "exit_code": None,
            "version": None,
            "stdout": stdout[:OUTPUT_LIMIT],
            "stderr": stderr[:OUTPUT_LIMIT],
            "duration_ms": round((time.monotonic() - start) * 1000),
            "message": "The documented --version probe exceeded its 3-second timeout.",
        }
    except OSError:
        return {
            "status": "execution_error",
            "attempted": True,
            "exit_code": None,
            "version": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": round((time.monotonic() - start) * 1000),
            "message": "The WaterWall executable could not be started.",
        }

    stdout = stdout[:OUTPUT_LIMIT]
    stderr = stderr[:OUTPUT_LIMIT]
    match = VERSION_PATTERN.search(stdout + "\n" + stderr)
    version = match.group(1) if match else None
    success = process.returncode == 0 and version is not None
    return {
        "status": "success" if success else "unexpected_output",
        "attempted": True,
        "exit_code": process.returncode,
        "version": version,
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": round((time.monotonic() - start) * 1000),
        "message": (
            "The binary returned a recognizable WaterWall version."
            if success
            else "The binary did not return a successful, recognizable WaterWall version."
        ),
    }

def probe_manager_owned_waterwall_binary() -> dict[str, Any]:
    """Probe only the binary path confirmed by this Manager's root ownership helper."""
    from waterwall_manager.core_lifecycle import CoreLifecycleError, get_core_status

    try:
        owned = get_core_status()
    except CoreLifecycleError:
        return probe_waterwall_binary(environ={}, candidates=())

    if owned.get("installed") is not True or owned.get("ownership") != "manager_owned":
        return probe_waterwall_binary(environ={}, candidates=())
    binary_path = owned.get("install_path")
    if binary_path != "/opt/waterwall-manager-core/current":
        return probe_waterwall_binary(environ={}, candidates=())
    return probe_waterwall_binary(environ={}, candidates=(Path(binary_path),))


def probe_waterwall_binary(
    *,
    environ: Mapping[str, str] | None = None,
    candidates: Sequence[Path] = DEFAULT_BINARY_CANDIDATES,
) -> dict[str, Any]:
    """Discover one local executable and invoke only its documented --version command."""
    current_env = os.environ if environ is None else environ
    candidate, selection_error = _select_candidate(current_env, candidates)
    base: dict[str, Any] = {
        "platform": _platform_info(),
        "binary": None,
        "probe": {
            "status": "not_attempted",
            "attempted": False,
            "exit_code": None,
            "version": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": 0,
            "message": "No executable has been selected.",
        },
        "capabilities": {
            "version_probe": "documented",
            "binary_fingerprint": "not_attempted",
            "config_file_input": "documented",
            "config_validation_only": "not_available_in_official_cli",
            "node_support": "unknown_until_runtime_validation",
        },
        "runtime_validation": {
            "available": False,
            "reason": (
                "The official CLI exposes version and config-input launch options, "
                "but no validation-only mode was found. Launching with --config starts "
                "runtime subsystems and is not a safe validation operation."
            ),
        },
        "errors": [],
        "warnings": [
            "This probe does not establish which nodes or settings the binary supports.",
            "No configuration was passed to WaterWall and no service or host setting was changed.",
        ],
    }

    if selection_error is not None:
        base["status"] = "invalid_configuration"
        base["errors"] = [selection_error]
        return base

    if candidate is None:
        base["status"] = "not_found"
        base["errors"] = [
            _issue(
                "binary_not_found",
                f"No WaterWall executable was found. Set {BINARY_ENV} to its absolute path.",
            )
        ]
        return base

    resolved, path_error = _resolve_executable(candidate)
    base["binary"] = {"configured_or_candidate_path": str(candidate)}
    if path_error is not None or resolved is None:
        base["status"] = "unsafe_or_unavailable"
        base["errors"] = [path_error or _issue("binary_unavailable", "Binary unavailable.")]
        return base

    try:
        binary_sha256, file_info = _fingerprint_binary(resolved)
    except (OSError, RuntimeError):
        base["binary"] = {"configured_or_candidate_path": str(candidate)}
        base["status"] = "fingerprint_failed"
        base["capabilities"]["binary_fingerprint"] = "failed"
        base["errors"] = [
            _issue(
                "binary_fingerprint_failed",
                "The WaterWall executable could not be fingerprinted safely; no version command was run.",
            )
        ]
        return base

    base["binary"] = {
        "path": str(resolved),
        "size_bytes": file_info.st_size,
        "mode": oct(stat.S_IMODE(file_info.st_mode)),
        "owner_uid": file_info.st_uid,
        "sha256": binary_sha256,
    }
    base["capabilities"]["binary_fingerprint"] = "sha256_computed"

    probe = _probe_version(resolved)
    try:
        file_info_after_probe = resolved.stat()
        binary_unchanged = _same_file_identity(file_info, file_info_after_probe)
    except OSError:
        binary_unchanged = False

    if not binary_unchanged:
        base["binary"].pop("sha256", None)
        base["probe"] = {
            "status": "binary_changed_during_probe",
            "attempted": True,
            "exit_code": None,
            "version": None,
            "stdout": "",
            "stderr": "",
            "duration_ms": probe.get("duration_ms", 0),
            "message": "The WaterWall executable changed while its version was being probed; its build identity is not trusted.",
        }
        base["status"] = "probe_failed"
        base["capabilities"]["binary_fingerprint"] = "invalidated_during_probe"
        base["capabilities"]["version_probe"] = "documented_probe_failed"
        base["errors"] = [
            _issue(
                "binary_changed_during_probe",
                "The WaterWall executable changed during the read-only probe; no build fingerprint was accepted.",
            )
        ]
        return base

    base["probe"] = probe
    base["status"] = "ready" if probe["status"] == "success" else "probe_failed"
    base["capabilities"]["version_probe"] = (
        "documented_and_probed" if probe["status"] == "success" else "documented_probe_failed"
    )
    if probe["status"] == "success" and probe.get("version"):
        base["build_fingerprint"] = {
            "algorithm": "sha256",
            "sha256": binary_sha256,
            "version": probe["version"],
            "platform": dict(base["platform"]),
        }
    return base
