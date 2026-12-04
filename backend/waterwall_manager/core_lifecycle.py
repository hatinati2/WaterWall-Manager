"""Safe client for the root-owned Manager Core lifecycle helper."""

from __future__ import annotations

import json
import re
import subprocess
from typing import Any

HELPER_PATH = "/usr/local/libexec/waterwall-manager-core"
SUDO_PATHS = ("/usr/bin/sudo", "/bin/sudo")
COMMAND_TIMEOUT_SECONDS = 120
VERSION_PATTERN = re.compile(r"^(?:latest|v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)$")


class CoreLifecycleError(Exception):
    """A bounded error from the dedicated Manager Core helper."""

    def __init__(self, message: str, status_code: int = 503, code: str = "core_unavailable"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


def _sudo_path() -> str:
    for candidate in SUDO_PATHS:
        try:
            with open(candidate, "rb"):
                return candidate
        except OSError:
            continue
    raise CoreLifecycleError("The restricted Core management helper is not installed.", 503, "helper_missing")


def _invoke(arguments: list[str], *, timeout: int = COMMAND_TIMEOUT_SECONDS) -> dict[str, Any]:
    command = [_sudo_path(), "-n", HELPER_PATH, *arguments]
    try:
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            cwd="/",
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise CoreLifecycleError("The Core management operation exceeded its time limit.") from None
    except OSError:
        raise CoreLifecycleError("The restricted Core management helper could not be started.") from None

    try:
        payload = json.loads(completed.stdout)
    except (json.JSONDecodeError, TypeError):
        raise CoreLifecycleError("The Core management helper returned an invalid response.") from None

    if not isinstance(payload, dict) or not isinstance(payload.get("ok"), bool):
        raise CoreLifecycleError("The Core management helper returned an invalid response.")
    if not payload["ok"]:
        message = payload.get("message")
        safe_message = message if isinstance(message, str) and len(message) <= 500 else "The Core management operation failed."
        raw_status = payload.get("status")
        status_code = raw_status if isinstance(raw_status, int) and 400 <= raw_status <= 599 else 503
        code = payload.get("code")
        safe_code = code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code) else "core_operation_failed"
        raise CoreLifecycleError(safe_message, status_code, safe_code)
    result = payload.get("result")
    if not isinstance(result, dict):
        raise CoreLifecycleError("The Core management helper returned an invalid response.")
    return result


def get_core_status() -> dict[str, Any]:
    result = _invoke(["status"])
    status = result.get("status")
    if not isinstance(status, dict):
        raise CoreLifecycleError("The Core status response is invalid.")
    return status


def get_core_logs(lines: int = 100) -> dict[str, Any]:
    if isinstance(lines, bool) or not isinstance(lines, int) or not 1 <= lines <= 200:
        raise CoreLifecycleError("Log line count must be between 1 and 200.", 422, "invalid_log_limit")
    result = _invoke(["logs", "--lines", str(lines)])
    logs = result.get("logs")
    if not isinstance(logs, dict) or not isinstance(logs.get("lines"), list):
        raise CoreLifecycleError("The Core log response is invalid.")
    return logs


def install_core(version: str = "latest") -> dict[str, Any]:
    if not isinstance(version, str) or not VERSION_PATTERN.fullmatch(version):
        raise CoreLifecycleError("Use 'latest' or a version such as v1.6.2.", 422, "invalid_version")
    result = _invoke(["install", "--version", version])
    status = result.get("status")
    if not isinstance(status, dict):
        raise CoreLifecycleError("The Core installation response is invalid.")
    return status


def run_core_service_action(action: str) -> dict[str, Any]:
    if action not in {"start", "stop", "restart"}:
        raise CoreLifecycleError("Unsupported Core service action.", 422, "invalid_action")
    result = _invoke(["service", action])
    status = result.get("status")
    if not isinstance(status, dict):
        raise CoreLifecycleError("The Core service response is invalid.")
    return status
