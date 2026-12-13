"""Safe client for the root-owned Manager Core lifecycle helper."""

from __future__ import annotations

import json
import re
import socket
from typing import Any

HELPER_SOCKET_PATH = "/run/waterwall-manager-core-helper.sock"
COMMAND_TIMEOUT_SECONDS = 145
MAX_HELPER_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_CAPABILITY_REQUEST_BYTES = 16 * 1024 * 1024
MAX_CAPABILITY_GRAPHS = 32
MAX_CAPABILITY_GRAPH_NODES = 256
VERSION_PATTERN = re.compile(r"^(?:latest|v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?)$")


class CoreLifecycleError(Exception):
    """A bounded error from the dedicated Manager Core helper."""

    def __init__(self, message: str, status_code: int = 503, code: str = "core_unavailable"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


def _invoke(
    arguments: list[str],
    *,
    timeout: int = COMMAND_TIMEOUT_SECONDS,
    input_text: str | None = None,
) -> dict[str, Any]:
    request = json.dumps(
        {"arguments": arguments, "input": input_text},
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(HELPER_SOCKET_PATH)
            connection.sendall(request)
            connection.shutdown(socket.SHUT_WR)
            chunks: list[bytes] = []
            received = 0
            while True:
                chunk = connection.recv(min(65536, MAX_HELPER_RESPONSE_BYTES + 1 - received))
                if not chunk:
                    break
                chunks.append(chunk)
                received += len(chunk)
                if received > MAX_HELPER_RESPONSE_BYTES:
                    raise CoreLifecycleError(
                        "The Core management helper returned an oversized response.",
                        503,
                        "helper_invalid_response",
                    )
    except TimeoutError:
        raise CoreLifecycleError("The Core management operation exceeded its time limit.") from None
    except OSError:
        raise CoreLifecycleError(
            "The restricted Core helper socket is unavailable. Refresh the Manager Core helper installation.",
            503,
            "helper_bridge_unavailable",
        ) from None

    try:
        payload = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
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


def get_core_capability_report(node_types: list[str]) -> dict[str, Any]:
    """Read compile-time node support using type labels only; never send config values or secrets."""
    node_type_pattern = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,63}$")
    if (
        not isinstance(node_types, list)
        or not 1 <= len(node_types) <= MAX_CAPABILITY_GRAPH_NODES
        or any(not isinstance(item, str) or not node_type_pattern.fullmatch(item) for item in node_types)
    ):
        raise CoreLifecycleError(
            "Provide between 1 and 256 valid WaterWall node type names.",
            422,
            "invalid_capability_request",
        )
    normalized = sorted(set(node_types))
    try:
        payload = json.dumps(
            {"node_types": normalized},
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        raise CoreLifecycleError("The capability report node types are not valid JSON.", 422, "invalid_capability_request") from None
    if len(payload.encode("utf-8")) > MAX_CAPABILITY_REQUEST_BYTES:
        raise CoreLifecycleError("The capability report request exceeds its size limit.", 413, "capability_request_too_large")
    result = _invoke(
        ["capabilities"],
        timeout=30,
        input_text=payload,
    )
    report = result.get("capability_report")
    if (
        not isinstance(report, dict)
        or report.get("status") not in {"unavailable", "unknown", "not_evaluated", "unsupported", "supported"}
        or not isinstance(report.get("requested_node_types"), list)
        or not isinstance(report.get("supported_node_types"), list)
        or not isinstance(report.get("unsupported_node_types"), list)
        or not isinstance(report.get("unknown_node_types"), list)
    ):
        raise CoreLifecycleError("The Core capability report is invalid.")
    return report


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



def register_core_config(config: dict[str, Any], role: str) -> dict[str, Any]:
    """Register one validated, Manager-generated endpoint graph for this host only."""
    payload = _encode_generated_config(config, role)
    result = _invoke(
        ["register-config", "--role", role],
        timeout=30,
        input_text=payload,
    )
    status = result.get("status")
    if not isinstance(status, dict):
        raise CoreLifecycleError("The Core config registration response is invalid.")
    if (
        not isinstance(result.get("config_id"), str)
        or not isinstance(result.get("config_sha256"), str)
        or not isinstance(result.get("nodes_sha256"), str)
        or not isinstance(result.get("node_count"), int)
    ):
        raise CoreLifecycleError("The Core config registration response is incomplete.")
    return result



def _encode_generated_config(config: dict[str, Any], role: str) -> str:
    if role not in {"client", "server"}:
        raise CoreLifecycleError("Choose the client or server endpoint role.", 422, "invalid_config_role")
    if not isinstance(config, dict):
        raise CoreLifecycleError("A generated endpoint config object is required.", 422, "invalid_config")
    try:
        payload = json.dumps(
            config,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        raise CoreLifecycleError("The generated endpoint config is not valid JSON.", 422, "invalid_config") from None
    if len(payload.encode("utf-8")) > 1024 * 1024:
        raise CoreLifecycleError("The generated endpoint config exceeds the 1 MiB limit.", 422, "config_too_large")
    return payload


def check_core_config_ports(config: dict[str, Any], role: str) -> dict[str, Any]:
    """Read only the selected Manager-generated listener endpoints for conflicts."""
    payload = _encode_generated_config(config, role)
    result = _invoke(
        ["check-config-ports", "--role", role],
        timeout=30,
        input_text=payload,
    )
    report = result.get("port_check")
    if not isinstance(report, dict) or report.get("status") not in {"clear", "conflict", "inconclusive"}:
        raise CoreLifecycleError("The Core port-preflight response is invalid.")
    if not isinstance(report.get("conflicts"), list):
        raise CoreLifecycleError("The Core port-preflight conflict list is invalid.")
    return report



def prepare_core_config_candidate(
    config: dict[str, Any],
    role: str,
    deployment_id: str,
    topology_sha256: str,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Stage a hash-bound candidate under this Manager's root-owned Core state only."""
    if role not in {"client", "server"}:
        raise CoreLifecycleError("Choose the client or server endpoint role.", 422, "invalid_config_role")
    if not isinstance(deployment_id, str) or not re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
        deployment_id,
    ):
        raise CoreLifecycleError("A canonical deployment UUID is required.", 422, "invalid_deployment_id")
    if not isinstance(topology_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", topology_sha256):
        raise CoreLifecycleError("A canonical topology SHA-256 digest is required.", 422, "invalid_topology_digest")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 600:
        raise CoreLifecycleError("Candidate lifetime must be between 30 and 600 seconds.", 422, "invalid_candidate_ttl")
    payload = _encode_generated_config(config, role)
    result = _invoke(
        [
            "prepare-config",
            "--role",
            role,
            "--deployment-id",
            deployment_id,
            "--topology-sha256",
            topology_sha256,
            "--ttl-seconds",
            str(ttl_seconds),
        ],
        timeout=30,
        input_text=payload,
    )
    required_strings = (
        "candidate_id",
        "deployment_id",
        "local_role",
        "topology_sha256",
        "config_sha256",
        "nodes_sha256",
        "waterwall_version",
        "prepare_token",
    )
    if any(not isinstance(result.get(field), str) for field in required_strings):
        raise CoreLifecycleError("The prepared candidate response is incomplete.")
    if (
        not re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            result["candidate_id"],
        )
        or result["deployment_id"] != deployment_id
        or result["local_role"] != role
        or result["topology_sha256"] != topology_sha256
        or not re.fullmatch(r"[0-9a-f]{64}", result["config_sha256"])
        or not re.fullmatch(r"[0-9a-f]{64}", result["nodes_sha256"])
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", result["waterwall_version"])
        or not re.fullmatch(r"[0-9a-f]{64}", result["waterwall_binary_sha256"])
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", result["prepare_token"])
        or isinstance(result.get("node_count"), bool)
        or not isinstance(result.get("node_count"), int)
        or result["node_count"] < 1
        or isinstance(result.get("prepared_at"), bool)
        or not isinstance(result.get("prepared_at"), int)
        or isinstance(result.get("expires_at"), bool)
        or not isinstance(result.get("expires_at"), int)
        or not result["prepared_at"] + 30 <= result["expires_at"] <= result["prepared_at"] + 600
    ):
        raise CoreLifecycleError("The prepared candidate response failed its integrity checks.")
    return result



def _encode_multi_tunnel_candidate_payload(
    tunnels: list[dict[str, Any]],
    role: str,
) -> str:
    """Encode a bounded list of already-compiled local graphs for the root helper."""
    if role not in {"client", "server"}:
        raise CoreLifecycleError("Choose the client or server endpoint role.", 422, "invalid_config_role")
    if not isinstance(tunnels, list) or not 1 <= len(tunnels) <= 32:
        raise CoreLifecycleError("A multi-tunnel candidate must contain between 1 and 32 tunnels.", 422, "tunnel_limit")
    normalized: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_names: set[str] = set()
    seen_designs: set[str] = set()
    total_bytes = 0
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    for item in tunnels:
        if not isinstance(item, dict) or set(item) != {
            "name", "tunnel_id", "local_role", "design_sha256",
            "config_sha256", "node_count", "config",
        }:
            raise CoreLifecycleError("A multi-tunnel candidate entry is invalid.", 422, "invalid_config")
        tunnel_id = item.get("tunnel_id")
        name = item.get("name")
        design_digest = item.get("design_sha256")
        config_digest = item.get("config_sha256")
        node_count = item.get("node_count")
        if (
            not isinstance(tunnel_id, str)
            or not re.fullmatch(uuid_pattern, tunnel_id)
            or item.get("local_role") != role
            or not isinstance(name, str)
            or not name
            or name != name.strip()
            or len(name) > 80
            or any(ord(character) < 32 or ord(character) == 127 for character in name)
            or not isinstance(design_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", design_digest)
            or not isinstance(config_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", config_digest)
            or isinstance(node_count, bool)
            or not isinstance(node_count, int)
            or not 1 <= node_count <= 256
            or tunnel_id in seen_ids
            or name.casefold() in seen_names
            or design_digest in seen_designs
        ):
            raise CoreLifecycleError("A multi-tunnel candidate entry has inconsistent metadata.", 422, "invalid_config")
        config_text = _encode_generated_config(item.get("config"), role)
        total_bytes += len(config_text.encode("utf-8")) + len(name.encode("utf-8")) + 512
        if total_bytes > 16 * 1024 * 1024:
            raise CoreLifecycleError(
                "The complete multi-tunnel candidate exceeds the 16 MiB aggregate limit.",
                413,
                "multi_tunnel_candidate_too_large",
            )
        seen_ids.add(tunnel_id)
        seen_names.add(name.casefold())
        seen_designs.add(design_digest)
        normalized.append({
            "name": name,
            "tunnel_id": tunnel_id,
            "local_role": role,
            "design_sha256": design_digest,
            "config_sha256": config_digest,
            "node_count": node_count,
            "config": item["config"],
        })
    try:
        return json.dumps(
            {"manifest_sha256": None, "generation_sha256": None, "tunnels": normalized},
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError):
        raise CoreLifecycleError("The multi-tunnel candidate payload is not valid finite JSON.", 422, "invalid_config") from None


def prepare_core_multi_tunnel_candidate(
    tunnels: list[dict[str, Any]],
    role: str,
    deployment_id: str,
    manifest_sha256: str,
    generation_sha256: str,
    ttl_seconds: int = 300,
) -> dict[str, Any]:
    """Stage one complete hash-bound multi-tunnel generation without changing active Core files."""
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    if not isinstance(deployment_id, str) or not re.fullmatch(uuid_pattern, deployment_id):
        raise CoreLifecycleError("A canonical deployment UUID is required.", 422, "invalid_deployment_id")
    for field, value in (("manifest_sha256", manifest_sha256), ("generation_sha256", generation_sha256)):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise CoreLifecycleError(f"A canonical {field} digest is required.", 422, f"invalid_{field}")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= 600:
        raise CoreLifecycleError("Candidate lifetime must be between 30 and 600 seconds.", 422, "invalid_candidate_ttl")
    encoded = _encode_multi_tunnel_candidate_payload(tunnels, role)
    payload = json.loads(encoded)
    payload["manifest_sha256"] = manifest_sha256
    payload["generation_sha256"] = generation_sha256
    encoded = json.dumps(
        payload, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    )
    if len(encoded.encode("utf-8")) > 16 * 1024 * 1024:
        raise CoreLifecycleError(
            "The complete multi-tunnel candidate exceeds the 16 MiB aggregate limit.",
            413,
            "multi_tunnel_candidate_too_large",
        )
    result = _invoke(
        [
            "prepare-multi-tunnel",
            "--role", role,
            "--deployment-id", deployment_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            "--ttl-seconds", str(ttl_seconds),
        ],
        timeout=60,
        input_text=encoded,
    )
    required_strings = (
        "candidate_id", "deployment_id", "generation_id", "local_role",
        "manifest_sha256", "generation_sha256", "core_config_sha256",
        "waterwall_version", "waterwall_binary_sha256", "prepare_token",
    )
    if any(not isinstance(result.get(field), str) for field in required_strings):
        raise CoreLifecycleError("The prepared multi-tunnel candidate receipt is incomplete.")
    if (
        not re.fullmatch(uuid_pattern, result["candidate_id"])
        or not re.fullmatch(uuid_pattern, result["generation_id"])
        or result["deployment_id"] != deployment_id
        or result["local_role"] != role
        or result["manifest_sha256"] != manifest_sha256
        or result["generation_sha256"] != generation_sha256
        or not re.fullmatch(r"[0-9a-f]{64}", result["core_config_sha256"])
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", result["waterwall_version"])
        or not re.fullmatch(r"[0-9a-f]{64}", result["waterwall_binary_sha256"])
        or not re.fullmatch(r"[A-Za-z0-9_-]{43}", result["prepare_token"])
        or isinstance(result.get("tunnel_count"), bool)
        or not isinstance(result.get("tunnel_count"), int)
        or result["tunnel_count"] != len(tunnels)
        or isinstance(result.get("prepared_at"), bool)
        or not isinstance(result.get("prepared_at"), int)
        or isinstance(result.get("expires_at"), bool)
        or not isinstance(result.get("expires_at"), int)
        or not result["prepared_at"] + 30 <= result["expires_at"] <= result["prepared_at"] + 600
    ):
        raise CoreLifecycleError("The prepared multi-tunnel candidate receipt failed its integrity checks.")
    return result


def discard_prepared_core_multi_tunnel_candidate(
    candidate_id: str,
    deployment_id: str,
    prepare_token: str,
) -> dict[str, Any]:
    """Discard one exact staged multi-tunnel candidate using its one-time capability."""
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    if not isinstance(candidate_id, str) or not re.fullmatch(uuid_pattern, candidate_id):
        raise CoreLifecycleError("A canonical candidate UUID is required.", 422, "invalid_candidate_id")
    if not isinstance(deployment_id, str) or not re.fullmatch(uuid_pattern, deployment_id):
        raise CoreLifecycleError("A canonical deployment UUID is required.", 422, "invalid_deployment_id")
    if not isinstance(prepare_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", prepare_token):
        raise CoreLifecycleError("A valid one-time prepare token is required.", 422, "invalid_prepare_token")
    result = _invoke(
        [
            "discard-prepared-multi-tunnel",
            "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
        ],
        timeout=30,
        input_text=prepare_token,
    )
    if (
        result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("discarded") is not True
        or type(result.get("already_discarded")) is not bool
    ):
        raise CoreLifecycleError("The staged multi-tunnel candidate discard response is invalid.")
    # Older local cancellation tombstones do not contain generation metadata.
    # Preserve their local cleanup compatibility; protocol-v2 dispatch separately
    # requires all generation fields before acknowledging a remote cancellation.
    if "generation_id" in result and (
        not isinstance(result.get("generation_id"), str)
        or not re.fullmatch(uuid_pattern, result["generation_id"])
    ):
        raise CoreLifecycleError("The staged multi-tunnel candidate generation ID is invalid.")
    if "local_role" in result and result["local_role"] not in {"client", "server"}:
        raise CoreLifecycleError("The staged multi-tunnel candidate role is invalid.")
    for field in ("generation_sha256", "manifest_sha256"):
        if field in result and (
            not isinstance(result.get(field), str)
            or not re.fullmatch(r"[0-9a-f]{64}", result[field])
        ):
            raise CoreLifecycleError("The staged multi-tunnel candidate digest is invalid.")
    return result


def discard_prepared_core_config(
    candidate_id: str,
    deployment_id: str,
    prepare_token: str,
) -> dict[str, Any]:
    """Invalidate one staged candidate using its deployment, ID and one-time capability."""
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    if not isinstance(candidate_id, str) or not re.fullmatch(uuid_pattern, candidate_id):
        raise CoreLifecycleError("A canonical candidate UUID is required.", 422, "invalid_candidate_id")
    if not isinstance(deployment_id, str) or not re.fullmatch(uuid_pattern, deployment_id):
        raise CoreLifecycleError("A canonical deployment UUID is required.", 422, "invalid_deployment_id")
    if not isinstance(prepare_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", prepare_token):
        raise CoreLifecycleError("A valid one-time prepare token is required.", 422, "invalid_prepare_token")
    result = _invoke(
        [
            "discard-prepared-config",
            "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
        ],
        timeout=30,
        input_text=prepare_token,
    )
    if (
        result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("discarded") is not True
        or type(result.get("already_discarded")) is not bool
    ):
        raise CoreLifecycleError("The staged candidate discard response is invalid.")
    return result


def _deployment_capability(candidate_id: str, deployment_id: str, role: str, prepare_token: str) -> list[str]:
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    if not isinstance(candidate_id, str) or not re.fullmatch(uuid_pattern, candidate_id):
        raise CoreLifecycleError("A canonical candidate UUID is required.", 422, "invalid_candidate_id")
    if not isinstance(deployment_id, str) or not re.fullmatch(uuid_pattern, deployment_id):
        raise CoreLifecycleError("A canonical deployment UUID is required.", 422, "invalid_deployment_id")
    if role not in {"client", "server"}:
        raise CoreLifecycleError("Choose the client or server endpoint role.", 422, "invalid_config_role")
    if not isinstance(prepare_token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", prepare_token):
        raise CoreLifecycleError("A valid one-time prepare token is required.", 422, "invalid_prepare_token")
    return [candidate_id, deployment_id, role, prepare_token]


def commit_prepared_core_config(
    candidate_id: str, deployment_id: str, role: str, prepare_token: str
) -> dict[str, Any]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    result = _invoke(
        ["commit-prepared-config", "--candidate-id", candidate_id, "--deployment-id", deployment_id, role],
        timeout=30,
        input_text=prepare_token,
    )
    if (
        result.get("committed") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or not isinstance(result.get("config_id"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("config_sha256", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("nodes_sha256", ""))
    ):
        raise CoreLifecycleError("The Manager Core candidate Commit receipt is invalid.")
    return result


def verify_core_config_deployment(
    candidate_id: str, deployment_id: str, role: str, prepare_token: str
) -> dict[str, Any]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    result = _invoke(
        ["verify-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, role],
        timeout=30,
        input_text=prepare_token,
    )
    if (
        result.get("verified") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("phase") != "committed"
        or result.get("service_active") is not False
    ):
        raise CoreLifecycleError("The committed Manager Core deployment failed verification.")
    return result


def activate_core_config_deployment(
    candidate_id: str, deployment_id: str, role: str, prepare_token: str
) -> dict[str, Any]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    result = _invoke(
        ["activate-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, role],
        timeout=30,
        input_text=prepare_token,
    )
    if (
        result.get("activated") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("service_active") is not True
        or result.get("active_state") != "active"
    ):
        raise CoreLifecycleError("The Manager Core deployment did not activate.")
    return result


def probe_core_config_deployment_health(
    candidate_id: str, deployment_id: str, role: str, prepare_token: str
) -> dict[str, Any]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    result = _invoke(
        ["probe-deployment-health", "--candidate-id", candidate_id, "--deployment-id", deployment_id, role],
        timeout=30,
        input_text=prepare_token,
    )
    checks = result.get("checks")
    if (
        result.get("healthy") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or not isinstance(checks, dict)
        or checks.get("manager_core_service") != "active"
        or not isinstance(checks.get("manager_owned_listener"), dict)
        or checks["manager_owned_listener"].get("status") != "accepting"
        or not isinstance(checks.get("tcp_target"), dict)
        or checks["tcp_target"].get("status") != "reachable"
    ):
        raise CoreLifecycleError("The Manager Core deployment health check did not pass.", 503, "health_check_failed")
    return result


def rollback_core_config_deployment(
    candidate_id: str, deployment_id: str, role: str, prepare_token: str
) -> dict[str, Any]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    result = _invoke(
        ["rollback-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, role],
        timeout=45,
        input_text=prepare_token,
    )
    if (
        result.get("rolled_back") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("service_active") is not False
    ):
        raise CoreLifecycleError("The Manager Core deployment rollback receipt is invalid.")
    return result


def _multi_tunnel_lifecycle_capability(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> tuple[str, str, str, str, str, str, str]:
    candidate_id, deployment_id, role, prepare_token = _deployment_capability(
        candidate_id, deployment_id, role, prepare_token
    )
    uuid_pattern = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
    if not isinstance(generation_id, str) or not re.fullmatch(uuid_pattern, generation_id):
        raise CoreLifecycleError("A canonical generation UUID is required.", 422, "invalid_generation_id")
    for field, value in (("manifest_sha256", manifest_sha256), ("generation_sha256", generation_sha256)):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise CoreLifecycleError(f"A canonical {field} digest is required.", 422, f"invalid_{field}")
    return (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )


def commit_prepared_core_multi_tunnel_candidate(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> dict[str, Any]:
    (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ) = _multi_tunnel_lifecycle_capability(
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )
    result = _invoke(
        [
            "commit-prepared-multi-tunnel", "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            role,
        ],
        timeout=90,
        input_text=prepare_token,
    )
    if (
        result.get("committed") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("generation_id") != generation_id
        or result.get("manifest_sha256") != manifest_sha256
        or result.get("generation_sha256") != generation_sha256
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("manifest_sha256", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("generation_sha256", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("core_config_sha256", ""))
        or result.get("service_active") is not False
    ):
        raise CoreLifecycleError("The Manager Core multi-tunnel Commit receipt is invalid.")
    return result


def verify_core_multi_tunnel_deployment(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> dict[str, Any]:
    (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ) = _multi_tunnel_lifecycle_capability(
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )
    result = _invoke(
        [
            "verify-multi-tunnel-deployment", "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            role,
        ],
        timeout=45,
        input_text=prepare_token,
    )
    if (
        result.get("verified") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("phase") != "committed"
        or result.get("service_active") is not False
        or result.get("generation_id") != generation_id
        or result.get("manifest_sha256") != manifest_sha256
        or result.get("generation_sha256") != generation_sha256
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("manifest_sha256", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("generation_sha256", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", result.get("core_config_sha256", ""))
    ):
        raise CoreLifecycleError("The committed Manager multi-tunnel generation failed verification.")
    return result


def activate_core_multi_tunnel_deployment(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> dict[str, Any]:
    (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ) = _multi_tunnel_lifecycle_capability(
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )
    result = _invoke(
        [
            "activate-multi-tunnel-deployment", "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            role,
        ],
        timeout=60,
        input_text=prepare_token,
    )
    if (
        result.get("activated") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("service_active") is not True
        or result.get("active_state") != "active"
        or result.get("generation_id") != generation_id
        or result.get("manifest_sha256") != manifest_sha256
        or result.get("generation_sha256") != generation_sha256
    ):
        raise CoreLifecycleError("The Manager Core multi-tunnel service did not activate.")
    return result


def probe_core_multi_tunnel_deployment_health(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> dict[str, Any]:
    (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ) = _multi_tunnel_lifecycle_capability(
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )
    result = _invoke(
        [
            "probe-multi-tunnel-deployment-health", "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            role,
        ],
        timeout=60,
        input_text=prepare_token,
    )
    checks = result.get("checks")
    if (
        result.get("healthy") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("generation_id") != generation_id
        or result.get("manifest_sha256") != manifest_sha256
        or result.get("generation_sha256") != generation_sha256
        or not isinstance(checks, dict)
        or checks.get("manager_core_service") != "active"
        or not isinstance(checks.get("tcp_listeners"), list)
        or not isinstance(checks.get("tcp_connectors"), list)
    ):
        raise CoreLifecycleError(
            "The Manager multi-tunnel deployment health check did not pass.",
            503,
            "health_check_failed",
        )
    return result


def rollback_core_multi_tunnel_deployment(
    candidate_id: str,
    deployment_id: str,
    role: str,
    prepare_token: str,
    generation_id: str,
    manifest_sha256: str,
    generation_sha256: str,
) -> dict[str, Any]:
    (
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    ) = _multi_tunnel_lifecycle_capability(
        candidate_id, deployment_id, role, prepare_token,
        generation_id, manifest_sha256, generation_sha256,
    )
    result = _invoke(
        [
            "rollback-multi-tunnel-deployment", "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            role,
        ],
        timeout=90,
        input_text=prepare_token,
    )
    if (
        result.get("rolled_back") is not True
        or result.get("candidate_id") != candidate_id
        or result.get("deployment_id") != deployment_id
        or result.get("local_role") != role
        or result.get("service_active") is not False
        or result.get("service_state") != "stopped"
        or result.get("generation_id") != generation_id
        or result.get("manifest_sha256") != manifest_sha256
        or result.get("generation_sha256") != generation_sha256
    ):
        raise CoreLifecycleError("The Manager multi-tunnel deployment rollback receipt is invalid.")
    return result


TUNNEL_ID_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _validate_tunnel_id(tunnel_id: str) -> str:
    if not isinstance(tunnel_id, str) or not TUNNEL_ID_PATTERN.fullmatch(tunnel_id):
        raise CoreLifecycleError("A canonical tunnel UUID is required.", 422, "invalid_tunnel_id")
    return tunnel_id


def list_core_tunnels() -> dict[str, Any]:
    """Return registered Core tunnel metadata without exposing node configs or credentials."""
    result = _invoke(["list-tunnels"])
    tunnels = result.get("tunnels")
    if (
        not isinstance(tunnels, dict)
        or tunnels.get("mode") not in {"empty", "single", "multi"}
        or not isinstance(tunnels.get("items"), list)
        or not isinstance(tunnels.get("total"), int)
    ):
        raise CoreLifecycleError("The multi-tunnel Core list response is invalid.")
    if tunnels["mode"] == "multi" and (
        not isinstance(tunnels.get("generation_id"), str)
        or len(tunnels["items"]) != tunnels["total"]
        or tunnels["total"] < 1
        or tunnels["total"] > 32
    ):
        raise CoreLifecycleError("The multi-tunnel Core manifest response is incomplete.")

    if "history" in tunnels:
        history = tunnels["history"]
        if not isinstance(history, list) or len(history) > 9:
            raise CoreLifecycleError("The Manager tunnel-generation history is invalid.")
        for generation in history:
            if (
                not isinstance(generation, dict)
                or set(generation) != {
                    "generation_id", "mode", "created_at", "current", "tunnels",
                    "diff_from_previous", "tunnel_count", "node_count",
                }
                or generation.get("mode") not in {"single", "multi", "empty"}
                or type(generation.get("current")) is not bool
                or (generation.get("created_at") is not None and (
                    type(generation["created_at"]) is not int or generation["created_at"] < 0
                ))
                or not isinstance(generation.get("tunnels"), list)
                or len(generation["tunnels"]) > 32
                or type(generation.get("tunnel_count")) is not int
                or generation["tunnel_count"] != len(generation["tunnels"])
                or type(generation.get("node_count")) is not int
                or generation["node_count"] < 0
            ):
                raise CoreLifecycleError("A Manager tunnel-generation history entry is malformed.")
            generation_id = generation.get("generation_id")
            if generation_id is not None:
                _validate_tunnel_id(generation_id)
            elif generation.get("mode") != "empty":
                raise CoreLifecycleError("A Manager tunnel-generation history identity is missing.")

            seen_tunnel_ids: set[str] = set()
            calculated_nodes = 0
            for item in generation["tunnels"]:
                if (
                    not isinstance(item, dict)
                    or set(item) != {"tunnel_id", "name", "role", "node_count"}
                    or item.get("role") not in {"client", "server"}
                    or not isinstance(item.get("name"), str)
                    or not item["name"]
                    or item["name"] != item["name"].strip()
                    or len(item["name"]) > 80
                    or any(ord(char) < 32 or ord(char) == 127 for char in item["name"])
                    or type(item.get("node_count")) is not int
                    or not 1 <= item["node_count"] <= 256
                ):
                    raise CoreLifecycleError("A tunnel-generation history item is malformed.")
                tunnel_id = _validate_tunnel_id(item.get("tunnel_id"))
                if tunnel_id in seen_tunnel_ids:
                    raise CoreLifecycleError("A tunnel-generation history contains duplicate tunnel IDs.")
                seen_tunnel_ids.add(tunnel_id)
                calculated_nodes += item["node_count"]
            if calculated_nodes != generation["node_count"]:
                raise CoreLifecycleError("A tunnel-generation history node count is inconsistent.")

            diff = generation.get("diff_from_previous")
            if diff is not None:
                if (
                    not isinstance(diff, dict)
                    or set(diff) != {
                        "added_tunnel_ids", "removed_tunnel_ids", "changed_tunnel_ids",
                        "added_count", "removed_count", "changed_count",
                    }
                ):
                    raise CoreLifecycleError("A tunnel-generation history diff is malformed.")
                for field, count_field in (
                    ("added_tunnel_ids", "added_count"),
                    ("removed_tunnel_ids", "removed_count"),
                    ("changed_tunnel_ids", "changed_count"),
                ):
                    values = diff.get(field)
                    if (
                        not isinstance(values, list)
                        or len(values) > 32
                        or type(diff.get(count_field)) is not int
                        or diff[count_field] != len(values)
                    ):
                        raise CoreLifecycleError("A tunnel-generation history diff count is inconsistent.")
                    validated_ids = [_validate_tunnel_id(value) for value in values]
                    if len(set(validated_ids)) != len(validated_ids):
                        raise CoreLifecycleError("A tunnel-generation history diff contains duplicate tunnel IDs.")
    return tunnels


def get_core_tunnel(tunnel_id: str) -> dict[str, Any]:
    """Read one exact Manager-owned registered tunnel, including its private graph for the local admin editor."""
    tunnel_id = _validate_tunnel_id(tunnel_id)
    result = _invoke(["get-tunnel", "--tunnel-id", tunnel_id], timeout=COMMAND_TIMEOUT_SECONDS)
    tunnel = result.get("tunnel")
    config = result.get("config")
    if (
        not isinstance(tunnel, dict)
        or tunnel.get("tunnel_id") != tunnel_id
        or tunnel.get("role") not in {"client", "server"}
        or tunnel.get("status") not in {"registered", "registered-legacy"}
        or not isinstance(tunnel.get("name"), str)
        or not isinstance(tunnel.get("node_count"), int)
        or not isinstance(config, dict)
    ):
        raise CoreLifecycleError("The Manager-owned tunnel detail response is invalid.")
    return {"tunnel": tunnel, "config": config}


def update_core_tunnel(tunnel_id: str, name: str, config: dict[str, Any]) -> dict[str, Any]:
    """Replace only the selected Manager-owned tunnel after exact ownership lookup."""
    current = get_core_tunnel(tunnel_id)
    role = current["tunnel"]["role"]
    registration = register_core_tunnel(tunnel_id, name, config, role)
    tunnel = registration["tunnel"]
    return {
        "updated": True,
        "tunnel": {
            key: tunnel[key]
            for key in ("tunnel_id", "name", "role", "node_count")
            if key in tunnel
        },
        "generation_id": registration.get("generation_id"),
        "active_tunnel_count": registration.get("active_tunnel_count"),
        "service_state": "stopped",
        "message": "Only the selected Manager-owned tunnel was updated. The previous generation is retained for verified rollback; the Core service remains stopped.",
    }


def register_core_tunnel(
    tunnel_id: str,
    name: str,
    config: dict[str, Any],
    role: str,
) -> dict[str, Any]:
    """Register or replace one tunnel in the stopped Manager-owned Core generation."""
    tunnel_id = _validate_tunnel_id(tunnel_id)
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or len(name) > 80
        or any(ord(character) < 32 or ord(character) == 127 for character in name)
    ):
        raise CoreLifecycleError("Tunnel name must be 1 to 80 printable characters.", 422, "invalid_tunnel_name")
    payload = _encode_generated_config(config, role)
    result = _invoke(
        [
            "register-tunnel",
            "--tunnel-id", tunnel_id,
            "--name", name,
            "--role", role,
        ],
        timeout=COMMAND_TIMEOUT_SECONDS,
        input_text=payload,
    )
    registration = result.get("registration")
    tunnel = registration.get("tunnel") if isinstance(registration, dict) else None
    if (
        not isinstance(registration, dict)
        or registration.get("saved") is not True
        or registration.get("mode") != "multi"
        or registration.get("config_ready") is not True
        or registration.get("service_state") != "stopped"
        or registration.get("active_tunnel_count") not in range(1, 33)
        or not isinstance(tunnel, dict)
        or tunnel.get("tunnel_id") != tunnel_id
        or tunnel.get("name") != name
        or tunnel.get("role") != role
    ):
        raise CoreLifecycleError("The multi-tunnel Core registration receipt is invalid.")
    return registration


def remove_core_tunnel(tunnel_id: str) -> dict[str, Any]:
    """Remove only one registered tunnel from the stopped Manager-owned Core generation."""
    tunnel_id = _validate_tunnel_id(tunnel_id)
    result = _invoke(
        ["remove-tunnel", "--tunnel-id", tunnel_id],
        timeout=COMMAND_TIMEOUT_SECONDS,
    )
    removal = result.get("removal")
    if (
        not isinstance(removal, dict)
        or removal.get("removed") is not True
        or removal.get("tunnel_id") != tunnel_id
        or removal.get("service_state") != "stopped"
        or removal.get("active_tunnel_count") not in range(33)
    ):
        raise CoreLifecycleError("The multi-tunnel Core removal receipt is invalid.")
    return removal


def rollback_core_tunnel_generation() -> dict[str, Any]:
    """Restore the previous complete and hash-verified tunnel generation."""
    result = _invoke(["rollback-tunnel-generation"], timeout=COMMAND_TIMEOUT_SECONDS)
    rollback = result.get("rollback")
    if (
        not isinstance(rollback, dict)
        or rollback.get("restored") is not True
        or rollback.get("service_state") != "stopped"
    ):
        raise CoreLifecycleError("The multi-tunnel Core rollback receipt is invalid.")
    return rollback


def rollback_core_config() -> dict[str, Any]:
    """Restore only the immediately previous hash-verified config owned by this Manager."""
    result = _invoke(["rollback-config"], timeout=30)
    status = result.get("status")
    if not isinstance(status, dict):
        raise CoreLifecycleError("The Core config rollback response is invalid.")
    if not isinstance(result.get("config_id"), str):
        raise CoreLifecycleError("The Core config rollback response is incomplete.")
    return result
