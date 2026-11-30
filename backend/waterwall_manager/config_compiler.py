"""Deterministic, read-only compiler for a generic two-endpoint WaterWall pair.

The compiler accepts any endpoint identifiers; it has no country, provider, or
geographic assumptions. It returns two normalized config artifacts in memory and
never writes files or contacts remote hosts.
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from typing import Any

from waterwall_manager.pair_validator import (
    ALGORITHM_ALIASES,
    PairValidationError,
    validate_config_pair,
)

COMPILER_VERSION = "0.1.0"
ENDPOINT_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
ENCRYPTION_DEFAULTS = {
    "packet-mode": False,
    "salt": "waterwall-encryption",
    "kdf-iterations": 12000,
    "max-frame-size": 16356,
}


class ConfigCompileError(RuntimeError):
    """Raised when a validation dependency is unavailable."""


def _issue(path: str, message: str) -> dict[str, str]:
    return {"path": path, "message": message}


def _endpoint(
    value: Any,
    path: str,
    errors: list[dict[str, str]],
) -> dict[str, str] | None:
    if not isinstance(value, dict):
        errors.append(_issue(path, "An endpoint object with a stable id is required."))
        return None

    endpoint_id = value.get("id")
    if not isinstance(endpoint_id, str) or not ENDPOINT_ID_PATTERN.fullmatch(endpoint_id):
        errors.append(
            _issue(
                f"{path}.id",
                "Use 1-63 lowercase letters, digits, dots, underscores or hyphens; "
                "the first character must be a letter or digit.",
            )
        )
        return None

    label = value.get("label", endpoint_id)
    if not isinstance(label, str) or not label.strip() or len(label.strip()) > 80:
        errors.append(_issue(f"{path}.label", "label must contain 1-80 visible characters."))
        return None

    return {"id": endpoint_id, "label": label.strip()}


def _normalize_encryption_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    client_name: str,
    server_name: str,
) -> list[dict[str, str]]:
    """Make documented Encryption defaults explicit and canonical on both sides."""
    client_settings = client_node["settings"]
    server_settings = server_node["settings"]
    client_packet = client_settings.get("packet-mode", False)
    server_packet = server_settings.get("packet-mode", False)

    # The pair validator has already established that the effective values agree.
    packet_mode = client_packet is True
    salt = client_settings.get("salt", ENCRYPTION_DEFAULTS["salt"])
    iterations = client_settings.get(
        "kdf-iterations", ENCRYPTION_DEFAULTS["kdf-iterations"]
    )

    def effective_algorithm(settings: dict[str, Any]) -> Any:
        value = settings.get("algorithm", settings.get("method"))
        if value is None:
            return "xchacha20-poly1305" if packet_mode else "chacha20-poly1305"
        if isinstance(value, str):
            normalized = value.casefold()
            return ALGORITHM_ALIASES.get(normalized, normalized)
        return value

    algorithm = effective_algorithm(client_settings)
    normalized: list[dict[str, str]] = []

    for side, node_name, settings in (
        ("client", client_name, client_settings),
        ("server", server_name, server_settings),
    ):
        node_path = f"{side}_config.nodes[{node_name}].settings"

        before = settings.get("packet-mode")
        settings["packet-mode"] = packet_mode
        if before is None:
            normalized.append(
                {"path": f"{node_path}.packet-mode", "change": "added documented default false"}
            )

        before = settings.get("salt")
        settings["salt"] = salt
        if before is None:
            normalized.append(
                {"path": f"{node_path}.salt", "change": "added documented default"}
            )

        before = settings.get("kdf-iterations")
        settings["kdf-iterations"] = iterations
        if before is None:
            normalized.append(
                {"path": f"{node_path}.kdf-iterations", "change": "added documented default"}
            )

        before_algorithm = settings.get("algorithm", settings.get("method"))
        if "method" in settings:
            settings.pop("method")
        settings["algorithm"] = algorithm
        if before_algorithm is None:
            normalized.append(
                {"path": f"{node_path}.algorithm", "change": "added effective documented default"}
            )
        elif before_algorithm != algorithm:
            normalized.append(
                {"path": f"{node_path}.algorithm", "change": "canonicalized documented alias"}
            )

        if not packet_mode:
            before = settings.get("max-frame-size")
            settings.setdefault("max-frame-size", ENCRYPTION_DEFAULTS["max-frame-size"])
            if before is None:
                normalized.append(
                    {
                        "path": f"{node_path}.max-frame-size",
                        "change": "added documented stream default",
                    }
                )

    return normalized


def _find_named_node(document: dict[str, Any], name: str) -> dict[str, Any] | None:
    nodes = document.get("nodes")
    if not isinstance(nodes, list):
        return None
    for node in nodes:
        if isinstance(node, dict) and node.get("name") == name:
            return node
    return None


def _artifact(
    role: str,
    endpoint: dict[str, str],
    document: dict[str, Any],
) -> dict[str, Any]:
    file_name = f"waterwall-{role}-{endpoint['id']}.json"
    canonical = json.dumps(
        document,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return {
        "endpoint_id": endpoint["id"],
        "endpoint_label": endpoint["label"],
        "file_name": file_name,
        "sha256": hashlib.sha256(canonical).hexdigest(),
        "config": document,
    }


def compile_config_pair(request: dict[str, Any]) -> dict[str, Any]:
    """Validate, normalize and return two WaterWall config artifacts in memory.

    Request shape:
      {
        "client_endpoint": {"id": "edge-a", "label": "Primary node"},
        "server_endpoint": {"id": "edge-b", "label": "Remote node"},
        "client_config": {...},
        "server_config": {...},
        "pairs": [{"client_node": "enc-out", "server_node": "enc-in"}]
      }

    "client" and "server" describe WaterWall protocol roles, not country or
    deployment location. Endpoint identifiers are entirely user-defined.
    """
    errors: list[dict[str, str]] = []
    client_endpoint = _endpoint(
        request.get("client_endpoint"), "client_endpoint", errors
    )
    server_endpoint = _endpoint(
        request.get("server_endpoint"), "server_endpoint", errors
    )

    pairs = request.get("pairs")
    if not isinstance(pairs, list) or not pairs:
        errors.append(
            _issue("pairs", "At least one explicit client_node/server_node mapping is required.")
        )
        pairs = []

    pair_request = {
        "client_config": request.get("client_config"),
        "server_config": request.get("server_config"),
        "pairs": pairs,
    }
    try:
        validation = validate_config_pair(pair_request)
    except PairValidationError as exc:
        raise ConfigCompileError("Config pair validation is unavailable") from exc

    errors.extend(validation["errors"])
    errors.sort(key=lambda item: (item["path"], item["message"]))

    if errors or client_endpoint is None or server_endpoint is None or not validation["valid"]:
        return {
            "compiled": False,
            "compiler_version": COMPILER_VERSION,
            "endpoints": {
                "client": client_endpoint,
                "server": server_endpoint,
            },
            "artifacts": None,
            "pair_manifest": [],
            "normalizations": [],
            "validation": validation,
            "errors": errors,
            "warnings": validation["warnings"],
            "runtime_validation_required": True,
            "message": "Compilation stopped. Fix all endpoint, graph and pair-validation errors first.",
        }

    # The input objects remain untouched; only deep copies are normalized.
    client_document = deepcopy(request["client_config"])
    server_document = deepcopy(request["server_config"])
    normalizations: list[dict[str, str]] = []
    manifest: list[dict[str, str]] = []

    for pair in pairs:
        client_name = pair["client_node"]
        server_name = pair["server_node"]
        client_node = _find_named_node(client_document, client_name)
        server_node = _find_named_node(server_document, server_name)
        # Existence and role compatibility were already verified by validation.
        if (
            client_node is not None
            and server_node is not None
            and client_node.get("type") == "EncryptionClient"
            and server_node.get("type") == "EncryptionServer"
        ):
            normalizations.extend(
                _normalize_encryption_pair(
                    client_node,
                    server_node,
                    client_name,
                    server_name,
                )
            )

        manifest.append(
            {
                "client_node": client_name,
                "server_node": server_name,
                "client_type": client_node["type"],
                "server_type": server_node["type"],
            }
        )

    # Revalidate the exact normalized documents that will be returned.
    final_validation = validate_config_pair(
        {
            "client_config": client_document,
            "server_config": server_document,
            "pairs": pairs,
        }
    )
    if not final_validation["valid"]:
        return {
            "compiled": False,
            "compiler_version": COMPILER_VERSION,
            "endpoints": {
                "client": client_endpoint,
                "server": server_endpoint,
            },
            "artifacts": None,
            "pair_manifest": manifest,
            "normalizations": normalizations,
            "validation": final_validation,
            "errors": final_validation["errors"],
            "warnings": final_validation["warnings"],
            "runtime_validation_required": True,
            "message": "The normalized pair failed its final validation; no artifacts were produced.",
        }

    return {
        "compiled": True,
        "compiler_version": COMPILER_VERSION,
        "endpoints": {
            "client": client_endpoint,
            "server": server_endpoint,
        },
        "artifacts": {
            "client": _artifact("client", client_endpoint, client_document),
            "server": _artifact("server", server_endpoint, server_document),
        },
        "pair_manifest": manifest,
        "normalizations": normalizations,
        "validation": final_validation,
        "errors": [],
        "warnings": final_validation["warnings"],
        "runtime_validation_required": True,
        "message": (
            "Two normalized config artifacts were generated in memory. Review both files "
            "and validate them with the exact installed WaterWall builds before deployment."
        ),
    }
