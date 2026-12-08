"""Portable, copy/paste client bundles for the two-panel tunnel wizard.

The WWM1 envelope is URL-safe Base64, not encryption. It deliberately contains
only the generated Client graph (including its shared encryption secret), never
the Server graph or the Server's final local-service destination.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import ipaddress
import json
import re
import time
from typing import Any

BUNDLE_PREFIX = "WWM1:"
BUNDLE_FORMAT = "waterwall-manager-tunnel"
BUNDLE_VERSION = 1
MAX_BUNDLE_BYTES = 1024 * 1024
MAX_BUNDLE_CHARS = 2 * 1024 * 1024
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


class TunnelBundleError(ValueError):
    """A portable tunnel bundle is malformed, unsafe, or unsupported."""


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise TunnelBundleError("The tunnel bundle contains unsupported JSON values.") from None


def _decode_json_without_duplicate_keys(raw: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise TunnelBundleError("The tunnel code is not valid UTF-8 JSON.") from None
    if not isinstance(value, dict):
        raise TunnelBundleError("The tunnel code must contain a JSON object.")
    return value


def _validate_address(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 255
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "/" in value
    ):
        raise TunnelBundleError(f"The {field} in the tunnel code is invalid.")
    return value


def _validate_connector_address(value: object, field: str) -> str:
    address = _validate_address(value, field)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    if parsed.is_unspecified:
        raise TunnelBundleError(f"The {field} must be a reachable address, not a wildcard listener address.")
    return address


def _validate_port(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise TunnelBundleError(f"The {field} in the tunnel code must be a port from 1 to 65535.")
    return value


def validate_client_endpoint_config(config: object) -> dict[str, Any]:
    """Accept only the small graph shape produced by the high-level tunnel builder."""
    if not isinstance(config, dict):
        raise TunnelBundleError("The tunnel code does not contain a Client config object.")
    size = len(_canonical_json(config))
    if size > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The Client config in the tunnel code is too large.")

    nodes = config.get("nodes")
    if not isinstance(nodes, list) or len(nodes) not in {2, 3}:
        raise TunnelBundleError("The tunnel code does not contain a supported Client graph.")
    if any(not isinstance(node, dict) for node in nodes):
        raise TunnelBundleError("The Client graph contains an invalid node.")

    names = [node.get("name") for node in nodes]
    if (
        any(not isinstance(name, str) or not name for name in names)
        or len(set(names)) != len(names)
    ):
        raise TunnelBundleError("The Client graph node names are invalid.")

    by_type: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        node_type = node.get("type")
        if node_type not in {"TcpListener", "EncryptionClient", "TcpConnector"}:
            raise TunnelBundleError("Only a generated TCP Client graph can be imported from this code.")
        by_type.setdefault(node_type, []).append(node)

    encrypted = "EncryptionClient" in by_type
    expected_types = {"TcpListener", "TcpConnector"}
    if encrypted:
        expected_types.add("EncryptionClient")
    if set(by_type) != expected_types or any(len(items) != 1 for items in by_type.values()):
        raise TunnelBundleError("The Client graph must contain one listener, one connector and at most one EncryptionClient.")
    if len(nodes) != (3 if encrypted else 2):
        raise TunnelBundleError("The Client graph has an unsupported number of nodes.")

    listener = by_type["TcpListener"][0]
    connector = by_type["TcpConnector"][0]
    listener_settings = listener.get("settings")
    connector_settings = connector.get("settings")
    if not isinstance(listener_settings, dict) or not isinstance(connector_settings, dict):
        raise TunnelBundleError("The Client listener or connector settings are invalid.")

    _validate_address(listener_settings.get("address"), "Client listen address")
    _validate_port(listener_settings.get("port"), "Client listen port")
    server_address = _validate_connector_address(connector_settings.get("address"), "Server address")
    server_port = _validate_port(connector_settings.get("port"), "Server port")

    if encrypted:
        encryption = by_type["EncryptionClient"][0]
        encryption_settings = encryption.get("settings")
        if not isinstance(encryption_settings, dict):
            raise TunnelBundleError("The Client encryption settings are invalid.")
        password = encryption_settings.get("password")
        salt = encryption_settings.get("salt")
        iterations = encryption_settings.get("kdf-iterations")
        if (
            not isinstance(password, str)
            or not password
            or len(password.encode("utf-8")) > 32
            or not isinstance(salt, str)
            or len(salt.encode("utf-8")) > 32
            or isinstance(iterations, bool)
            or not isinstance(iterations, int)
            or not 1 <= iterations <= 1_000_000
            or encryption_settings.get("algorithm") != "chacha20-poly1305"
            or encryption_settings.get("packet-mode", False) is not False
        ):
            raise TunnelBundleError("The generated AEAD Client settings are invalid.")
        if listener.get("next") != encryption.get("name") or encryption.get("next") != connector.get("name"):
            raise TunnelBundleError("The Client graph links do not match the supported encrypted tunnel layout.")
    elif listener.get("next") != connector.get("name"):
        raise TunnelBundleError("The Client graph links do not match the supported TCP forwarding layout.")

    if "next" in connector:
        raise TunnelBundleError("The Client connector must be the final node.")

    return {
        "config": config,
        "server": {"address": server_address, "port": server_port},
        "encrypted": encrypted,
    }


def create_client_tunnel_bundle(client_config: object, *, created_at: int | None = None) -> dict[str, Any]:
    """Create a WWM1 bundle that exports only the generated Client endpoint."""
    validated = validate_client_endpoint_config(client_config)
    timestamp = int(time.time()) if created_at is None else created_at
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0:
        raise TunnelBundleError("The tunnel bundle timestamp is invalid.")

    envelope: dict[str, Any] = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "role": "client",
        "created_at": timestamp,
        "server": validated["server"],
        "client_config": validated["config"],
    }
    digest = hashlib.sha256(_canonical_json(envelope)).hexdigest()
    encoded_object = {**envelope, "sha256": digest}
    raw = _canonical_json(encoded_object)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The generated tunnel code exceeds the 1 MiB size limit.")
    code = BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return {
        "code": code,
        "format": BUNDLE_PREFIX[:-1],
        "version": BUNDLE_VERSION,
        "server": validated["server"],
        "encrypted": validated["encrypted"],
        "created_at": timestamp,
        "sha256": digest,
    }


def parse_client_tunnel_bundle(code: object, *, now: int | None = None) -> dict[str, Any]:
    """Decode and integrity-check a WWM1 code without trusting any of its fields."""
    if not isinstance(code, str):
        raise TunnelBundleError("Paste a WWM1 tunnel code.")
    compact = "".join(code.split())
    if not compact.startswith(BUNDLE_PREFIX):
        raise TunnelBundleError("The code does not start with the supported WWM1: prefix.")
    encoded = compact[len(BUNDLE_PREFIX):]
    if (
        len(compact) > MAX_BUNDLE_CHARS
        or not encoded
        or any(character not in _BASE64URL_ALPHABET for character in encoded)
    ):
        raise TunnelBundleError("The WWM1 code contains invalid Base64URL text or is too large.")
    try:
        raw = base64.b64decode(
            encoded + "=" * ((4 - len(encoded) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise TunnelBundleError("The WWM1 code is not valid Base64URL.") from None
    if not raw or len(raw) > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The decoded tunnel bundle is empty or too large.")

    envelope = _decode_json_without_duplicate_keys(raw)
    expected_fields = {
        "format", "version", "role", "created_at", "server", "client_config", "sha256"
    }
    if set(envelope) != expected_fields:
        raise TunnelBundleError("The WWM1 bundle has missing or unsupported fields.")
    if (
        envelope.get("format") != BUNDLE_FORMAT
        or isinstance(envelope.get("version"), bool)
        or envelope.get("version") != BUNDLE_VERSION
        or envelope.get("role") != "client"
    ):
        raise TunnelBundleError("This tunnel code version or endpoint role is not supported.")

    timestamp = envelope.get("created_at")
    current_time = int(time.time()) if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > current_time + 300
    ):
        raise TunnelBundleError("The tunnel code timestamp is invalid.")

    supplied_digest = envelope.get("sha256")
    if not isinstance(supplied_digest, str) or not _HEX_SHA256.fullmatch(supplied_digest):
        raise TunnelBundleError("The WWM1 integrity field is invalid.")
    unsigned_envelope = {key: value for key, value in envelope.items() if key != "sha256"}
    actual_digest = hashlib.sha256(_canonical_json(unsigned_envelope)).hexdigest()
    if not hmac.compare_digest(supplied_digest, actual_digest):
        raise TunnelBundleError("The tunnel code was changed or corrupted.")

    validated = validate_client_endpoint_config(envelope.get("client_config"))
    server = envelope.get("server")
    if not isinstance(server, dict) or set(server) != {"address", "port"}:
        raise TunnelBundleError("The Server endpoint metadata is invalid.")
    normalized_server = {
        "address": _validate_connector_address(server.get("address"), "Server address"),
        "port": _validate_port(server.get("port"), "Server port"),
    }
    if normalized_server != validated["server"]:
        raise TunnelBundleError("The Server details do not match the Client connector in this code.")

    return {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "role": "client",
        "created_at": timestamp,
        "server": normalized_server,
        "client_config": copy.deepcopy(validated["config"]),
        "encrypted": validated["encrypted"],
        "sha256": actual_digest,
    }


def set_client_listener(config: dict[str, Any], address: object, port: object) -> dict[str, Any]:
    """Return a copy with only its single generated Client listener changed."""
    validated = validate_client_endpoint_config(config)
    listen_address = _validate_address(address, "Client listen address")
    listen_port = _validate_port(port, "Client listen port")
    updated = copy.deepcopy(validated["config"])
    listener = next(node for node in updated["nodes"] if node.get("type") == "TcpListener")
    listener["settings"]["address"] = listen_address
    listener["settings"]["port"] = listen_port
    return updated
