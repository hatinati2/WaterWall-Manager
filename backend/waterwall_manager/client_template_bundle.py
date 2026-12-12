"""Short-lived, copy/paste transfer codes for one validated Client endpoint.

This format is intentionally separate from legacy WWM1 and WWM-ADVANCED1.
It carries only the Client endpoint configuration; it never includes the
Server graph or the Server's final local-service destination.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
import time
from typing import Any

TEMPLATE_BUNDLE_PREFIX = "WWM-TEMPLATE1:"
TEMPLATE_BUNDLE_FORMAT = "waterwall-manager-client-endpoint"
TEMPLATE_BUNDLE_VERSION = 1
TEMPLATE_BUNDLE_TTL_SECONDS = 300
MAX_TEMPLATE_CLIENT_CONFIG_BYTES = 4 * 1024 * 1024
TEMPLATE_BUNDLE_MAX_BYTES = MAX_TEMPLATE_CLIENT_CONFIG_BYTES + 16 * 1024
TEMPLATE_BUNDLE_MAX_CHARS = len(TEMPLATE_BUNDLE_PREFIX) + ((TEMPLATE_BUNDLE_MAX_BYTES + 2) // 3) * 4
MAX_TEMPLATE_GRAPH_NODES = 256

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ClientTemplateBundleError(ValueError):
    """A short-lived Client endpoint code is invalid, unsafe or unsupported."""


def _canonical_json(value: Any) -> bytes:
    try:
        text = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        return text.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise ClientTemplateBundleError("The Client endpoint contains unsupported JSON values.") from None


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ClientTemplateBundleError("Duplicate JSON object keys are not allowed.")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ClientTemplateBundleError("Non-finite JSON numbers are not allowed.")


def create_client_template_bundle(
    client_config: object,
    *,
    name: str,
    issued_at: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create a five-minute code containing exactly one Client endpoint graph."""
    if not isinstance(client_config, dict):
        raise ClientTemplateBundleError("The Client endpoint config must be a JSON object.")
    nodes = client_config.get("nodes")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_TEMPLATE_GRAPH_NODES:
        raise ClientTemplateBundleError("The Client endpoint must contain 1 to 256 nodes.")
    if not isinstance(name, str) or not name or name != name.strip() or len(name) > 80:
        raise ClientTemplateBundleError("The tunnel name must contain 1 to 80 trimmed characters.")
    if any(ord(character) < 32 or ord(character) == 127 for character in name):
        raise ClientTemplateBundleError("The tunnel name contains control characters.")

    timestamp = int(time.time()) if issued_at is None else issued_at
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0:
        raise ClientTemplateBundleError("The transfer-code issue time is invalid.")
    token = secrets.token_urlsafe(24) if nonce is None else nonce
    if not isinstance(token, str) or not _NONCE_RE.fullmatch(token):
        raise ClientTemplateBundleError("The transfer-code nonce is invalid.")

    client_bytes = _canonical_json(client_config)
    if len(client_bytes) > MAX_TEMPLATE_CLIENT_CONFIG_BYTES:
        raise ClientTemplateBundleError("The Client endpoint config exceeds the transfer-code size limit.")

    envelope: dict[str, Any] = {
        "format": TEMPLATE_BUNDLE_FORMAT,
        "version": TEMPLATE_BUNDLE_VERSION,
        "role": "client",
        "name": name,
        "issued_at": timestamp,
        "expires_at": timestamp + TEMPLATE_BUNDLE_TTL_SECONDS,
        "nonce": token,
        "client_config": client_config,
    }
    digest = hashlib.sha256(_canonical_json(envelope)).hexdigest()
    encoded_object = {**envelope, "sha256": digest}
    raw = _canonical_json(encoded_object)
    if len(raw) > TEMPLATE_BUNDLE_MAX_BYTES:
        raise ClientTemplateBundleError("The generated transfer code exceeds the size limit.")
    code = TEMPLATE_BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(code) > TEMPLATE_BUNDLE_MAX_CHARS:
        raise ClientTemplateBundleError("The generated transfer code exceeds the encoded size limit.")
    return {
        "code": code,
        "format": TEMPLATE_BUNDLE_PREFIX[:-1],
        "version": TEMPLATE_BUNDLE_VERSION,
        "role": "client",
        "name": name,
        "issued_at": timestamp,
        "expires_at": timestamp + TEMPLATE_BUNDLE_TTL_SECONDS,
        "expires_in_seconds": TEMPLATE_BUNDLE_TTL_SECONDS,
        "sha256": digest,
    }


def parse_client_template_bundle(
    code: object,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Decode and validate a non-expired Client endpoint code."""
    if not isinstance(code, str):
        raise ClientTemplateBundleError("Paste a WWM-TEMPLATE1 Client endpoint code.")
    compact = "".join(code.split())
    if not compact.startswith(TEMPLATE_BUNDLE_PREFIX):
        raise ClientTemplateBundleError("The code must start with the WWM-TEMPLATE1: prefix.")
    encoded = compact[len(TEMPLATE_BUNDLE_PREFIX):]
    if (
        len(compact) > TEMPLATE_BUNDLE_MAX_CHARS
        or not encoded
        or not _BASE64URL_RE.fullmatch(encoded)
    ):
        raise ClientTemplateBundleError("The Client endpoint code contains invalid Base64URL text or is too large.")
    if len(encoded) % 4 == 1:
        raise ClientTemplateBundleError("The Client endpoint code has invalid Base64URL padding.")

    try:
        raw = base64.b64decode(
            encoded + "=" * ((4 - len(encoded) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise ClientTemplateBundleError("The Client endpoint code is not valid Base64URL.") from None
    if not raw or len(raw) > TEMPLATE_BUNDLE_MAX_BYTES:
        raise ClientTemplateBundleError("The Client endpoint code is empty or too large.")

    try:
        envelope = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except ClientTemplateBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise ClientTemplateBundleError("The Client endpoint code is not strict UTF-8 JSON.") from None
    if not isinstance(envelope, dict):
        raise ClientTemplateBundleError("The Client endpoint code must contain a JSON object.")

    expected_fields = {
        "format", "version", "role", "name", "issued_at",
        "expires_at", "nonce", "client_config", "sha256",
    }
    if set(envelope) != expected_fields:
        raise ClientTemplateBundleError("The Client endpoint code has missing or unsupported fields.")
    if (
        envelope.get("format") != TEMPLATE_BUNDLE_FORMAT
        or isinstance(envelope.get("version"), bool)
        or envelope.get("version") != TEMPLATE_BUNDLE_VERSION
        or envelope.get("role") != "client"
    ):
        raise ClientTemplateBundleError("This Client endpoint code version or role is unsupported.")

    issued_at = envelope.get("issued_at")
    expires_at = envelope.get("expires_at")
    current_time = int(time.time()) if now is None else now
    if (
        isinstance(current_time, bool)
        or not isinstance(current_time, int)
        or current_time < 0
        or isinstance(issued_at, bool)
        or not isinstance(issued_at, int)
        or issued_at <= 0
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, int)
        or expires_at != issued_at + TEMPLATE_BUNDLE_TTL_SECONDS
        or issued_at > current_time + 30
        or expires_at <= current_time
    ):
        raise ClientTemplateBundleError("The Client endpoint code has expired or has an invalid time window.")

    nonce = envelope.get("nonce")
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ClientTemplateBundleError("The Client endpoint code nonce is invalid.")
    name = envelope.get("name")
    if (
        not isinstance(name, str)
        or not name
        or name != name.strip()
        or len(name) > 80
        or any(ord(character) < 32 or ord(character) == 127 for character in name)
    ):
        raise ClientTemplateBundleError("The Client endpoint code name is invalid.")

    supplied_digest = envelope.get("sha256")
    if not isinstance(supplied_digest, str) or not _SHA256_RE.fullmatch(supplied_digest):
        raise ClientTemplateBundleError("The Client endpoint integrity field is invalid.")
    unsigned_envelope = {key: value for key, value in envelope.items() if key != "sha256"}
    actual_digest = hashlib.sha256(_canonical_json(unsigned_envelope)).hexdigest()
    if not secrets.compare_digest(supplied_digest, actual_digest):
        raise ClientTemplateBundleError("The Client endpoint code was changed or corrupted.")

    config = envelope.get("client_config")
    if not isinstance(config, dict):
        raise ClientTemplateBundleError("The Client endpoint graph is missing or invalid.")
    nodes = config.get("nodes")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_TEMPLATE_GRAPH_NODES:
        raise ClientTemplateBundleError("The Client endpoint must contain 1 to 256 nodes.")
    config_bytes = _canonical_json(config)
    if len(config_bytes) > MAX_TEMPLATE_CLIENT_CONFIG_BYTES:
        raise ClientTemplateBundleError("The Client endpoint config exceeds the transfer-code size limit.")

    return {
        "format": TEMPLATE_BUNDLE_FORMAT,
        "version": TEMPLATE_BUNDLE_VERSION,
        "role": "client",
        "name": name,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "nonce": nonce,
        "client_config": config,
        "sha256": actual_digest,
    }
