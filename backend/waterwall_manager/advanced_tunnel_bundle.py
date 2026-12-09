"""Portable copy/paste bundles for complete advanced Client/Server designs.

WWM-ADVANCED1 is URL-safe Base64 with a SHA-256 integrity checksum. It is an
encoding, not encryption or sender authentication. Parsing never writes files
or interacts with WaterWall Core.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from typing import Any

from waterwall_manager.tunnel_store import (
    MAX_DESIGN_BYTES,
    TunnelDesignInvalid,
    validate_tunnel_design,
)

ADVANCED_BUNDLE_PREFIX = "WWM-ADVANCED1:"
ADVANCED_BUNDLE_FORMAT = "waterwall-manager-advanced-tunnel"
ADVANCED_BUNDLE_VERSION = 1
MAX_ADVANCED_BUNDLE_BYTES = MAX_DESIGN_BYTES + 2048
MAX_ADVANCED_BUNDLE_CHARS = len(ADVANCED_BUNDLE_PREFIX) + ((MAX_ADVANCED_BUNDLE_BYTES + 2) // 3) * 4
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_ENVELOPE_FIELDS = {"format", "version", "created_at", "design", "sha256"}


class AdvancedTunnelBundleError(ValueError):
    """A full advanced tunnel design bundle is malformed or unsupported."""


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise AdvancedTunnelBundleError("The advanced tunnel bundle contains unsupported JSON values.") from None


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
        raise AdvancedTunnelBundleError("The advanced tunnel code is not valid UTF-8 JSON.") from None
    if not isinstance(value, dict):
        raise AdvancedTunnelBundleError("The advanced tunnel code must contain a JSON object.")
    return value


def _timestamp(value: object, *, now: int | None = None) -> int:
    current_time = int(time.time()) if now is None else now
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value <= 0
        or value > current_time + 300
    ):
        raise AdvancedTunnelBundleError("The advanced tunnel code timestamp is invalid.")
    return value


def create_advanced_tunnel_bundle(
    design_value: object,
    *,
    created_at: int | None = None,
) -> dict[str, Any]:
    """Encode a normalized, bounded two-endpoint design for private copy/paste transfer."""
    try:
        design = validate_tunnel_design(design_value)
    except TunnelDesignInvalid as exc:
        raise AdvancedTunnelBundleError(str(exc)) from None
    timestamp = int(time.time()) if created_at is None else created_at
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0:
        raise AdvancedTunnelBundleError("The advanced tunnel bundle timestamp is invalid.")

    envelope: dict[str, Any] = {
        "format": ADVANCED_BUNDLE_FORMAT,
        "version": ADVANCED_BUNDLE_VERSION,
        "created_at": timestamp,
        "design": design,
    }
    digest = hashlib.sha256(_canonical_json(envelope)).hexdigest()
    encoded_object = {**envelope, "sha256": digest}
    raw = _canonical_json(encoded_object)
    if len(raw) > MAX_ADVANCED_BUNDLE_BYTES:
        raise AdvancedTunnelBundleError("The generated advanced tunnel code exceeds the size limit.")
    code = ADVANCED_BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return {
        "code": code,
        "format": ADVANCED_BUNDLE_PREFIX[:-1],
        "version": ADVANCED_BUNDLE_VERSION,
        "created_at": timestamp,
        "sha256": digest,
    }


def parse_advanced_tunnel_bundle(
    code: object,
    *,
    now: int | None = None,
) -> dict[str, Any]:
    """Decode, checksum and structurally validate a full advanced design code."""
    if not isinstance(code, str):
        raise AdvancedTunnelBundleError("Paste a WWM-ADVANCED1 tunnel code.")
    if len(code) > MAX_ADVANCED_BUNDLE_CHARS * 2:
        raise AdvancedTunnelBundleError("The advanced tunnel code is too large.")
    compact = "".join(code.split())
    if not compact.startswith(ADVANCED_BUNDLE_PREFIX):
        raise AdvancedTunnelBundleError("The code does not start with the supported WWM-ADVANCED1: prefix.")
    encoded = compact[len(ADVANCED_BUNDLE_PREFIX):]
    if (
        len(compact) > MAX_ADVANCED_BUNDLE_CHARS
        or not encoded
        or any(character not in _BASE64URL_ALPHABET for character in encoded)
    ):
        raise AdvancedTunnelBundleError("The advanced tunnel code contains invalid Base64URL text or is too large.")
    try:
        raw = base64.b64decode(
            encoded + "=" * ((4 - len(encoded) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise AdvancedTunnelBundleError("The advanced tunnel code is not valid Base64URL.") from None
    if not raw or len(raw) > MAX_ADVANCED_BUNDLE_BYTES:
        raise AdvancedTunnelBundleError("The decoded advanced tunnel bundle is empty or too large.")

    envelope = _decode_json_without_duplicate_keys(raw)
    if set(envelope) != _ENVELOPE_FIELDS:
        raise AdvancedTunnelBundleError("The advanced tunnel bundle has missing or unsupported fields.")
    if (
        envelope.get("format") != ADVANCED_BUNDLE_FORMAT
        or isinstance(envelope.get("version"), bool)
        or envelope.get("version") != ADVANCED_BUNDLE_VERSION
    ):
        raise AdvancedTunnelBundleError("This advanced tunnel code version is not supported.")
    timestamp = _timestamp(envelope.get("created_at"), now=now)

    supplied_digest = envelope.get("sha256")
    if not isinstance(supplied_digest, str) or not _HEX_SHA256.fullmatch(supplied_digest):
        raise AdvancedTunnelBundleError("The advanced tunnel bundle integrity field is invalid.")
    unsigned_envelope = {key: value for key, value in envelope.items() if key != "sha256"}
    actual_digest = hashlib.sha256(_canonical_json(unsigned_envelope)).hexdigest()
    if not hmac.compare_digest(supplied_digest, actual_digest):
        raise AdvancedTunnelBundleError("The advanced tunnel code was changed or corrupted.")

    try:
        design = validate_tunnel_design(envelope.get("design"))
    except TunnelDesignInvalid as exc:
        raise AdvancedTunnelBundleError(str(exc)) from None
    return {
        "format": ADVANCED_BUNDLE_FORMAT,
        "version": ADVANCED_BUNDLE_VERSION,
        "created_at": timestamp,
        "design": design,
        "sha256": actual_digest,
    }
