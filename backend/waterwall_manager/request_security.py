"""Strict HTTP Host and same-origin checks for the Manager panel."""

from __future__ import annotations

import ipaddress
import os
import re
from urllib.parse import urlsplit

from fastapi import Request


class RequestSecurityConfigurationError(RuntimeError):
    """Raised when the installed panel's request-security configuration is invalid."""


class InvalidHostHeader(ValueError):
    """Raised when a request Host authority is malformed or not allowed."""


class InvalidOriginHeader(ValueError):
    """Raised when a request is not same-origin with the HTTP panel."""


_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _normalize_host(value: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or "%" in value
        or any(ord(char) < 33 or ord(char) == 127 for char in value)
    ):
        raise InvalidHostHeader("Invalid hostname.")

    candidate = value[:-1] if value.endswith(".") else value
    if not candidate:
        raise InvalidHostHeader("Invalid hostname.")

    try:
        return ipaddress.ip_address(candidate).compressed.lower()
    except ValueError:
        pass

    try:
        normalized = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidHostHeader("Invalid hostname.") from exc

    if len(normalized) > 253:
        raise InvalidHostHeader("Invalid hostname.")
    labels = normalized.split(".")
    if any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise InvalidHostHeader("Invalid hostname.")
    return normalized


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _configured_allowed_hosts() -> set[str]:
    raw = os.environ.get("WATERWALL_MANAGER_ALLOWED_HOSTS", "")
    allowed = {"localhost"}
    if not raw:
        return allowed

    for item in raw.split(","):
        candidate = item.strip()
        if not candidate:
            continue
        try:
            allowed.add(_normalize_host(candidate))
        except InvalidHostHeader as exc:
            raise RequestSecurityConfigurationError(
                "WATERWALL_MANAGER_ALLOWED_HOSTS contains an invalid entry."
            ) from exc
    return allowed


def _expected_panel_port(request: Request) -> int:
    configured = os.environ.get("WATERWALL_MANAGER_PORT", "")
    if configured:
        try:
            port = int(configured, 10)
        except ValueError as exc:
            raise RequestSecurityConfigurationError(
                "WATERWALL_MANAGER_PORT is invalid."
            ) from exc
        if not 1024 <= port <= 65535:
            raise RequestSecurityConfigurationError("WATERWALL_MANAGER_PORT is invalid.")
        return port

    server = request.scope.get("server")
    if isinstance(server, (tuple, list)) and len(server) >= 2:
        try:
            port = int(server[1])
        except (TypeError, ValueError):
            port = 0
        if 1 <= port <= 65535:
            return port

    scheme = str(request.scope.get("scheme", "http")).lower()
    return 443 if scheme == "https" else 80


def _parse_authority(authority: str, *, default_port: int) -> tuple[str, int]:
    if (
        not authority
        or authority != authority.strip()
        or any(ord(char) < 33 or ord(char) == 127 for char in authority)
        or any(char in authority for char in "/\\?#@,")
    ):
        raise InvalidHostHeader("Invalid authority.")

    try:
        parsed = urlsplit(f"//{authority}")
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise InvalidHostHeader("Invalid authority.") from exc

    if (
        not hostname
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise InvalidHostHeader("Invalid authority.")

    normalized_host = _normalize_host(hostname)
    selected_port = default_port if port is None else port
    if not 1 <= selected_port <= 65535:
        raise InvalidHostHeader("Invalid port.")
    return normalized_host, selected_port


def _header_values(request: Request, name: str) -> list[str]:
    expected = name.encode("ascii")
    values: list[str] = []
    for key, value in request.scope.get("headers", []):
        if isinstance(key, bytes) and key.lower() == expected:
            values.append(value.decode("latin-1") if isinstance(value, bytes) else str(value))
    return values


def _origin_authority(
    value: str,
    *,
    request_scheme: str,
    default_port: int,
    allow_path: bool,
) -> tuple[str, int]:
    if not value or value != value.strip() or any(ord(char) < 33 or ord(char) == 127 for char in value):
        raise InvalidOriginHeader("Invalid request origin.")

    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise InvalidOriginHeader("Invalid request origin.") from exc

    if (
        parsed.scheme.lower() != request_scheme
        or parsed.scheme.lower() != "http"
        or not parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (not allow_path and (parsed.path or parsed.query))
    ):
        raise InvalidOriginHeader("Request origin does not match the panel.")

    try:
        host, port = _parse_authority(parsed.netloc, default_port=default_port)
    except InvalidHostHeader as exc:
        raise InvalidOriginHeader("Invalid request origin.") from exc

    return host, port


def validate_panel_request(request: Request) -> None:
    """Validate Host and browser origin without trusting forwarded headers."""

    request_scheme = str(request.scope.get("scheme", "http")).lower()
    if request_scheme != "http":
        raise InvalidOriginHeader("The panel is HTTP-only.")

    host_values = _header_values(request, "host")
    if len(host_values) != 1:
        raise InvalidHostHeader("Exactly one Host header is required.")

    expected_port = _expected_panel_port(request)
    host, host_port = _parse_authority(host_values[0], default_port=80)
    if host_port != expected_port:
        raise InvalidHostHeader("Host port does not match the panel listener.")

    allowed = _configured_allowed_hosts()
    if not _is_ip_literal(host) and host not in allowed:
        raise InvalidHostHeader("Host is not allowed.")

    origin_values = _header_values(request, "origin")
    if len(origin_values) > 1:
        raise InvalidOriginHeader("Exactly one Origin header is allowed.")

    if origin_values:
        origin_host, origin_port = _origin_authority(
            origin_values[0],
            request_scheme=request_scheme,
            default_port=80,
            allow_path=False,
        )
        if (origin_host, origin_port) != (host, host_port):
            raise InvalidOriginHeader("Cross-origin request rejected.")
        return

    if request.method.upper() not in _UNSAFE_METHODS:
        return

    fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if fetch_site in {"cross-site", "same-site"}:
        raise InvalidOriginHeader("Cross-site state-changing request rejected.")

    referer_values = _header_values(request, "referer")
    if len(referer_values) > 1:
        raise InvalidOriginHeader("Exactly one Referer header is allowed.")
    if referer_values:
        referer_host, referer_port = _origin_authority(
            referer_values[0],
            request_scheme=request_scheme,
            default_port=80,
            allow_path=True,
        )
        if (referer_host, referer_port) != (host, host_port):
            raise InvalidOriginHeader("Cross-origin request rejected.")
