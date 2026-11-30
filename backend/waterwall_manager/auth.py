"""Small single-admin authentication primitives for the HTTP panel."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from collections import defaultdict, deque
from typing import Any

SESSION_COOKIE = "wwm_session"
CSRF_COOKIE = "wwm_csrf"
SESSION_TTL_SECONDS = 8 * 60 * 60
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_login_attempts: dict[str, deque[float]] = defaultdict(deque)
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9_-]{32,100}$")


def hash_password(password: str, *, salt: bytes | None = None) -> str:
    """Create a scrypt password hash for installer provisioning."""
    if len(password) < 12:
        raise ValueError("Administrator password must contain at least 12 characters")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P
    )
    return "scrypt$%d$%d$%d$%s$%s" % (
        _SCRYPT_N,
        _SCRYPT_R,
        _SCRYPT_P,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str | None) -> bool:
    if not encoded:
        return False
    try:
        algorithm, n, r, p, salt_text, digest_text = encoded.split("$", 5)
        if algorithm != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, UnicodeError):
        return False


def valid_username(username: str) -> bool:
    return bool(_USERNAME_PATTERN.fullmatch(username))


def get_base_path() -> str | None:
    value = os.environ.get("WATERWALL_MANAGER_BASE_PATH", "")
    return value if _PATH_PATTERN.fullmatch(value) else None


def _secret() -> bytes | None:
    value = os.environ.get("WATERWALL_MANAGER_SESSION_SECRET", "")
    try:
        decoded = base64.urlsafe_b64decode(value.encode("ascii"))
    except (ValueError, UnicodeError):
        return None
    return decoded if len(decoded) >= 32 else None


def auth_ready() -> bool:
    username = os.environ.get("WATERWALL_MANAGER_ADMIN_USERNAME", "")
    return (
        valid_username(username)
        and bool(os.environ.get("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH"))
        and _secret() is not None
        and get_base_path() is not None
    )


def verify_credentials(username: str, password: str) -> bool:
    configured_username = os.environ.get("WATERWALL_MANAGER_ADMIN_USERNAME", "")
    username_ok = hmac.compare_digest(
        username.encode("utf-8"), configured_username.encode("utf-8")
    )
    password_ok = verify_password(
        password, os.environ.get("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH")
    )
    return username_ok and password_ok


def _sign(payload: str) -> str:
    secret = _secret()
    if secret is None:
        raise RuntimeError("Authentication is not provisioned")
    signature = hmac.new(secret, payload.encode("ascii"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")


def issue_session() -> tuple[str, str]:
    expires = int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_urlsafe(24)
    payload = f"admin:{expires}:{nonce}"
    token = base64.urlsafe_b64encode(payload.encode("ascii")).decode("ascii").rstrip("=")
    csrf = secrets.token_urlsafe(32)
    return f"{token}.{_sign(token)}", csrf


def validate_session(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    payload, signature = token.rsplit(".", 1)
    try:
        if not hmac.compare_digest(_sign(payload), signature):
            return False
        decoded = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode("ascii")
        role, expires, nonce = decoded.split(":", 2)
        return role == "admin" and bool(nonce) and int(expires) >= int(time.time())
    except (ValueError, UnicodeError, RuntimeError):
        return False


def csrf_valid(cookie_value: str | None, header_value: str | None) -> bool:
    return bool(cookie_value and header_value and hmac.compare_digest(cookie_value, header_value))


def login_allowed(client_key: str, *, now: float | None = None) -> bool:
    now = time.monotonic() if now is None else now
    attempts = _login_attempts[client_key]
    while attempts and now - attempts[0] > 300:
        attempts.popleft()
    return len(attempts) < 5


def record_failed_login(client_key: str, *, now: float | None = None) -> None:
    _login_attempts[client_key].append(time.monotonic() if now is None else now)


def clear_login_attempts(client_key: str) -> None:
    _login_attempts.pop(client_key, None)


def public_auth_state(*, authenticated: bool = False) -> dict[str, Any]:
    return {
        "configured": auth_ready(),
        "authenticated": authenticated,
        "authentication": "single-admin",
    }
