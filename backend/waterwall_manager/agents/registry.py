"""Durable, one-time Agent enrollment and explicit peer approval primitives.

No network listener or command dispatcher is implemented here. Callers must
protect this database in a Manager-owned private state directory.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

DEFAULT_PAIRING_TTL_SECONDS = 600
MIN_PAIRING_TTL_SECONDS = 30
MAX_PAIRING_TTL_SECONDS = 600
PAIRING_TOKEN_PREFIX = "wwm1."
PAIRING_TOKEN_PATTERN = re.compile(r"^wwm1\.[A-Za-z0-9_-]{43}$")
FINGERPRINT_PREFIX = "sha256:"
PEER_STATUSES = frozenset({"pending_approval", "approved", "revoked"})
MAX_AGENT_REQUEST_TTL_SECONDS = 60
MAX_AGENT_REQUEST_CLOCK_SKEW_SECONDS = 30
MAX_ACTIVE_AGENT_REQUEST_IDS = 4096
_AGENT_REQUEST_ID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-"
    r"[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS registry_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pairing_tokens (
    token_hash TEXT PRIMARY KEY,
    manager_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    noise_psk BLOB
);
CREATE INDEX IF NOT EXISTS pairing_tokens_expiry
    ON pairing_tokens(expires_at);
CREATE TABLE IF NOT EXISTS agent_peers (
    agent_id TEXT PRIMARY KEY,
    manager_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending_approval', 'approved', 'revoked')),
    created_at INTEGER NOT NULL,
    approved_at INTEGER,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS agent_peers_manager_status
    ON agent_peers(manager_id, status, created_at);
CREATE TABLE IF NOT EXISTS agent_request_replays (
    agent_id TEXT NOT NULL REFERENCES agent_peers(agent_id) ON DELETE RESTRICT,
    request_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    accepted_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, request_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS agent_request_replays_expiry
    ON agent_request_replays(expires_at);
CREATE TABLE IF NOT EXISTS agent_deployment_permissions (
    agent_id TEXT PRIMARY KEY REFERENCES agent_peers(agent_id) ON DELETE RESTRICT,
    local_role TEXT NOT NULL CHECK (local_role IN ('client', 'server')),
    granted_at INTEGER NOT NULL
);
"""


class AgentRegistryError(ValueError):
    """Raised when an Agent enrollment or registry operation is invalid."""


@dataclass(frozen=True)
class AgentKeyPair:
    """An Agent-local Ed25519 keypair. The private key must stay on that Agent."""

    private_key_raw: bytes
    public_key: str


@dataclass(frozen=True)
class PairingInvitation:
    """A one-time pairing token. Its plaintext is returned only when first issued."""

    token: str
    manager_id: str
    created_at: int
    expires_at: int


@dataclass(frozen=True)
class AgentPeer:
    """Safe peer metadata; private and raw public key material is not returned."""

    agent_id: str
    manager_id: str
    fingerprint: str
    display_name: str
    status: Literal["pending_approval", "approved", "revoked"]
    created_at: int
    approved_at: int | None
    revoked_at: int | None


@dataclass(frozen=True)
class ApprovedAgentIdentity:
    """Internal certificate-issuance view of an approved Agent's public identity."""

    peer: AgentPeer
    public_key_raw: bytes


def _now(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise AgentRegistryError("Invalid registry clock value")
    return result


def _canonical_manager_id(value: str) -> str:
    if not isinstance(value, str):
        raise AgentRegistryError("Invalid Manager identity")
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError):
        raise AgentRegistryError("Invalid Manager identity") from None


def _decode_urlsafe(value: str, *, expected_bytes: int, field: str) -> bytes:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise AgentRegistryError(f"Invalid {field}")
    try:
        raw = base64.b64decode(
            value.encode("ascii") + b"=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, UnicodeError):
        raise AgentRegistryError(f"Invalid {field}") from None
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(raw) != expected_bytes or not hmac.compare_digest(canonical, value):
        raise AgentRegistryError(f"Invalid {field}")
    return raw


def _encode_urlsafe(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def generate_agent_keypair() -> AgentKeyPair:
    """Generate an Ed25519 keypair for local Agent storage.

    The caller receives the raw private key exactly once and must persist it on
    the Agent host with owner-only permissions. Never send it to the Manager.
    """
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return AgentKeyPair(private_key_raw=private_raw, public_key=_encode_urlsafe(public_raw))


def build_enrollment_proof_message(
    manager_id: str,
    token: str,
    public_key: str,
) -> bytes:
    """Return the exact bytes an Agent must sign to prove private-key possession."""
    canonical_manager_id = _canonical_manager_id(manager_id)
    if not isinstance(token, str) or not PAIRING_TOKEN_PATTERN.fullmatch(token):
        raise AgentRegistryError("Invalid pairing token")
    public_key_raw = _decode_urlsafe(public_key, expected_bytes=32, field="Agent public key")
    return (
        b"WaterWall Manager Agent Enrollment v1\x00"
        + canonical_manager_id.encode("ascii")
        + b"\x00"
        + token.encode("ascii")
        + b"\x00"
        + public_key_raw
    )


def sign_enrollment_proof(
    private_key_raw: bytes,
    manager_id: str,
    token: str,
    public_key: str,
) -> str:
    """Sign an enrollment proof locally on the Agent; the private key stays local."""
    if not isinstance(private_key_raw, bytes) or len(private_key_raw) != 32:
        raise AgentRegistryError("Invalid Agent private key")
    message = build_enrollment_proof_message(manager_id, token, public_key)
    try:
        signature = Ed25519PrivateKey.from_private_bytes(private_key_raw).sign(message)
    except ValueError:
        raise AgentRegistryError("Invalid Agent private key") from None
    return _encode_urlsafe(signature)


def _database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise AgentRegistryError("Registry database path must be an absolute file path")
    try:
        if path.resolve(strict=False) != path:
            raise AgentRegistryError("Registry database path must not traverse symlinks")
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise AgentRegistryError("Registry database directory is unavailable") from None
    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise AgentRegistryError("Registry database directory must be private and owned by this service")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(
            path,
            flags | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise AgentRegistryError("Registry database file is unavailable") from None
    except OSError:
        raise AgentRegistryError("Registry database file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise AgentRegistryError("Registry database file must be owner-only and owned by this service")
        if created:
            os.fchmod(descriptor, 0o600)
        return path, descriptor
    except Exception:
        os.close(descriptor)
        raise


@contextmanager
def _connection(path_value: str | os.PathLike[str]) -> Iterator[sqlite3.Connection]:
    path, descriptor = _database_file(path_value)
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        file_info = os.stat(path, follow_symlinks=False)
        descriptor_info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(file_info.st_mode)
            or (file_info.st_dev, file_info.st_ino)
            != (descriptor_info.st_dev, descriptor_info.st_ino)
        ):
            raise AgentRegistryError("Registry database changed while opening")
        connection.executescript(_SCHEMA)
        pairing_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(pairing_tokens)")
        }
        if "noise_psk" not in pairing_columns:
            connection.execute("ALTER TABLE pairing_tokens ADD COLUMN noise_psk BLOB")
        yield connection
    except sqlite3.Error:
        raise AgentRegistryError("Agent registry storage is unavailable") from None
    finally:
        if connection is not None:
            connection.close()
        os.close(descriptor)


@contextmanager
def _transaction(connection: sqlite3.Connection) -> Iterator[None]:
    connection.execute("BEGIN IMMEDIATE")
    try:
        yield
    except Exception:
        connection.rollback()
        raise
    else:
        connection.commit()


def _manager_id(connection: sqlite3.Connection) -> str:
    row = connection.execute(
        "SELECT value FROM registry_metadata WHERE key = 'manager_id'"
    ).fetchone()
    if row is not None:
        return _canonical_manager_id(row["value"])
    value = str(uuid.uuid4())
    connection.execute(
        "INSERT INTO registry_metadata(key, value) VALUES ('manager_id', ?)",
        (value,),
    )
    return value


def get_or_create_manager_id(
    database_path: str | os.PathLike[str],
) -> str:
    """Return the stable Manager identity stored in its private Agent registry."""
    with _connection(database_path) as connection, _transaction(connection):
        return _manager_id(connection)


def derive_pairing_noise_psk(token: str) -> bytes:
    """Derive the invitation's 32-byte Noise PSK with an application-specific HKDF label."""
    if not isinstance(token, str) or not PAIRING_TOKEN_PATTERN.fullmatch(token):
        raise AgentRegistryError("Invalid pairing token")
    token_hash = hashlib.sha256(token.encode("ascii")).digest()
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=token_hash,
        info=b"waterwall-manager-agent-pairing-noise-psk-v1",
    ).derive(token.encode("ascii"))


def get_pairing_noise_credentials(
    database_path: str | os.PathLike[str],
    invitation_id: str,
    *,
    now_epoch: int | None = None,
) -> tuple[str, bytes]:
    """Resolve a public invitation ID to its unexpired, private Noise PSK."""
    if not isinstance(invitation_id, str) or not re.fullmatch(r"[0-9a-f]{64}", invitation_id):
        raise AgentRegistryError("Pairing invitation is unavailable")
    now = _now(now_epoch)
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT manager_id, expires_at, noise_psk
            FROM pairing_tokens WHERE token_hash = ?
            """,
            (invitation_id,),
        ).fetchone()
        if (
            row is None
            or row["expires_at"] <= now
            or not isinstance(row["noise_psk"], bytes)
            or len(row["noise_psk"]) != 32
        ):
            raise AgentRegistryError("Pairing invitation is unavailable")
        return _canonical_manager_id(row["manager_id"]), row["noise_psk"]


def issue_pairing_invitation(
    database_path: str | os.PathLike[str],
    *,
    ttl_seconds: int = DEFAULT_PAIRING_TTL_SECONDS,
    now_epoch: int | None = None,
) -> PairingInvitation:
    """Create a short-lived single-use invitation; only its SHA-256 verifier is stored."""
    now = _now(now_epoch)
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not MIN_PAIRING_TTL_SECONDS <= ttl_seconds <= MAX_PAIRING_TTL_SECONDS
    ):
        raise AgentRegistryError("Pairing invitation lifetime must be between 30 and 600 seconds")

    token = PAIRING_TOKEN_PREFIX + secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    noise_psk = derive_pairing_noise_psk(token)
    expires_at = now + ttl_seconds
    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        connection.execute(
            "DELETE FROM pairing_tokens WHERE expires_at <= ? OR consumed_at IS NOT NULL",
            (now,),
        )
        connection.execute(
            """
            INSERT INTO pairing_tokens(
                token_hash, manager_id, created_at, expires_at, noise_psk
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (token_hash, manager_id, now, expires_at, noise_psk),
        )
    return PairingInvitation(
        token=token,
        manager_id=manager_id,
        created_at=now,
        expires_at=expires_at,
    )


def _validate_display_name(value: str) -> str:
    if not isinstance(value, str):
        raise AgentRegistryError("Invalid Agent display name")
    cleaned = value.strip()
    if not 1 <= len(cleaned) <= 64 or any(ord(char) < 32 or ord(char) == 127 for char in cleaned):
        raise AgentRegistryError("Agent display name must contain 1 to 64 printable characters")
    return cleaned


def _peer_from_row(row: sqlite3.Row) -> AgentPeer:
    return AgentPeer(
        agent_id=row["agent_id"],
        manager_id=row["manager_id"],
        fingerprint=row["fingerprint"],
        display_name=row["display_name"],
        status=row["status"],
        created_at=row["created_at"],
        approved_at=row["approved_at"],
        revoked_at=row["revoked_at"],
    )


def complete_pairing(
    database_path: str | os.PathLike[str],
    *,
    token: str,
    display_name: str,
    public_key: str,
    proof_signature: str,
    now_epoch: int | None = None,
) -> AgentPeer:
    """Consume an invitation after Ed25519 proof-of-possession; create pending peer."""
    now = _now(now_epoch)
    if not isinstance(token, str) or not PAIRING_TOKEN_PATTERN.fullmatch(token):
        raise AgentRegistryError("Pairing invitation is invalid, expired or already used")
    display_name = _validate_display_name(display_name)
    public_key_raw = _decode_urlsafe(public_key, expected_bytes=32, field="Agent public key")
    signature_raw = _decode_urlsafe(
        proof_signature,
        expected_bytes=64,
        field="Agent enrollment proof",
    )
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    fingerprint = FINGERPRINT_PREFIX + hashlib.sha256(public_key_raw).hexdigest()

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        token_row = connection.execute(
            """
            SELECT manager_id, expires_at, consumed_at
            FROM pairing_tokens WHERE token_hash = ?
            """,
            (token_hash,),
        ).fetchone()
        if (
            token_row is None
            or token_row["manager_id"] != manager_id
            or token_row["consumed_at"] is not None
            or token_row["expires_at"] <= now
        ):
            raise AgentRegistryError("Pairing invitation is invalid, expired or already used")

        message = build_enrollment_proof_message(manager_id, token, public_key)
        try:
            Ed25519PublicKey.from_public_bytes(public_key_raw).verify(signature_raw, message)
        except (InvalidSignature, ValueError):
            raise AgentRegistryError("Agent enrollment proof is invalid") from None

        agent_id = str(uuid.uuid4())
        try:
            connection.execute(
                """
                INSERT INTO agent_peers(
                    agent_id, manager_id, fingerprint, public_key, display_name,
                    status, created_at
                ) VALUES (?, ?, ?, ?, ?, 'pending_approval', ?)
                """,
                (agent_id, manager_id, fingerprint, public_key_raw, display_name, now),
            )
        except sqlite3.IntegrityError:
            raise AgentRegistryError("This Agent identity is already registered") from None

        connection.execute(
            "UPDATE pairing_tokens SET consumed_at = ? WHERE token_hash = ?",
            (now, token_hash),
        )
        row = connection.execute(
            "SELECT * FROM agent_peers WHERE agent_id = ?",
            (agent_id,),
        ).fetchone()
        assert row is not None
        return _peer_from_row(row)


def list_agents(
    database_path: str | os.PathLike[str],
    *,
    status: Literal["pending_approval", "approved", "revoked"] | None = None,
) -> tuple[AgentPeer, ...]:
    """List safe metadata for peers belonging to this Manager only."""
    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        if status is not None and status not in PEER_STATUSES:
            raise AgentRegistryError("Invalid Agent status filter")
        if status is None:
            rows = connection.execute(
                """
                SELECT * FROM agent_peers
                WHERE manager_id = ?
                ORDER BY created_at, agent_id
                """,
                (manager_id,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT * FROM agent_peers
                WHERE manager_id = ? AND status = ?
                ORDER BY created_at, agent_id
                """
                ,
                (manager_id, status),
            ).fetchall()
        return tuple(_peer_from_row(row) for row in rows)


def approve_agent(
    database_path: str | os.PathLike[str],
    agent_id: str,
    *,
    now_epoch: int | None = None,
) -> AgentPeer:
    """Explicitly approve a pending Agent; the caller must enforce admin auth."""
    now = _now(now_epoch)
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentRegistryError("Agent was not found") from None

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        row = connection.execute(
            """
            SELECT * FROM agent_peers
            WHERE agent_id = ? AND manager_id = ?
            """,
            (canonical_agent_id, manager_id),
        ).fetchone()
        if row is None or row["status"] != "pending_approval":
            raise AgentRegistryError("Agent is not awaiting approval")
        connection.execute(
            """
            UPDATE agent_peers SET status = 'approved', approved_at = ?
            WHERE agent_id = ? AND manager_id = ? AND status = 'pending_approval'
            """,
            (now, canonical_agent_id, manager_id),
        )
        updated = connection.execute(
            "SELECT * FROM agent_peers WHERE agent_id = ?",
            (canonical_agent_id,),
        ).fetchone()
        assert updated is not None
        return _peer_from_row(updated)


def revoke_agent(
    database_path: str | os.PathLike[str],
    agent_id: str,
    *,
    now_epoch: int | None = None,
) -> AgentPeer:
    """Revoke an approved or pending identity; revoked peers remain auditable."""
    now = _now(now_epoch)
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentRegistryError("Agent was not found") from None

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        row = connection.execute(
            """
            SELECT * FROM agent_peers
            WHERE agent_id = ? AND manager_id = ?
            """,
            (canonical_agent_id, manager_id),
        ).fetchone()
        if row is None:
            raise AgentRegistryError("Agent was not found")
        if row["status"] == "revoked":
            return _peer_from_row(row)
        connection.execute(
            """
            UPDATE agent_peers SET status = 'revoked', revoked_at = ?
            WHERE agent_id = ? AND manager_id = ?
            """,
            (now, canonical_agent_id, manager_id),
        )
        updated = connection.execute(
            "SELECT * FROM agent_peers WHERE agent_id = ?",
            (canonical_agent_id,),
        ).fetchone()
        assert updated is not None
        return _peer_from_row(updated)




def set_agent_deployment_permission(
    database_path: str | os.PathLike[str],
    agent_id: str,
    *,
    enabled: bool,
    local_role: str,
    now_epoch: int | None = None,
) -> bool:
    """Grant/revoke prepare-only capability for one approved peer and exact local role."""
    now = _now(now_epoch)
    if not isinstance(enabled, bool) or not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise AgentRegistryError("Deployment permission role or state is invalid")
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentRegistryError("Agent was not found") from None
    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        row = connection.execute(
            "SELECT status FROM agent_peers WHERE agent_id = ? AND manager_id = ?",
            (canonical_agent_id, manager_id),
        ).fetchone()
        if row is None:
            raise AgentRegistryError("Agent was not found")
        if enabled and row["status"] != "approved":
            raise AgentRegistryError("Agent must be approved before deployment permission is granted")
        if enabled:
            connection.execute(
                """
                INSERT INTO agent_deployment_permissions(agent_id, local_role, granted_at)
                VALUES (?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    local_role = excluded.local_role,
                    granted_at = excluded.granted_at
                """,
                (canonical_agent_id, local_role, now),
            )
        else:
            connection.execute(
                "DELETE FROM agent_deployment_permissions WHERE agent_id = ? AND local_role = ?",
                (canonical_agent_id, local_role),
            )
        return bool(connection.execute(
            """
            SELECT 1 FROM agent_deployment_permissions p
            JOIN agent_peers a ON a.agent_id = p.agent_id
            WHERE p.agent_id = ? AND p.local_role = ?
              AND a.manager_id = ? AND a.status = 'approved'
            """,
            (canonical_agent_id, local_role, manager_id),
        ).fetchone())


def has_agent_deployment_permission(
    database_path: str | os.PathLike[str],
    agent_id: str,
    local_role: str,
) -> bool:
    """Return true only for an approved peer granted this exact local endpoint role."""
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        return False
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
    except (ValueError, AttributeError, TypeError):
        return False
    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        return bool(connection.execute(
            """
            SELECT 1 FROM agent_deployment_permissions p
            JOIN agent_peers a ON a.agent_id = p.agent_id
            WHERE p.agent_id = ? AND p.local_role = ?
              AND a.manager_id = ? AND a.status = 'approved'
            """,
            (canonical_agent_id, local_role, manager_id),
        ).fetchone())


def get_approved_agent_identity(
    database_path: str | os.PathLike[str],
    agent_id: str,
) -> ApprovedAgentIdentity:
    """Return one approved Agent plus its enrolled public key for certificate issuance."""
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentRegistryError("Agent was not found") from None

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        row = connection.execute(
            """
            SELECT * FROM agent_peers
            WHERE agent_id = ? AND manager_id = ? AND status = 'approved'
            """,
            (canonical_agent_id, manager_id),
        ).fetchone()
        if row is None:
            raise AgentRegistryError("Agent is not approved")

        public_key_raw = bytes(row["public_key"])
        if len(public_key_raw) != 32:
            raise AgentRegistryError("Registered Agent public key is invalid")
        try:
            Ed25519PublicKey.from_public_bytes(public_key_raw)
        except ValueError:
            raise AgentRegistryError("Registered Agent public key is invalid") from None

        expected_fingerprint = FINGERPRINT_PREFIX + hashlib.sha256(public_key_raw).hexdigest()
        if not hmac.compare_digest(row["fingerprint"], expected_fingerprint):
            raise AgentRegistryError("Registered Agent identity is inconsistent")

        return ApprovedAgentIdentity(
            peer=_peer_from_row(row),
            public_key_raw=public_key_raw,
        )


def get_approved_agent_by_fingerprint(
    database_path: str | os.PathLike[str],
    fingerprint: str,
) -> AgentPeer:
    """Resolve an enrolled TLS public-key fingerprint to an approved Agent only."""
    if (
        not isinstance(fingerprint, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", fingerprint)
    ):
        raise AgentRegistryError("Agent certificate identity is invalid")

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        row = connection.execute(
            """
            SELECT * FROM agent_peers
            WHERE manager_id = ? AND fingerprint = ? AND status = 'approved'
            """,
            (manager_id, fingerprint),
        ).fetchone()
        if row is None:
            raise AgentRegistryError("Agent certificate is not approved")
        return _peer_from_row(row)


def accept_agent_request_id(
    database_path: str | os.PathLike[str],
    *,
    agent_id: str,
    request_id: str,
    issued_at: int,
    expires_at: int,
    now_epoch: int | None = None,
) -> AgentPeer:
    """Atomically accept one request ID for an approved Agent, rejecting replays.

    The protocol request has already been parsed and its TLS client certificate
    matched to an approved Agent. This function repeats time-window checks and
    stores the ID until its expiry so concurrent/restarted workers cannot accept
    the same request twice.
    """
    now = _now(now_epoch)
    if (
        isinstance(issued_at, bool)
        or not isinstance(issued_at, int)
        or issued_at < 0
        or isinstance(expires_at, bool)
        or not isinstance(expires_at, int)
        or expires_at < 0
        or issued_at > now + MAX_AGENT_REQUEST_CLOCK_SKEW_SECONDS
        or expires_at <= now
        or expires_at <= issued_at
        or expires_at - issued_at > MAX_AGENT_REQUEST_TTL_SECONDS
    ):
        raise AgentRegistryError("Agent request time window is invalid or expired")
    if not isinstance(request_id, str) or not _AGENT_REQUEST_ID_PATTERN.fullmatch(request_id):
        raise AgentRegistryError("Agent request ID is invalid")
    try:
        canonical_agent_id = str(uuid.UUID(agent_id))
        canonical_request_id = str(uuid.UUID(request_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentRegistryError("Agent request identity is invalid") from None

    with _connection(database_path) as connection, _transaction(connection):
        manager_id = _manager_id(connection)
        peer_row = connection.execute(
            """
            SELECT * FROM agent_peers
            WHERE agent_id = ? AND manager_id = ? AND status = 'approved'
            """,
            (canonical_agent_id, manager_id),
        ).fetchone()
        if peer_row is None:
            raise AgentRegistryError("Agent is not approved")

        # Expired IDs no longer protect an accepted request and can be pruned.
        connection.execute(
            "DELETE FROM agent_request_replays WHERE expires_at <= ?",
            (now,),
        )
        active_count = connection.execute(
            """
            SELECT COUNT(*) AS count FROM agent_request_replays
            WHERE agent_id = ? AND expires_at > ?
            """,
            (canonical_agent_id, now),
        ).fetchone()["count"]
        if active_count >= MAX_ACTIVE_AGENT_REQUEST_IDS:
            raise AgentRegistryError("Agent request replay window is full")

        try:
            connection.execute(
                """
                INSERT INTO agent_request_replays(
                    agent_id, request_id, issued_at, expires_at, accepted_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    canonical_agent_id,
                    canonical_request_id,
                    issued_at,
                    expires_at,
                    now,
                ),
            )
        except sqlite3.IntegrityError:
            raise AgentRegistryError("Agent request replay was rejected") from None
        return _peer_from_row(peer_row)
