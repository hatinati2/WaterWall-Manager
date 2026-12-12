"""Private persistent library for independent, non-deployed tunnel designs.

Saved designs are drafts owned by this Manager. They are not registered with
WaterWall Core, written to Core config paths, or started by this store.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

MAX_TUNNEL_DESIGNS = 100
MAX_DESIGN_BYTES = 4 * 1024 * 1024
MAX_LIBRARY_BYTES = 32 * 1024 * 1024
MAX_GRAPH_NODES = 256
MAX_PAIR_MAPPINGS = 256
MAX_DISPLAY_NAME_LENGTH = 80
MAX_ENDPOINT_TEXT_LENGTH = 80

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tunnel_designs (
    tunnel_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    local_role TEXT NOT NULL CHECK (local_role IN ('client', 'server')),
    design_json TEXT NOT NULL,
    client_node_count INTEGER NOT NULL,
    server_node_count INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tunnel_designs_updated
    ON tunnel_designs(updated_at DESC, tunnel_id);
CREATE TABLE IF NOT EXISTS tunnel_endpoint_drafts (
    endpoint_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    local_role TEXT NOT NULL CHECK (local_role = 'client'),
    config_json TEXT NOT NULL,
    source_code_sha256 TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tunnel_endpoint_drafts_created
    ON tunnel_endpoint_drafts(created_at DESC, endpoint_id);
CREATE TABLE IF NOT EXISTS consumed_template_codes (
    nonce_sha256 TEXT PRIMARY KEY,
    code_sha256 TEXT NOT NULL,
    consumed_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
"""


class TunnelStoreError(RuntimeError):
    """Raised when the private tunnel-design library cannot be used safely."""


class TunnelStoreUnavailable(TunnelStoreError):
    """Raised when private persistent storage cannot be accessed."""


class TunnelDesignInvalid(TunnelStoreError):
    """Raised when a submitted saved design or identifier is invalid."""


class TunnelDesignNotFound(TunnelStoreError):
    """Raised when a requested saved design does not exist."""


class TunnelStoreFull(TunnelStoreError):
    """Raised when the fixed saved-design retention limit is reached."""


class EndpointDraftNotFound(TunnelStoreError):
    """Raised when a selected local endpoint draft does not exist."""


class TemplateCodeAlreadyUsed(TunnelStoreError):
    """Raised when a short-lived endpoint code has already been imported here."""


def _now_epoch(value: int | None) -> int:
    result = int(time.time()) if value is None else value
    if isinstance(result, bool) or not isinstance(result, int) or result < 0:
        raise TunnelDesignInvalid("Invalid tunnel-store clock value")
    return result


def _private_database_file(path_value: str | os.PathLike[str]) -> tuple[Path, int]:
    path = Path(path_value)
    if not path.is_absolute() or path.name in {"", ".", ".."}:
        raise TunnelStoreUnavailable("Tunnel database path must be absolute")
    try:
        resolved_path = path.resolve(strict=False)
        parent_info = path.parent.stat()
    except (OSError, RuntimeError):
        raise TunnelStoreUnavailable("Tunnel database directory is unavailable") from None
    if resolved_path != path:
        raise TunnelStoreUnavailable("Tunnel database path must not traverse symlinks")

    if (
        not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or parent_info.st_mode & 0o077
    ):
        raise TunnelStoreUnavailable("Tunnel database directory must be private")

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    created = False
    try:
        descriptor = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
    except FileExistsError:
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise TunnelStoreUnavailable("Tunnel database file is unavailable") from None
    except OSError:
        raise TunnelStoreUnavailable("Tunnel database file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or not info.st_mode & stat.S_IWUSR
        ):
            raise TunnelStoreUnavailable("Tunnel database file must be owner-only")
        if created:
            os.fchmod(descriptor, 0o600)
        return path, descriptor
    except Exception:
        os.close(descriptor)
        raise


@contextmanager
def _connection(path_value: str | os.PathLike[str]) -> Iterator[sqlite3.Connection]:
    path, descriptor = _private_database_file(path_value)
    connection: sqlite3.Connection | None = None
    try:
        connection = sqlite3.connect(path, timeout=5.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("PRAGMA journal_mode = DELETE")
        info = os.stat(path, follow_symlinks=False)
        descriptor_info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or (info.st_dev, info.st_ino) != (descriptor_info.st_dev, descriptor_info.st_ino)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o077
        ):
            raise TunnelStoreUnavailable("Tunnel database changed while opening")
        connection.executescript(_SCHEMA)
        yield connection
    except sqlite3.Error:
        raise TunnelStoreUnavailable("Persistent tunnel storage is unavailable") from None
    finally:
        if connection is not None:
            connection.close()
        os.close(descriptor)


@contextmanager
def _transaction(connection: sqlite3.Connection) -> Iterator[None]:
    try:
        connection.execute("BEGIN IMMEDIATE")
        yield
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def _canonical_json(value: Any) -> str:
    try:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        encoded_size = len(encoded.encode("utf-8"))
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise TunnelDesignInvalid("Tunnel design must contain finite, supported JSON values") from None
    if encoded_size > MAX_DESIGN_BYTES:
        raise TunnelDesignInvalid("Tunnel design exceeds the 4 MiB limit")
    return encoded


def _validate_text(value: object, field: str, *, maximum: int) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or len(value) > maximum
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise TunnelDesignInvalid(f"{field} must be a non-empty string of at most {maximum} characters")
    return value


def _validate_graph(graph: object, field: str) -> tuple[dict[str, Any], int]:
    if not isinstance(graph, dict) or not isinstance(graph.get("nodes"), list):
        raise TunnelDesignInvalid(f"{field} must be a graph object with a nodes array")
    name = _validate_text(graph.get("name"), f"{field}.name", maximum=255)
    nodes = graph["nodes"]
    if len(nodes) > MAX_GRAPH_NODES:
        raise TunnelDesignInvalid(f"{field} cannot contain more than {MAX_GRAPH_NODES} nodes")
    seen: set[str] = set()
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            raise TunnelDesignInvalid(f"{field}.nodes[{index}] must be an object")
        node_name = _validate_text(node.get("name"), f"{field}.nodes[{index}].name", maximum=255)
        _validate_text(node.get("type"), f"{field}.nodes[{index}].type", maximum=64)
        if node_name in seen:
            raise TunnelDesignInvalid(f"{field} contains duplicate node names")
        seen.add(node_name)
        settings = node.get("settings", {})
        if not isinstance(settings, dict):
            raise TunnelDesignInvalid(f"{field}.nodes[{index}].settings must be an object")
        if "next" in node:
            _validate_text(node["next"], f"{field}.nodes[{index}].next", maximum=255)
    normalized = dict(graph)
    normalized["name"] = name
    return normalized, len(nodes)


def _validate_endpoint(value: object, field: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"id", "label"}:
        raise TunnelDesignInvalid(f"{field} must contain exactly id and label")
    return {
        "id": _validate_text(value.get("id"), f"{field}.id", maximum=MAX_ENDPOINT_TEXT_LENGTH),
        "label": _validate_text(value.get("label"), f"{field}.label", maximum=MAX_ENDPOINT_TEXT_LENGTH),
    }


def _validate_design(value: object) -> tuple[dict[str, Any], int, int]:
    if not isinstance(value, dict) or set(value) != {
        "format", "version", "endpoints", "client_config", "server_config", "pairs"
    }:
        raise TunnelDesignInvalid("Tunnel design has an unsupported structure")
    if value.get("format") != "WWM-ADVANCED-GRAPH" or type(value.get("version")) is not int or value.get("version") != 1:
        raise TunnelDesignInvalid("Tunnel design format or version is unsupported")
    endpoints = value.get("endpoints")
    if not isinstance(endpoints, dict) or set(endpoints) != {"client", "server"}:
        raise TunnelDesignInvalid("Tunnel design must include Client and Server endpoint metadata")
    client_endpoint = _validate_endpoint(endpoints.get("client"), "endpoints.client")
    server_endpoint = _validate_endpoint(endpoints.get("server"), "endpoints.server")
    if client_endpoint["id"] == server_endpoint["id"]:
        raise TunnelDesignInvalid("Client and Server endpoint IDs must be different")

    client_graph, client_count = _validate_graph(value.get("client_config"), "client_config")
    server_graph, server_count = _validate_graph(value.get("server_config"), "server_config")
    pairs = value.get("pairs")
    if not isinstance(pairs, list) or len(pairs) > MAX_PAIR_MAPPINGS:
        raise TunnelDesignInvalid(f"pairs must be an array with no more than {MAX_PAIR_MAPPINGS} mappings")
    normalized_pairs: list[dict[str, str]] = []
    for index, pair in enumerate(pairs):
        if not isinstance(pair, dict) or set(pair) != {"client_node", "server_node"}:
            raise TunnelDesignInvalid(f"pairs[{index}] must contain exactly client_node and server_node")
        normalized_pairs.append({
            "client_node": _validate_text(pair.get("client_node"), f"pairs[{index}].client_node", maximum=255),
            "server_node": _validate_text(pair.get("server_node"), f"pairs[{index}].server_node", maximum=255),
        })

    normalized = {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {"client": client_endpoint, "server": server_endpoint},
        "client_config": client_graph,
        "server_config": server_graph,
        "pairs": normalized_pairs,
    }
    _canonical_json(normalized)
    return normalized, client_count, server_count


def validate_tunnel_design(value: object) -> dict[str, Any]:
    """Return a normalized, bounded advanced design without storing it."""
    normalized, _client_count, _server_count = _validate_design(value)
    return normalized


def _validate_tunnel_id(value: str) -> str:
    if not isinstance(value, str):
        raise TunnelDesignInvalid("Tunnel ID is invalid")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError, TypeError):
        raise TunnelDesignInvalid("Tunnel ID is invalid") from None
    canonical = str(parsed)
    if value != canonical:
        raise TunnelDesignInvalid("Tunnel ID must be a canonical lowercase UUID")
    return canonical


def _assert_library_capacity(
    connection: sqlite3.Connection,
    incoming_bytes: int,
    *,
    replacing_tunnel_id: str | None = None,
) -> None:
    if replacing_tunnel_id is None:
        row = connection.execute(
            """
            SELECT
              (SELECT COALESCE(SUM(length(CAST(design_json AS BLOB))), 0) FROM tunnel_designs)
              + (SELECT COALESCE(SUM(length(CAST(config_json AS BLOB))), 0) FROM tunnel_endpoint_drafts)
              AS used
            """
        ).fetchone()
    else:
        row = connection.execute(
            """
            SELECT
              (SELECT COALESCE(SUM(length(CAST(design_json AS BLOB))), 0) FROM tunnel_designs WHERE tunnel_id != ?)
              + (SELECT COALESCE(SUM(length(CAST(config_json AS BLOB))), 0) FROM tunnel_endpoint_drafts)
              AS used
            """,
            (replacing_tunnel_id,),
        ).fetchone()
    if int(row["used"]) + incoming_bytes > MAX_LIBRARY_BYTES:
        raise TunnelStoreFull("The saved tunnel library has reached its 32 MiB storage limit")


def _row_summary(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "tunnel_id": str(row["tunnel_id"]),
        "name": str(row["display_name"]),
        "local_role": str(row["local_role"]),
        "status": "draft",
        "client_node_count": int(row["client_node_count"]),
        "server_node_count": int(row["server_node_count"]),
        "created_at": int(row["created_at"]),
        "updated_at": int(row["updated_at"]),
    }


def list_tunnel_designs(database_path: str | os.PathLike[str]) -> dict[str, Any]:
    """List saved designs without returning graph contents or credentials."""
    with _connection(database_path) as connection:
        total_row = connection.execute("SELECT COUNT(*) AS total FROM tunnel_designs").fetchone()
        rows = connection.execute(
            """
            SELECT tunnel_id, display_name, local_role, design_json,
                   client_node_count, server_node_count, created_at, updated_at
            FROM tunnel_designs
            ORDER BY updated_at DESC, tunnel_id
            LIMIT ?
            """,
            (MAX_TUNNEL_DESIGNS,),
        ).fetchall()
    items = []
    for row in rows:
        summary = _row_summary(row)
        # A canonical content fingerprint is safe manifest metadata. Never return
        # design_json here: saved graphs may contain passwords and private keys.
        summary["design_sha256"] = tunnel_design_sha256(json.loads(str(row["design_json"])))
        items.append(summary)
    return {"items": items, "total": int(total_row["total"]), "limit": MAX_TUNNEL_DESIGNS}


def get_tunnel_design(database_path: str | os.PathLike[str], tunnel_id: str) -> dict[str, Any]:
    tunnel_id = _validate_tunnel_id(tunnel_id)
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT tunnel_id, display_name, local_role, design_json,
                   client_node_count, server_node_count, created_at, updated_at
            FROM tunnel_designs WHERE tunnel_id = ?
            """,
            (tunnel_id,),
        ).fetchone()
    if row is None:
        raise TunnelDesignNotFound("Saved tunnel design was not found")
    return {**_row_summary(row), "design": json.loads(str(row["design_json"]))}


def create_tunnel_design(
    database_path: str | os.PathLike[str],
    *,
    name: str,
    local_role: str,
    design: object,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    name = _validate_text(name, "Tunnel name", maximum=MAX_DISPLAY_NAME_LENGTH)
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise TunnelDesignInvalid("Local endpoint role must be client or server")
    normalized, client_count, server_count = _validate_design(design)
    encoded = _canonical_json(normalized)
    now = _now_epoch(now_epoch)
    tunnel_id = str(uuid.uuid4())
    with _connection(database_path) as connection, _transaction(connection):
        row = connection.execute("SELECT COUNT(*) AS total FROM tunnel_designs").fetchone()
        if int(row["total"]) >= MAX_TUNNEL_DESIGNS:
            raise TunnelStoreFull(f"The saved tunnel library is limited to {MAX_TUNNEL_DESIGNS} designs")
        _assert_library_capacity(connection, len(encoded.encode("utf-8")))
        connection.execute(
            """
            INSERT INTO tunnel_designs(
                tunnel_id, display_name, local_role, design_json,
                client_node_count, server_node_count, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (tunnel_id, name, local_role, encoded, client_count, server_count, now, now),
        )
    return get_tunnel_design(database_path, tunnel_id)


def update_tunnel_design(
    database_path: str | os.PathLike[str],
    tunnel_id: str,
    *,
    name: str,
    local_role: str,
    design: object,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    tunnel_id = _validate_tunnel_id(tunnel_id)
    name = _validate_text(name, "Tunnel name", maximum=MAX_DISPLAY_NAME_LENGTH)
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise TunnelDesignInvalid("Local endpoint role must be client or server")
    normalized, client_count, server_count = _validate_design(design)
    encoded = _canonical_json(normalized)
    now = _now_epoch(now_epoch)
    with _connection(database_path) as connection, _transaction(connection):
        exists = connection.execute("SELECT 1 FROM tunnel_designs WHERE tunnel_id = ?", (tunnel_id,)).fetchone()
        if exists is None:
            raise TunnelDesignNotFound("Saved tunnel design was not found")
        _assert_library_capacity(connection, len(encoded.encode("utf-8")), replacing_tunnel_id=tunnel_id)
        cursor = connection.execute(
            """
            UPDATE tunnel_designs
            SET display_name = ?, local_role = ?, design_json = ?,
                client_node_count = ?, server_node_count = ?, updated_at = ?
            WHERE tunnel_id = ?
            """,
            (name, local_role, encoded, client_count, server_count, now, tunnel_id),
        )
        if cursor.rowcount != 1:
            raise TunnelDesignNotFound("Saved tunnel design was not found")
    return get_tunnel_design(database_path, tunnel_id)


def delete_tunnel_design(database_path: str | os.PathLike[str], tunnel_id: str) -> None:
    tunnel_id = _validate_tunnel_id(tunnel_id)
    with _connection(database_path) as connection, _transaction(connection):
        cursor = connection.execute("DELETE FROM tunnel_designs WHERE tunnel_id = ?", (tunnel_id,))
        if cursor.rowcount != 1:
            raise TunnelDesignNotFound("Saved tunnel design was not found")



def tunnel_design_sha256(value: object) -> str:
    """Return a canonical fingerprint without exposing the saved design contents."""
    normalized = validate_tunnel_design(value)
    encoded = _canonical_json(normalized).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _validate_endpoint_config(value: object) -> tuple[dict[str, Any], str]:
    if not isinstance(value, dict):
        raise TunnelDesignInvalid("Imported endpoint config must be an object")
    nodes = value.get("nodes")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_GRAPH_NODES:
        raise TunnelDesignInvalid("Imported endpoint must contain 1 to 256 nodes")
    encoded = _canonical_json(value)
    if len(encoded.encode("utf-8")) > MAX_DESIGN_BYTES:
        raise TunnelDesignInvalid("Imported endpoint exceeds the 4 MiB limit")
    normalized = json.loads(encoded)
    return normalized, encoded


def list_endpoint_drafts(database_path: str | os.PathLike[str]) -> dict[str, Any]:
    """List imported single-endpoint drafts without exposing their configuration or secrets."""
    with _connection(database_path) as connection:
        total_row = connection.execute("SELECT COUNT(*) AS total FROM tunnel_endpoint_drafts").fetchone()
        rows = connection.execute(
            """
            SELECT endpoint_id, display_name, local_role, config_json,
                   source_code_sha256, created_at
            FROM tunnel_endpoint_drafts
            ORDER BY created_at DESC, endpoint_id
            LIMIT ?
            """,
            (MAX_TUNNEL_DESIGNS,),
        ).fetchall()
    items = []
    for row in rows:
        config = json.loads(str(row["config_json"]))
        items.append({
            "endpoint_id": str(row["endpoint_id"]),
            "name": str(row["display_name"]),
            "local_role": str(row["local_role"]),
            "status": "draft",
            "node_count": len(config["nodes"]),
            "source_code_sha256": str(row["source_code_sha256"]),
            "created_at": int(row["created_at"]),
        })
    return {"items": items, "total": int(total_row["total"]), "limit": MAX_TUNNEL_DESIGNS}


def get_endpoint_draft(database_path: str | os.PathLike[str], endpoint_id: str) -> dict[str, Any]:
    endpoint_id = _validate_tunnel_id(endpoint_id)
    with _connection(database_path) as connection:
        row = connection.execute(
            """
            SELECT endpoint_id, display_name, local_role, config_json,
                   source_code_sha256, created_at
            FROM tunnel_endpoint_drafts WHERE endpoint_id = ?
            """,
            (endpoint_id,),
        ).fetchone()
    if row is None:
        raise EndpointDraftNotFound("Imported endpoint draft was not found")
    config = json.loads(str(row["config_json"]))
    return {
        "endpoint_id": str(row["endpoint_id"]),
        "name": str(row["display_name"]),
        "local_role": str(row["local_role"]),
        "status": "draft",
        "config": config,
        "node_count": len(config["nodes"]),
        "source_code_sha256": str(row["source_code_sha256"]),
        "created_at": int(row["created_at"]),
    }


def create_imported_endpoint_draft(
    database_path: str | os.PathLike[str],
    *,
    name: str,
    config: object,
    nonce: str,
    code_sha256: str,
    expires_at: int,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Atomically consume one short-lived code on this Manager and save only its Client graph."""
    name = _validate_text(name, "Endpoint draft name", maximum=MAX_DISPLAY_NAME_LENGTH)
    normalized, encoded = _validate_endpoint_config(config)
    now = _now_epoch(now_epoch)
    if not isinstance(nonce, str) or not 32 <= len(nonce) <= 64:
        raise TunnelDesignInvalid("Transfer-code nonce is invalid")
    if not isinstance(code_sha256, str) or len(code_sha256) != 64 or any(
        character not in "0123456789abcdef" for character in code_sha256
    ):
        raise TunnelDesignInvalid("Transfer-code digest is invalid")
    if isinstance(expires_at, bool) or not isinstance(expires_at, int) or expires_at <= now:
        raise TunnelDesignInvalid("Transfer code is expired")
    nonce_digest = hashlib.sha256(nonce.encode("ascii", errors="strict")).hexdigest()
    code_bytes = len(encoded.encode("utf-8"))
    endpoint_id = str(uuid.uuid4())

    with _connection(database_path) as connection, _transaction(connection):
        # Expired nonces can no longer be replayed because the parser rejects
        # expired codes. Prune their digest records to keep this ledger bounded.
        connection.execute("DELETE FROM consumed_template_codes WHERE expires_at <= ?", (now,))
        count = connection.execute("SELECT COUNT(*) AS total FROM tunnel_endpoint_drafts").fetchone()
        if int(count["total"]) >= MAX_TUNNEL_DESIGNS:
            raise TunnelStoreFull(f"The imported endpoint library is limited to {MAX_TUNNEL_DESIGNS} drafts")
        _assert_library_capacity(connection, code_bytes)
        try:
            connection.execute(
                """
                INSERT INTO consumed_template_codes(nonce_sha256, code_sha256, consumed_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (nonce_digest, code_sha256, now, expires_at),
            )
        except sqlite3.IntegrityError:
            raise TemplateCodeAlreadyUsed("This transfer code has already been imported on this Manager") from None
        connection.execute(
            """
            INSERT INTO tunnel_endpoint_drafts(
                endpoint_id, display_name, local_role, config_json,
                source_code_sha256, created_at
            ) VALUES (?, ?, 'client', ?, ?, ?)
            """,
            (endpoint_id, name, _canonical_json(normalized), code_sha256, now),
        )
    return get_endpoint_draft(database_path, endpoint_id)


def delete_endpoint_draft(database_path: str | os.PathLike[str], endpoint_id: str) -> None:
    endpoint_id = _validate_tunnel_id(endpoint_id)
    with _connection(database_path) as connection, _transaction(connection):
        cursor = connection.execute(
            "DELETE FROM tunnel_endpoint_drafts WHERE endpoint_id = ?",
            (endpoint_id,),
        )
        if cursor.rowcount != 1:
            raise EndpointDraftNotFound("Imported endpoint draft was not found")
