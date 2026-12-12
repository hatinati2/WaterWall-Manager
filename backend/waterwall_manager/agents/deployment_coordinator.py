"""Two-host multi-tunnel coordinator using fixed, pre-provisioned mTLS peer profiles.

The v2 path prepares, commits, verifies, activates, health-checks and rolls
back only exact Manager-owned generations. Live service changes are explicit
operations and are never run by Prepare or by background recovery.
"""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import secrets
import ssl
import stat
import struct
import time
import uuid
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from waterwall_manager.agents.deployment_protocol import (
    MAX_DEPLOYMENT_MESSAGE_BYTES,
    MAX_DEPLOYMENT_REQUEST_TTL_SECONDS,
    MAX_PREPARED_CANDIDATE_TTL_SECONDS,
    DeploymentProtocolError,
    topology_blueprint_sha256,
    validate_prepared_deployment_receipt,
)
from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    OutboundAgentPeerProfile,
    _private_directory,
    load_outbound_agent_peer_profile,
)
from waterwall_manager.agents.transport import (
    AgentTransportError,
    build_client_tls_context,
)

MAX_AGENT_RESPONSE_BYTES = 256 * 1024
_MAX_TIMEOUT_SECONDS = 20.0
_MIN_TIMEOUT_SECONDS = 2.0
_COORDINATOR_KEY_NAME = "agent-deployment-coordinator.key"
_COORDINATOR_ROOT_NAME = "agent-deployments"
_MULTI_TUNNEL_COORDINATOR_ROOT_NAME = "agent-multi-tunnel-deployments"
_RECORD_NAME = "record.bin"
_RECORD_PREFIX = b"WWM-DEPLOYMENT-RECORD-V1\x00"
_MULTI_TUNNEL_RECORD_PREFIX = b"WWM-MULTI-TUNNEL-DEPLOYMENT-RECORD-V2\x00"
_MAX_RECORD_BYTES = 256 * 1024
_DEPLOYMENT_LOCK_WAIT_SECONDS = 90.0
_DEPLOYMENT_LOCK_SLOTS = 64
_DEPLOYMENT_LOCK_PREFIX = ".deployment-lock-"


class AgentDeploymentCoordinatorError(ValueError):
    """Raised when a two-host deployment cannot be safely coordinated."""


class AgentPeerConnectionError(ValueError):
    """Raised when an authenticated, framed outbound Agent exchange fails."""


class _LocalMultiTunnelCandidateRejected(AgentDeploymentCoordinatorError):
    """The local Manager rejected a v2 candidate before returning a staged receipt."""


def _deployment_lock_path(state_root: Path, deployment_id: str) -> Path:
    """Map a deployment UUID to one of a fixed number of lock-file slots.

    Hash-based striping bounds filesystem growth. Independent deployments that
    collide on a slot may serialize, but their records and capabilities remain
    isolated by deployment UUID.
    """
    digest = hashlib.sha256(deployment_id.encode("ascii")).digest()
    slot = int.from_bytes(digest[:8], "big") % _DEPLOYMENT_LOCK_SLOTS
    return state_root / f"{_DEPLOYMENT_LOCK_PREFIX}{slot:02x}.lock"


def _open_deployment_lock(state_root: Path, deployment_id: str) -> int:
    """Open an owner-only lock file from the bounded deployment lock table."""
    path = _deployment_lock_path(state_root, deployment_id)
    try:
        descriptor = os.open(
            path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
            0o600,
        )
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or path.resolve(strict=True) != path
        ):
            raise AgentDeploymentCoordinatorError("Deployment operation lock has unsafe metadata")
        return descriptor
    except AgentDeploymentCoordinatorError:
        try:
            os.close(descriptor)
        except (OSError, UnboundLocalError):
            pass
        raise
    except (OSError, RuntimeError):
        try:
            os.close(descriptor)
        except (OSError, UnboundLocalError):
            pass
        raise AgentDeploymentCoordinatorError("Deployment operation lock is unavailable") from None


def _acquire_deployment_lock(state_root: Path, deployment_id: str) -> int:
    """Acquire an exclusive deployment lock for synchronous status operations."""
    descriptor = _open_deployment_lock(state_root, deployment_id)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        return descriptor
    except OSError:
        os.close(descriptor)
        raise AgentDeploymentCoordinatorError("Deployment operation lock could not be acquired") from None


async def _acquire_deployment_lock_async(state_root: Path, deployment_id: str) -> int:
    """Acquire an exclusive deployment lock without blocking the event loop."""
    descriptor = _open_deployment_lock(state_root, deployment_id)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _DEPLOYMENT_LOCK_WAIT_SECONDS
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return descriptor
            except BlockingIOError:
                if loop.time() >= deadline:
                    raise AgentDeploymentCoordinatorError(
                        "Another operation for this deployment is still in progress"
                    ) from None
                await asyncio.sleep(0.05)
    except BaseException:
        os.close(descriptor)
        raise


def _release_deployment_lock(descriptor: int) -> None:
    try:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _decode_json(raw: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (RecursionError, ValueError):
        raise AgentPeerConnectionError("Remote Manager response is not valid strict JSON") from None
    if not isinstance(payload, dict):
        raise AgentPeerConnectionError("Remote Manager response must be a JSON object")
    return payload


def _encode_frame(payload: dict[str, Any]) -> bytes:
    try:
        body = json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise AgentPeerConnectionError("Deployment request could not be encoded safely") from None
    if not body or len(body) > MAX_DEPLOYMENT_MESSAGE_BYTES:
        raise AgentPeerConnectionError("Deployment request exceeds its size limit")
    return struct.pack("!I", len(body)) + body


async def exchange_deployment_request(
    profile: OutboundAgentPeerProfile,
    payload: dict[str, Any],
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Exchange one bounded request over TLS 1.3 mTLS to a fixed profile endpoint."""
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentPeerConnectionError("Peer connection timeout is outside the permitted range")
    frame = _encode_frame(payload)
    try:
        tls_context = build_client_tls_context(
            certificate_path=profile.certificate_path,
            private_key_path=profile.private_key_path,
            server_ca_path=profile.server_ca_path,
        )
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                profile.host,
                profile.port,
                ssl=tls_context,
                server_hostname=profile.server_hostname,
                ssl_handshake_timeout=timeout_seconds,
                limit=MAX_AGENT_RESPONSE_BYTES + 4,
            ),
            timeout=timeout_seconds,
        )
    except (AgentTransportError, OSError, ssl.SSLError, TimeoutError):
        raise AgentPeerConnectionError("Outbound mTLS connection to the configured peer failed") from None

    try:
        writer.write(frame)
        await asyncio.wait_for(writer.drain(), timeout=timeout_seconds)
        header = await asyncio.wait_for(reader.readexactly(4), timeout=timeout_seconds)
        response_size = struct.unpack("!I", header)[0]
        if not 1 <= response_size <= MAX_AGENT_RESPONSE_BYTES:
            raise AgentPeerConnectionError("Remote Manager response size is outside the protocol limit")
        body = await asyncio.wait_for(reader.readexactly(response_size), timeout=timeout_seconds)
        trailing = await asyncio.wait_for(reader.read(1), timeout=timeout_seconds)
        if trailing:
            raise AgentPeerConnectionError("Remote Manager sent data beyond its single response frame")
        return _decode_json(body)
    except asyncio.CancelledError:
        raise
    except (
        AgentPeerConnectionError,
        asyncio.IncompleteReadError,
        OSError,
        TimeoutError,
        ValueError,
    ):
        raise AgentPeerConnectionError("Outbound Agent request or response framing failed") from None
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except (OSError, TimeoutError, RuntimeError):
            pass


def _state_root(state_directory: str | os.PathLike[str]) -> Path:
    return _private_directory(state_directory)


def _ensure_private_directory(path: Path) -> None:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise AgentDeploymentCoordinatorError("Deployment coordinator storage is unavailable") from None
    try:
        info = path.stat(follow_symlinks=False)
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator directory has unsafe metadata")
    except (OSError, RuntimeError):
        raise AgentDeploymentCoordinatorError("Deployment coordinator storage is unavailable") from None


def _read_owner_file(path: Path, *, max_bytes: int) -> bytes:
    try:
        if path.resolve(strict=True) != path:
            raise AgentDeploymentCoordinatorError("Deployment coordinator file must not be a symlink")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentDeploymentCoordinatorError:
        raise
    except (OSError, RuntimeError):
        raise AgentDeploymentCoordinatorError("Deployment coordinator file is unavailable") from None
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > max_bytes
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator file has unsafe metadata")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) != info.st_size or len(data) > max_bytes:
            raise AgentDeploymentCoordinatorError("Deployment coordinator file has an invalid size")
        return data
    finally:
        os.close(descriptor)


def _write_owner_file(path: Path, data: bytes, *, exclusive: bool) -> None:
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    flags |= os.O_EXCL if exclusive else os.O_TRUNC
    try:
        descriptor = os.open(path, flags, 0o600)
    except OSError:
        raise AgentDeploymentCoordinatorError("Deployment coordinator file could not be created") from None
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator file has unsafe metadata")
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, AgentDeploymentCoordinatorError):
        os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise AgentDeploymentCoordinatorError("Deployment coordinator file could not be stored safely") from None
    else:
        os.close(descriptor)


def _load_or_create_encryption_key(state_root: Path) -> bytes:
    lock_path = state_root / ".deployment-coordinator.lock"
    try:
        lock_descriptor = os.open(
            lock_path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise AgentDeploymentCoordinatorError("Deployment coordinator lock is unavailable") from None
    try:
        lock_info = os.fstat(lock_descriptor)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or lock_info.st_uid != os.geteuid()
            or stat.S_IMODE(lock_info.st_mode) != 0o600
            or lock_info.st_nlink != 1
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator lock has unsafe metadata")
        fcntl.flock(lock_descriptor, fcntl.LOCK_EX)
        path = state_root / _COORDINATOR_KEY_NAME
        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
        except FileExistsError:
            value = _read_owner_file(path, max_bytes=32)
            if len(value) != 32:
                raise AgentDeploymentCoordinatorError("Deployment coordinator encryption key is invalid")
            return value
        except OSError:
            raise AgentDeploymentCoordinatorError("Deployment coordinator encryption key is unavailable") from None

        key = secrets.token_bytes(32)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                raise AgentDeploymentCoordinatorError("Deployment coordinator encryption key has unsafe metadata")
            os.fchmod(descriptor, 0o600)
            view = memoryview(key)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise OSError("short write")
                view = view[written:]
            os.fsync(descriptor)
        except (OSError, AgentDeploymentCoordinatorError):
            os.close(descriptor)
            try:
                path.unlink()
            except OSError:
                pass
            raise AgentDeploymentCoordinatorError("Deployment coordinator encryption key could not be stored") from None
        else:
            os.close(descriptor)
        return key
    except OSError:
        raise AgentDeploymentCoordinatorError("Deployment coordinator lock is unavailable") from None
    finally:
        try:
            fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_descriptor)


def _record_directory(
    state_root: Path,
    deployment_id: str,
    *,
    create: bool,
    root_name: str = _COORDINATOR_ROOT_NAME,
) -> Path:
    if root_name not in {_COORDINATOR_ROOT_NAME, _MULTI_TUNNEL_COORDINATOR_ROOT_NAME}:
        raise AgentDeploymentCoordinatorError("Deployment coordinator record namespace is invalid")
    root = state_root / root_name
    if create:
        _ensure_private_directory(root)
    else:
        try:
            root_info = root.stat(follow_symlinks=False)
        except OSError:
            raise AgentDeploymentCoordinatorError("Deployment coordinator record was not found") from None
        if (
            not stat.S_ISDIR(root_info.st_mode)
            or root_info.st_uid != os.geteuid()
            or stat.S_IMODE(root_info.st_mode) != 0o700
            or root.resolve(strict=True) != root
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator storage has unsafe metadata")
    if create:
        try:
            entries = tuple(root.iterdir())
        except OSError:
            raise AgentDeploymentCoordinatorError("Deployment coordinator inventory is unavailable") from None
        if len(entries) >= 64:
            raise AgentDeploymentCoordinatorError("Deployment coordinator record limit has been reached")
        for entry in entries:
            try:
                entry_info = entry.stat(follow_symlinks=False)
                resolved_entry = entry.resolve(strict=True)
                canonical_entry_name = str(uuid.UUID(entry.name))
            except (OSError, RuntimeError, ValueError):
                raise AgentDeploymentCoordinatorError("Deployment coordinator inventory is invalid") from None
            if (
                canonical_entry_name != entry.name
                or resolved_entry != entry
                or not stat.S_ISDIR(entry_info.st_mode)
                or entry_info.st_uid != os.geteuid()
                or stat.S_IMODE(entry_info.st_mode) != 0o700
            ):
                raise AgentDeploymentCoordinatorError("Deployment coordinator inventory has unsafe entries")
    directory = root / deployment_id
    if create:
        try:
            os.mkdir(directory, 0o700)
        except OSError:
            raise AgentDeploymentCoordinatorError("This deployment ID already has a coordinator record") from None
        _ensure_private_directory(directory)
    else:
        try:
            info = directory.stat(follow_symlinks=False)
            if (
                directory.resolve(strict=True) != directory
                or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise AgentDeploymentCoordinatorError("Deployment coordinator record directory is unsafe")
        except (OSError, RuntimeError):
            raise AgentDeploymentCoordinatorError("Deployment coordinator record was not found") from None
    return directory


def _record_aad(deployment_id: str, *, protocol_version: int = 1) -> bytes:
    if protocol_version == 1:
        prefix = b"waterwall-manager-agent-deployment-v1\x00"
    elif protocol_version == 2:
        prefix = b"waterwall-manager-agent-multi-tunnel-deployment-v2\x00"
    else:
        raise AgentDeploymentCoordinatorError("Deployment record protocol version is invalid")
    return prefix + deployment_id.encode("ascii")


def _encode_record(
    state_root: Path,
    deployment_id: str,
    record: dict[str, Any],
    *,
    protocol_version: int = 1,
) -> bytes:
    try:
        plaintext = json.dumps(
            record,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise AgentDeploymentCoordinatorError("Deployment coordinator record is not serializable") from None
    if len(plaintext) > _MAX_RECORD_BYTES:
        raise AgentDeploymentCoordinatorError("Deployment coordinator record exceeds its size limit")
    key = _load_or_create_encryption_key(state_root)
    nonce = secrets.token_bytes(12)
    prefix = _RECORD_PREFIX if protocol_version == 1 else _MULTI_TUNNEL_RECORD_PREFIX if protocol_version == 2 else None
    if prefix is None:
        raise AgentDeploymentCoordinatorError("Deployment record protocol version is invalid")
    return prefix + nonce + AESGCM(key).encrypt(nonce, plaintext, _record_aad(deployment_id, protocol_version=protocol_version))


def _decode_record(
    state_root: Path,
    deployment_id: str,
    encoded: bytes,
    *,
    protocol_version: int = 1,
) -> dict[str, Any]:
    prefix = _RECORD_PREFIX if protocol_version == 1 else _MULTI_TUNNEL_RECORD_PREFIX if protocol_version == 2 else None
    if prefix is None or not encoded.startswith(prefix) or len(encoded) < len(prefix) + 12 + 16:
        raise AgentDeploymentCoordinatorError("Deployment coordinator record is invalid")
    key = _load_or_create_encryption_key(state_root)
    offset = len(prefix)
    nonce = encoded[offset : offset + 12]
    try:
        plaintext = AESGCM(key).decrypt(
            nonce,
            encoded[offset + 12 :],
            _record_aad(deployment_id, protocol_version=protocol_version),
        )
        record = json.loads(plaintext.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (InvalidTag, ValueError):
        raise AgentDeploymentCoordinatorError("Deployment coordinator record could not be authenticated") from None
    if (
        not isinstance(record, dict)
        or record.get("schema_version") != 1
        or record.get("protocol_version", 1) != protocol_version
        or record.get("deployment_id") != deployment_id
    ):
        raise AgentDeploymentCoordinatorError("Deployment coordinator record metadata is invalid")
    return record


def _persist_record(
    state_root: Path,
    deployment_id: str,
    record: dict[str, Any],
    *,
    create: bool,
    protocol_version: int = 1,
) -> None:
    encoded = _encode_record(state_root, deployment_id, record, protocol_version=protocol_version)
    root_name = _COORDINATOR_ROOT_NAME if protocol_version == 1 else _MULTI_TUNNEL_COORDINATOR_ROOT_NAME if protocol_version == 2 else None
    if root_name is None:
        raise AgentDeploymentCoordinatorError("Deployment record protocol version is invalid")
    directory = _record_directory(state_root, deployment_id, create=create, root_name=root_name)
    target = directory / _RECORD_NAME
    if create:
        try:
            _write_owner_file(target, encoded, exclusive=True)
            directory_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except (OSError, AgentDeploymentCoordinatorError):
            try:
                target.unlink()
            except OSError:
                pass
            try:
                directory.rmdir()
            except OSError:
                pass
            raise AgentDeploymentCoordinatorError("Deployment coordinator reservation could not be stored") from None
    else:
        try:
            current = target.stat(follow_symlinks=False)
        except OSError:
            raise AgentDeploymentCoordinatorError("Deployment coordinator record is unavailable") from None
        if (
            not stat.S_ISREG(current.st_mode)
            or current.st_uid != os.geteuid()
            or stat.S_IMODE(current.st_mode) != 0o600
            or current.st_nlink != 1
        ):
            raise AgentDeploymentCoordinatorError("Deployment coordinator record has unsafe metadata")
        temporary = directory / f".record-{secrets.token_hex(8)}.tmp"
        try:
            _write_owner_file(temporary, encoded, exclusive=True)
            os.replace(temporary, target)
            directory_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except (OSError, AgentDeploymentCoordinatorError):
            try:
                temporary.unlink()
            except OSError:
                pass
            raise AgentDeploymentCoordinatorError("Deployment coordinator record update failed") from None


def _load_record(
    state_root: Path,
    deployment_id: str,
    *,
    protocol_version: int = 1,
) -> dict[str, Any]:
    root_name = _COORDINATOR_ROOT_NAME if protocol_version == 1 else _MULTI_TUNNEL_COORDINATOR_ROOT_NAME if protocol_version == 2 else None
    if root_name is None:
        raise AgentDeploymentCoordinatorError("Deployment record protocol version is invalid")
    directory = _record_directory(state_root, deployment_id, create=False, root_name=root_name)
    try:
        inventory = {entry.name for entry in directory.iterdir()}
    except OSError:
        raise AgentDeploymentCoordinatorError("Deployment coordinator record is unavailable") from None
    if inventory != {_RECORD_NAME}:
        raise AgentDeploymentCoordinatorError("Deployment coordinator record inventory is invalid")
    encoded = _read_owner_file(directory / _RECORD_NAME, max_bytes=_MAX_RECORD_BYTES + 1024)
    return _decode_record(state_root, deployment_id, encoded, protocol_version=protocol_version)



def _multi_tunnel_request_payload(
    *,
    deployment_id: str,
    local_role: str,
    manifest: dict[str, Any],
    now: int,
) -> dict[str, Any]:
    return {
        "deployment_protocol_version": 2,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.multi_tunnel.prepare",
        "local_role": local_role,
        "manifest": manifest,
    }


def _verified_multi_tunnel_receipt(
    response: dict[str, Any],
    *,
    profile: OutboundAgentPeerProfile,
    request_payload: dict[str, Any],
    deployment_id: str,
    now: int,
) -> dict[str, Any]:
    expected_fields = {
        "deployment_protocol_version",
        "manager_id",
        "request_id",
        "operation",
        "receipt",
        "runtime_validation_required",
        "runtime_validation_performed",
    }
    if set(response) != expected_fields or (
        response.get("deployment_protocol_version") != 2
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != request_payload["request_id"]
        or response.get("operation") != "waterwall.multi_tunnel.prepared"
        or response.get("runtime_validation_required") is not True
        or response.get("runtime_validation_performed") is not False
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager multi-tunnel prepared response identity or safety flags did not match")
    try:
        from waterwall_manager.agents.deployment_protocol import (
            validate_prepared_multi_tunnel_deployment_receipt,
        )
        receipt = validate_prepared_multi_tunnel_deployment_receipt(response["receipt"])
    except (DeploymentProtocolError, KeyError):
        raise AgentDeploymentCoordinatorError("Remote Manager multi-tunnel prepared receipt is invalid") from None
    if (
        receipt.request_id != request_payload["request_id"]
        or receipt.deployment_id != deployment_id
        or receipt.local_role != profile.local_role
        or receipt.expires_at <= now
        or receipt.prepared_at > now + 30
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager multi-tunnel receipt does not match the authenticated request")
    return receipt.model_dump(mode="json")


async def _prepare_local_multi_tunnel_candidate(
    *,
    deployment_id: str,
    local_role: str,
    manifest: dict[str, Any],
    manifest_digest: str,
    expected_tunnel_count: int,
) -> dict[str, Any]:
    from fastapi import HTTPException

    from waterwall_manager.agents.deployment_protocol import (
        validate_prepared_multi_tunnel_deployment_receipt,
    )
    from waterwall_manager.main import manager_core_tunnels_prepare

    request_id = str(uuid.uuid4())
    try:
        staged = await asyncio.to_thread(
            manager_core_tunnels_prepare,
            {
                "deployment_id": deployment_id,
                "manifest": manifest,
                "local_role": local_role,
            },
        )
    except HTTPException:
        raise _LocalMultiTunnelCandidateRejected("Local Manager rejected multi-tunnel candidate preparation") from None
    if (
        not isinstance(staged, dict)
        or staged.get("prepared") is not True
        or staged.get("candidate_files_staged") is not True
        or staged.get("active_core_files_changed") is not False
        or staged.get("core_service_changed") is not False
        or staged.get("peer_contacted") is not False
        or staged.get("runtime_validation_required") is not True
        or staged.get("runtime_validation_performed") is not False
    ):
        raise AgentDeploymentCoordinatorError("Local Manager did not return a safe prepare-only multi-tunnel result")
    candidate = staged.get("candidate")
    if not isinstance(candidate, dict):
        raise AgentDeploymentCoordinatorError("Local Manager did not return a multi-tunnel candidate receipt")
    payload = {
        "deployment_protocol_version": 2,
        "request_id": request_id,
        "deployment_id": deployment_id,
        "candidate_id": candidate.get("candidate_id"),
        "generation_id": candidate.get("generation_id"),
        "operation": "waterwall.multi_tunnel.prepared",
        "local_role": local_role,
        "manifest_sha256": candidate.get("manifest_sha256"),
        "generation_sha256": candidate.get("generation_sha256"),
        "core_config_sha256": candidate.get("core_config_sha256"),
        "tunnel_count": candidate.get("tunnel_count"),
        "waterwall_version": candidate.get("waterwall_version"),
        "waterwall_binary_sha256": candidate.get("waterwall_binary_sha256"),
        "prepare_token": candidate.get("prepare_token"),
        "prepared_at": candidate.get("prepared_at"),
        "expires_at": candidate.get("expires_at"),
    }
    try:
        receipt = validate_prepared_multi_tunnel_deployment_receipt(payload)
    except DeploymentProtocolError:
        raise AgentDeploymentCoordinatorError("Local multi-tunnel prepared receipt is invalid") from None
    now = int(time.time())
    if (
        receipt.manifest_sha256 != manifest_digest
        or receipt.tunnel_count != expected_tunnel_count
        or receipt.local_role != local_role
        or receipt.deployment_id != deployment_id
        or receipt.expires_at <= now
        or receipt.prepared_at > now + 30
    ):
        raise AgentDeploymentCoordinatorError("Local multi-tunnel receipt does not match the requested generation manifest or time window")
    return receipt.model_dump(mode="json")


def _multi_tunnel_public_record(record: dict[str, Any]) -> dict[str, Any]:
    peers: list[dict[str, Any]] = []
    for item in record.get("peers", []):
        receipt = item.get("receipt")
        public_receipt = None
        if isinstance(receipt, dict):
            public_receipt = {
                key: value
                for key, value in receipt.items()
                if key != "prepare_token"
            }
        peers.append({
            "peer_type": item.get("peer_type"),
            "profile_id": item.get("profile_id"),
            "manager_id": item.get("manager_id"),
            "remote_agent_id": item.get("remote_agent_id"),
            "local_role": item.get("local_role"),
            "state": item.get("state"),
            "commit_attempted": item.get("commit_attempted") is True,
            "rollback_state": item.get("rollback_state"),
            "capability_expires_at": item.get("capability_expires_at"),
            "lifecycle": item.get("lifecycle") if isinstance(item.get("lifecycle"), dict) else {},
            "outcome_expires_at": item.get("outcome_expires_at"),
            "receipt": public_receipt,
            "error_code": item.get("error_code"),
        })
    return {
        "deployment_protocol_version": 2,
        "deployment_id": record.get("deployment_id"),
        "local_manager_id": record.get("local_manager_id"),
        "local_role": record.get("local_role"),
        "state": record.get("state"),
        "phase": record.get("phase"),
        "manifest_sha256": record.get("manifest_sha256"),
        "tunnel_count": record.get("tunnel_count"),
        "created_at": record.get("created_at"),
        "expires_at": record.get("expires_at"),
        "activated_at": record.get("activated_at"),
        "failure_phase": record.get("failure_phase"),
        "failure_code": record.get("failure_code"),
        "peers": peers,
        "pair_error": record.get("pair_error"),
        "cleanup_required": record.get("state") == "cleanup_required",
        "commit_performed": record.get("commit_performed") is True,
        "rollback_complete": record.get("rollback_complete"),
        "rollback_required": record.get("state") == "rollback_required",
        "runtime_validation_scope": (
            "Manager-owned Core service state and configured TCP listener/connector reachability; no application payload sent."
            if record.get("state") == "active" else None
        ),
        "unknown_peer_outcomes": [
            {
                "peer_type": item.get("peer_type"),
                "manager_id": item.get("manager_id"),
                "local_role": item.get("local_role"),
            }
            for item in record.get("peers", [])
            if item.get("state") == "outcome_unknown"
        ],
        "runtime_validation_required": True,
        "runtime_validation_performed": record.get("state") == "active",
        "node_support_validation_required": True,
        "node_support_validation_performed": (
            record.get("node_support_validation_performed") is True
            and record.get("node_support_status") == "supported"
        ),
        "node_support_status": (
            "supported"
            if record.get("node_support_validation_performed") is True
            and record.get("node_support_status") == "supported"
            else "unknown"
        ),
        "note": (
            "At least one local or remote preparation outcome is unknown; "
            "any untracked candidate is bounded by the Manager's automatic candidate expiry."
            if any(item.get("state") == "outcome_unknown" for item in record.get("peers", []))
            else None
        ),
    }


def _load_multi_tunnel_record(state_root: Path, deployment_id: str) -> dict[str, Any]:
    record = _load_record(state_root, deployment_id, protocol_version=2)
    try:
        from waterwall_manager.agents.deployment_protocol import (
            MultiTunnelGenerationManifest,
            multi_tunnel_manifest_sha256,
        )
        manifest = MultiTunnelGenerationManifest.model_validate(record.get("manifest"), strict=True)
        manifest_digest = multi_tunnel_manifest_sha256(manifest.model_dump(mode="json"))
    except (ValueError, DeploymentProtocolError):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record manifest is invalid") from None
    if (
        record.get("protocol_version") != 2
        or not isinstance(record.get("peers"), list)
        or len(record["peers"]) != 2
        or record.get("local_role") not in {"client", "server"}
        or not isinstance(record.get("manifest_sha256"), str)
        or not all(character in "0123456789abcdef" for character in record["manifest_sha256"])
        or len(record["manifest_sha256"]) != 64
        or record.get("manifest_sha256") != manifest_digest
        or type(record.get("tunnel_count")) is not int
        or record["tunnel_count"] != len(manifest.tunnels)
        or not 1 <= record["tunnel_count"] <= 32
        or any(
            not isinstance(item, dict)
            or item.get("peer_type") not in {"local", "remote"}
            or item.get("local_role") not in {"client", "server"}
            for item in record["peers"]
        )
        or {item.get("peer_type") for item in record["peers"]} != {"local", "remote"}
        or {item.get("local_role") for item in record["peers"]} != {"client", "server"}
        or next(item for item in record["peers"] if item.get("peer_type") == "local").get("local_role") != record["local_role"]
    ):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record metadata is invalid")
    return record


async def _cancel_local_multi_tunnel_candidate(receipt: dict[str, Any]) -> None:
    from waterwall_manager.core_lifecycle import (
        CoreLifecycleError,
        discard_prepared_core_multi_tunnel_candidate,
    )

    try:
        discarded = await asyncio.to_thread(
            discard_prepared_core_multi_tunnel_candidate,
            receipt["candidate_id"],
            receipt["deployment_id"],
            receipt["prepare_token"],
        )
    except CoreLifecycleError:
        raise AgentDeploymentCoordinatorError("Local Manager rejected multi-tunnel candidate cancellation") from None
    _verify_multi_tunnel_cancel_receipt(discarded, receipt)


def _verify_multi_tunnel_cancel_receipt(
    result: object,
    receipt: dict[str, Any],
) -> None:
    if (
        not isinstance(result, dict)
        or result.get("discarded") is not True
        or result.get("candidate_id") != receipt.get("candidate_id")
        or result.get("deployment_id") != receipt.get("deployment_id")
        or result.get("generation_id") != receipt.get("generation_id")
        or result.get("local_role") != receipt.get("local_role")
        or result.get("manifest_sha256") != receipt.get("manifest_sha256")
        or result.get("generation_sha256") != receipt.get("generation_sha256")
    ):
        raise AgentDeploymentCoordinatorError("Multi-tunnel cancellation receipt did not match the exact generation")


async def _cancel_remote_multi_tunnel_candidate(
    profile: OutboundAgentPeerProfile,
    receipt: dict[str, Any],
    deployment_id: str,
    *,
    timeout_seconds: float,
) -> None:
    now = int(time.time())
    payload = {
        "deployment_protocol_version": 2,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.multi_tunnel.prepare.cancel",
        "candidate_id": receipt["candidate_id"],
        "generation_id": receipt["generation_id"],
        "local_role": receipt["local_role"],
        "manifest_sha256": receipt["manifest_sha256"],
        "generation_sha256": receipt["generation_sha256"],
        "prepare_token": receipt["prepare_token"],
    }
    response = await exchange_deployment_request(profile, payload, timeout_seconds=timeout_seconds)
    expected_fields = {
        "deployment_protocol_version", "manager_id", "request_id", "operation",
        "deployment_id", "candidate_id", "generation_id", "local_role",
        "manifest_sha256", "generation_sha256", "cancelled", "already_cancelled",
    }
    if set(response) != expected_fields or (
        response.get("deployment_protocol_version") != 2
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != payload["request_id"]
        or response.get("operation") != "waterwall.multi_tunnel.prepare.cancelled"
        or response.get("deployment_id") != deployment_id
        or response.get("candidate_id") != receipt["candidate_id"]
        or response.get("generation_id") != receipt["generation_id"]
        or response.get("local_role") != receipt["local_role"]
        or response.get("manifest_sha256") != receipt["manifest_sha256"]
        or response.get("generation_sha256") != receipt["generation_sha256"]
        or response.get("cancelled") is not True
        or type(response.get("already_cancelled")) is not bool
    ):
        raise AgentDeploymentCoordinatorError("Remote multi-tunnel cancellation response did not match the exact generation")


async def _prepare_multi_tunnel_two_host_locked(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    manifest: dict[str, Any],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    from waterwall_manager.agents.deployment_protocol import (
        MultiTunnelGenerationManifest,
        multi_tunnel_manifest_sha256,
    )

    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    if local_role not in {"client", "server"}:
        raise AgentDeploymentCoordinatorError("local_role must be client or server")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentDeploymentCoordinatorError("Peer timeout is outside the permitted range")
    try:
        validated_manifest = MultiTunnelGenerationManifest.model_validate(manifest, strict=True)
        canonical_manifest = validated_manifest.model_dump(mode="json")
        manifest_digest = multi_tunnel_manifest_sha256(canonical_manifest)
    except DeploymentProtocolError:
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment manifest is invalid") from None
    except ValueError:
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment manifest is invalid") from None

    local_manager_id = _local_manager_id(state_root)
    remote_profile = _load_remote_profile(
        state_root,
        remote_profile_id,
        local_role=local_role,
        local_manager_id=local_manager_id,
    )
    remote_role = "server" if local_role == "client" else "client"
    now = int(time.time())
    local_peer = {
        "peer_type": "local",
        "profile_id": None,
        "manager_id": local_manager_id,
        "remote_agent_id": None,
        "local_role": local_role,
        "state": "request_pending",
        "outcome_expires_at": now + MAX_PREPARED_CANDIDATE_TTL_SECONDS,
        "receipt": None,
        "error_code": None,
    }
    remote_peer = {
        "peer_type": "remote",
        "profile_id": remote_profile.profile_id,
        "profile_binding": _profile_binding(remote_profile),
        "manager_id": remote_profile.remote_manager_id,
        "remote_agent_id": remote_profile.remote_agent_id,
        "local_role": remote_role,
        "state": "not_contacted",
        "outcome_expires_at": now + MAX_PREPARED_CANDIDATE_TTL_SECONDS,
        "receipt": None,
        "error_code": None,
    }
    record: dict[str, Any] = {
        "schema_version": 1,
        "protocol_version": 2,
        "deployment_id": deployment_id,
        "local_manager_id": local_manager_id,
        "local_role": local_role,
        "state": "preparing",
        "manifest": canonical_manifest,
        "manifest_sha256": manifest_digest,
        "tunnel_count": len(validated_manifest.tunnels),
        "created_at": now,
        "expires_at": now + 300,
        "node_support_validation_required": True,
        "node_support_validation_performed": False,
        "node_support_status": "unknown",
        "peers": [local_peer, remote_peer],
        "pair_error": None,
    }
    _persist_record(state_root, deployment_id, record, create=True, protocol_version=2)

    try:
        local_receipt = await _prepare_local_multi_tunnel_candidate(
            deployment_id=deployment_id,
            local_role=local_role,
            manifest=canonical_manifest,
            manifest_digest=manifest_digest,
            expected_tunnel_count=len(validated_manifest.tunnels),
        )
    except _LocalMultiTunnelCandidateRejected:
        local_peer["state"] = "failed"
        local_peer["error_code"] = "local_prepare_rejected"
        record["state"] = "prepare_failed"
        record["pair_error"] = "local_prepare_rejected"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        return _multi_tunnel_public_record(record)
    except AgentDeploymentCoordinatorError:
        # The local Manager may have staged the candidate but failed to return
        # a receipt that this coordinator can trust. Do not claim that nothing
        # exists and do not lose the possibility of a live candidate. Its
        # bounded local TTL is the cleanup backstop when no token is available.
        local_peer["state"] = "outcome_unknown"
        local_peer["error_code"] = "local_prepare_outcome_unknown"
        record["state"] = "partial_outcome_unknown"
        record["pair_error"] = "local_prepare_outcome_unknown"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        return _multi_tunnel_public_record(record)

    local_peer["state"] = "prepared"
    local_peer["receipt"] = local_receipt
    record["state"] = "remote_preparing"
    record["expires_at"] = local_receipt["expires_at"]
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

    request = _multi_tunnel_request_payload(
        deployment_id=deployment_id,
        local_role=remote_role,
        manifest=canonical_manifest,
        now=int(time.time()),
    )
    remote_peer["state"] = "request_pending"
    remote_peer["outcome_expires_at"] = request["expires_at"] + MAX_PREPARED_CANDIDATE_TTL_SECONDS
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

    remote_receipt: dict[str, Any] | None = None
    try:
        response = await exchange_deployment_request(
            remote_profile,
            request,
            timeout_seconds=timeout_seconds,
        )
        remote_receipt = _verified_multi_tunnel_receipt(
            response,
            profile=remote_profile,
            request_payload=request,
            deployment_id=deployment_id,
            now=int(time.time()),
        )
        remote_peer["state"] = "prepared"
        remote_peer["receipt"] = remote_receipt
    except (AgentDeploymentCoordinatorError, AgentPeerConnectionError):
        remote_peer["state"] = "outcome_unknown"
        remote_peer["error_code"] = "prepare_failed_or_receipt_invalid"

    pair_error = None
    if remote_receipt is not None:
        if remote_receipt["manifest_sha256"] != manifest_digest:
            pair_error = "manifest_digest_mismatch"
        elif remote_receipt["tunnel_count"] != len(validated_manifest.tunnels):
            pair_error = "tunnel_count_mismatch"
        elif local_receipt["candidate_id"] == remote_receipt["candidate_id"]:
            pair_error = "duplicate_candidate_id"
        elif local_receipt["generation_id"] == remote_receipt["generation_id"]:
            pair_error = "duplicate_generation_id"
        elif local_receipt["waterwall_version"] != remote_receipt["waterwall_version"]:
            pair_error = "core_version_mismatch"

    record["pair_error"] = pair_error
    record["expires_at"] = min(
        local_receipt["expires_at"],
        remote_receipt["expires_at"] if remote_receipt is not None else local_receipt["expires_at"],
    )
    if remote_receipt is not None and pair_error is None:
        record["state"] = "prepared"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        return _multi_tunnel_public_record(record)

    record["state"] = "cleanup_pending"
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
    for item in record["peers"]:
        receipt = item.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("prepare_token"):
            continue
        try:
            if item["peer_type"] == "local":
                await _cancel_local_multi_tunnel_candidate(receipt)
            elif item["peer_type"] == "remote":
                await _cancel_remote_multi_tunnel_candidate(
                    remote_profile,
                    receipt,
                    deployment_id,
                    timeout_seconds=timeout_seconds,
                )
            else:
                raise AgentDeploymentCoordinatorError("Multi-tunnel deployment peer type is invalid")
        except (AgentDeploymentCoordinatorError, AgentPeerConnectionError):
            item["state"] = "cleanup_required"
            item["error_code"] = "cancel_failed"
        else:
            receipt.pop("prepare_token", None)
            item["state"] = "cancelled"
            item["error_code"] = None
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

    known_cleanup_pending = any(
        isinstance(item.get("receipt"), dict)
        and bool(item["receipt"].get("prepare_token"))
        for item in record["peers"]
    )
    unknown_outcome = any(item.get("state") == "outcome_unknown" for item in record["peers"])
    record["state"] = (
        "cleanup_required" if known_cleanup_pending
        else "partial_outcome_unknown" if unknown_outcome
        else "cancelled_after_partial_prepare"
    )
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
    return _multi_tunnel_public_record(record)


async def prepare_multi_tunnel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    manifest: dict[str, Any],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    lock_fd = await _acquire_deployment_lock_async(state_root, deployment_id)
    try:
        return await _prepare_multi_tunnel_two_host_locked(
            state_directory,
            deployment_id=deployment_id,
            manifest=manifest,
            local_role=local_role,
            remote_profile_id=remote_profile_id,
            timeout_seconds=timeout_seconds,
        )
    finally:
        _release_deployment_lock(lock_fd)


def _get_multi_tunnel_record_locked(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    record = _load_multi_tunnel_record(state_root, deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record belongs to a different local Manager")
    now = int(time.time())
    changed = False
    if record.get("state") in {"preparing", "remote_preparing"} and now - record.get("created_at", now) > 180:
        for item in record["peers"]:
            if item.get("state") == "request_pending":
                item["state"] = "outcome_unknown"
                item["error_code"] = "coordinator_interrupted"
        record["state"] = "partial_outcome_unknown"
        changed = True
    for item in record["peers"]:
        if (
            item.get("state") == "outcome_unknown"
            and isinstance(item.get("outcome_expires_at"), int)
            and item["outcome_expires_at"] <= now
        ):
            item["state"] = "expired"
            item["error_code"] = "candidate_ttl_elapsed"
            changed = True
        receipt = item.get("receipt")
        capability_expiry = (
            item.get("capability_expires_at")
            if item.get("commit_attempted") is True
            else receipt.get("expires_at", 0) if isinstance(receipt, dict) else 0
        )
        if (
            isinstance(receipt, dict)
            and receipt.get("prepare_token")
            and isinstance(capability_expiry, int)
            and capability_expiry <= now
        ):
            receipt.pop("prepare_token", None)
            item["state"] = "rollback_expired" if item.get("commit_attempted") is True else "expired"
            item["error_code"] = (
                "rollback_capability_expired" if item.get("commit_attempted") is True else "candidate_expired"
            )
            if item.get("commit_attempted") is True:
                record["state"] = "rollback_expired"
            changed = True
    if changed:
        has_live_tokens = any(
            isinstance(item.get("receipt"), dict) and bool(item["receipt"].get("prepare_token"))
            for item in record["peers"]
        )
        unknown_outcome = any(item.get("state") == "outcome_unknown" for item in record["peers"])
        expired_outcome = any(item.get("state") == "expired" for item in record["peers"])
        if record.get("state") != "rollback_expired":
            record["state"] = (
                "cleanup_required" if has_live_tokens
                else "partial_outcome_unknown" if unknown_outcome
                else "expired" if expired_outcome
                else record.get("state")
            )
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
    return _multi_tunnel_public_record(record)


def get_multi_tunnel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    lock_fd = _acquire_deployment_lock(state_root, deployment_id)
    try:
        return _get_multi_tunnel_record_locked(state_directory, deployment_id)
    finally:
        _release_deployment_lock(lock_fd)


async def _cancel_multi_tunnel_two_host_locked(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentDeploymentCoordinatorError("Peer timeout is outside the permitted range")
    record = _load_multi_tunnel_record(state_root, deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record belongs to a different local Manager")
    if record.get("state") in {"committing", "verifying", "activating", "checking_health", "active", "rollback_in_progress", "rollback_required", "rollback_expired", "rolled_back"} or record.get("commit_performed") is True:
        raise AgentDeploymentCoordinatorError("A committed multi-tunnel deployment must use exact-generation Rollback, not candidate cancellation")
    if record.get("state") in {"prepare_failed", "cancelled", "cancelled_after_partial_prepare", "expired"}:
        return _multi_tunnel_public_record(record)
    now = int(time.time())
    if record.get("state") in {"preparing", "remote_preparing"} and now - record.get("created_at", now) <= 180:
        raise AgentDeploymentCoordinatorError("Multi-tunnel preparation is still in progress")
    if record.get("state") in {"preparing", "remote_preparing"}:
        for item in record["peers"]:
            if item.get("state") == "request_pending":
                item["state"] = "outcome_unknown"
                item["error_code"] = "coordinator_interrupted"
    for item in record["peers"]:
        if item.get("state") == "request_pending":
            item["state"] = "outcome_unknown"
            item["error_code"] = "coordinator_interrupted"
        receipt = item.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("prepare_token"):
            continue
        if receipt.get("expires_at", 0) <= now:
            receipt.pop("prepare_token", None)
            item["state"] = "expired"
            item["error_code"] = "candidate_expired"
            continue
        try:
            if item.get("peer_type") == "local":
                if item.get("manager_id") != record.get("local_manager_id"):
                    raise AgentDeploymentCoordinatorError("Local Manager identity changed")
                await _cancel_local_multi_tunnel_candidate(receipt)
            elif item.get("peer_type") == "remote":
                profile = load_outbound_agent_peer_profile(state_root, item.get("profile_id", ""))
                if (
                    profile.remote_manager_id != item.get("manager_id")
                    or profile.remote_agent_id != item.get("remote_agent_id")
                    or profile.local_role != item.get("local_role")
                    or not _profile_matches_binding(profile, item.get("profile_binding"))
                ):
                    raise AgentDeploymentCoordinatorError("Remote peer identity or fixed endpoint changed")
                await _cancel_remote_multi_tunnel_candidate(
                    profile, receipt, deployment_id, timeout_seconds=timeout_seconds
                )
            else:
                raise AgentDeploymentCoordinatorError("Multi-tunnel peer type is invalid")
        except (AgentDeploymentCoordinatorError, AgentPeerProfileError, AgentPeerConnectionError):
            item["state"] = "cleanup_required"
            item["error_code"] = "cancel_failed"
        else:
            receipt.pop("prepare_token", None)
            item["state"] = "cancelled"
            item["error_code"] = None
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
    remaining = any(
        isinstance(item.get("receipt"), dict) and bool(item["receipt"].get("prepare_token"))
        for item in record["peers"]
    )
    unknown = any(item.get("state") == "outcome_unknown" for item in record["peers"])
    expired = any(item.get("state") == "expired" for item in record["peers"])
    record["state"] = (
        "cleanup_required" if remaining
        else "partial_outcome_unknown" if unknown
        else "expired" if expired
        else "cancelled"
    )
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
    return _multi_tunnel_public_record(record)


async def cancel_multi_tunnel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    lock_fd = await _acquire_deployment_lock_async(state_root, deployment_id)
    try:
        return await _cancel_multi_tunnel_two_host_locked(
            state_directory,
            deployment_id,
            timeout_seconds=timeout_seconds,
        )
    finally:
        _release_deployment_lock(lock_fd)


def _request_payload(
    *,
    deployment_id: str,
    local_role: str,
    topology: dict[str, object],
    now: int,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    payload = {
        "deployment_protocol_version": 1,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.config.prepare",
        "local_role": local_role,
        "topology": topology,
    }
    # Keep the protocol-v1 wire shape unchanged for legacy/default deployments.
    if skip_runtime_validation:
        payload["skip_runtime_validation"] = True
    return payload


def _verified_receipt(
    response: dict[str, Any],
    *,
    profile: OutboundAgentPeerProfile,
    request_payload: dict[str, Any],
    deployment_id: str,
    topology_digest: str,
    now: int,
) -> dict[str, Any]:
    if set(response) != {
        "deployment_protocol_version",
        "manager_id",
        "request_id",
        "operation",
        "receipt",
    }:
        raise AgentDeploymentCoordinatorError("Remote Manager prepared response has unexpected fields")
    if (
        response.get("deployment_protocol_version") != 1
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != request_payload["request_id"]
        or response.get("operation") != "waterwall.config.prepared"
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager prepared response identity did not match")
    try:
        receipt = validate_prepared_deployment_receipt(response["receipt"])
    except (DeploymentProtocolError, KeyError):
        raise AgentDeploymentCoordinatorError("Remote Manager prepared receipt is invalid") from None
    if (
        receipt.request_id != request_payload["request_id"]
        or receipt.deployment_id != deployment_id
        or receipt.local_role != profile.local_role
        or receipt.topology_sha256 != topology_digest
        or receipt.expires_at <= now
        or receipt.prepared_at > now + 30
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager prepared receipt does not match this deployment")
    return receipt.model_dump(mode="json")


def _public_record(record: dict[str, Any]) -> dict[str, Any]:
    peers: list[dict[str, Any]] = []
    for item in record.get("peers", []):
        receipt = item.get("receipt")
        public_receipt = None
        if isinstance(receipt, dict):
            public_receipt = {
                key: value
                for key, value in receipt.items()
                if key != "prepare_token"
            }
        peers.append({
            "peer_type": item.get("peer_type"),
            "profile_id": item.get("profile_id"),
            "manager_id": item.get("manager_id"),
            "remote_agent_id": item.get("remote_agent_id"),
            "local_role": item.get("local_role"),
            "state": item.get("state"),
            "outcome_expires_at": item.get("outcome_expires_at"),
            "receipt": public_receipt,
            "error_code": item.get("error_code"),
            "health": item.get("health"),
            "commit_result": item.get("commit_result"),
            "rollback_result": item.get("rollback_result"),
        })
    unknown_peers = [
        {
            "peer_type": item.get("peer_type"),
            "manager_id": item.get("manager_id"),
            "local_role": item.get("local_role"),
        }
        for item in record.get("peers", [])
        if item.get("state") == "outcome_unknown"
    ]
    unknown_remote = [
        item.get("profile_id")
        for item in record.get("peers", [])
        if item.get("peer_type") == "remote"
        and item.get("state") == "outcome_unknown"
    ]
    return {
        "deployment_id": record.get("deployment_id"),
        "local_manager_id": record.get("local_manager_id"),
        "local_role": record.get("local_role"),
        "state": record.get("state"),
        "topology_sha256": record.get("topology_sha256"),
        "created_at": record.get("created_at"),
        "expires_at": record.get("expires_at"),
        "peers": peers,
        "runtime_validation_skipped": record.get("runtime_validation_skipped") is True,
        "unknown_peer_outcomes": unknown_peers,
        "unknown_remote_outcomes": unknown_remote,
        "pair_error": record.get("pair_error"),
        "commit_performed": record.get("commit_performed", False),
        "failure_phase": record.get("failure_phase"),
        "failure_code": record.get("failure_code"),
        "rollback_complete": record.get("rollback_complete"),
        "health_checks": [
            {
                "peer_type": item.get("peer_type"),
                "manager_id": item.get("manager_id"),
                "local_role": item.get("local_role"),
                "state": item.get("state"),
                "health": item.get("health"),
            }
            for item in record.get("peers", [])
            if item.get("health") is not None
        ],
        "profile_rebindings": [
            {
                "from_profile_id": item.get("from_profile_id"),
                "to_profile_id": item.get("to_profile_id"),
                "at": item.get("at"),
            }
            for item in record.get("profile_rebindings", [])
            if isinstance(item, dict)
        ],
    }

def _local_manager_id(state_root: Path) -> str:
    from waterwall_manager.agents.registry import (
        AgentRegistryError,
        get_or_create_manager_id,
    )

    try:
        return get_or_create_manager_id(state_root / "agents.sqlite3")
    except AgentRegistryError:
        raise AgentDeploymentCoordinatorError("Local Manager identity is unavailable") from None


def _profile_binding(profile: OutboundAgentPeerProfile) -> dict[str, Any]:
    """Capture immutable peer identity and destination data for recovery checks."""
    return {
        "remote_manager_id": profile.remote_manager_id,
        "remote_agent_id": profile.remote_agent_id,
        "local_role": profile.local_role,
        "host": profile.host,
        "port": profile.port,
        "server_hostname": profile.server_hostname,
        "client_certificate_sha256": profile.client_certificate_sha256,
    }


def _profile_matches_binding(
    profile: OutboundAgentPeerProfile,
    binding: object,
) -> bool:
    if not isinstance(binding, dict) or set(binding) != {
        "remote_manager_id",
        "remote_agent_id",
        "local_role",
        "host",
        "port",
        "server_hostname",
        "client_certificate_sha256",
    }:
        return False
    return binding == _profile_binding(profile)


def _load_remote_profile(
    state_root: Path,
    remote_profile_id: str,
    *,
    local_role: str,
    local_manager_id: str,
) -> OutboundAgentPeerProfile:
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise AgentDeploymentCoordinatorError("local_role must be client or server")
    expected_remote_role = "server" if local_role == "client" else "client"
    try:
        profile = load_outbound_agent_peer_profile(state_root, remote_profile_id)
    except AgentPeerProfileError:
        raise AgentDeploymentCoordinatorError("The configured outbound peer profile is unavailable") from None
    if profile.local_role != expected_remote_role:
        raise AgentDeploymentCoordinatorError("Remote peer profile must be assigned the opposite local role")
    if profile.remote_manager_id == local_manager_id:
        raise AgentDeploymentCoordinatorError("The remote peer must be a different Manager")
    return profile


async def _prepare_local_candidate(
    *,
    deployment_id: str,
    local_role: str,
    topology: dict[str, object],
    topology_digest: str,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    from fastapi import HTTPException

    from waterwall_manager.main import manager_core_prepare_config

    prepare_body = {
        "deployment_id": deployment_id,
        "role": local_role,
        "topology": topology,
    }
    if skip_runtime_validation:
        prepare_body["skip_runtime_validation"] = True

    try:
        staged = await asyncio.to_thread(manager_core_prepare_config, prepare_body)
    except HTTPException:
        raise AgentDeploymentCoordinatorError("Local Manager rejected candidate preparation") from None
    if not isinstance(staged, dict) or staged.get("prepared") is not True:
        raise AgentDeploymentCoordinatorError("Local Manager did not stage a candidate")

    request_id = str(uuid.uuid4())
    receipt_payload = {
        "deployment_protocol_version": 1,
        "request_id": request_id,
        "deployment_id": deployment_id,
        "candidate_id": staged.get("candidate_id"),
        "operation": "waterwall.config.prepared",
        "local_role": local_role,
        "topology_sha256": staged.get("topology_sha256"),
        "config_sha256": staged.get("config_sha256"),
        "nodes_sha256": staged.get("nodes_sha256"),
        "waterwall_version": staged.get("waterwall_version"),
        "prepare_token": staged.get("prepare_token"),
        "prepared_at": staged.get("prepared_at"),
        "expires_at": staged.get("expires_at"),
    }
    try:
        receipt = validate_prepared_deployment_receipt(receipt_payload)
    except ValueError:
        raise AgentDeploymentCoordinatorError("Local prepared candidate receipt is invalid") from None
    if receipt.topology_sha256 != topology_digest:
        raise AgentDeploymentCoordinatorError("Local prepared candidate topology digest did not match")
    return receipt.model_dump(mode="json")


async def _cancel_local_candidate(
    receipt: dict[str, Any],
) -> None:
    from waterwall_manager.core_lifecycle import (
        CoreLifecycleError,
        discard_prepared_core_config,
    )

    try:
        discarded = await asyncio.to_thread(
            discard_prepared_core_config,
            receipt["candidate_id"],
            receipt["deployment_id"],
            receipt["prepare_token"],
        )
    except CoreLifecycleError:
        raise AgentDeploymentCoordinatorError("Local Manager rejected candidate cancellation") from None
    if (
        not isinstance(discarded, dict)
        or discarded.get("discarded") is not True
        or discarded.get("candidate_id") != receipt["candidate_id"]
        or discarded.get("deployment_id") != receipt["deployment_id"]
    ):
        raise AgentDeploymentCoordinatorError("Local cancellation receipt did not match")

async def _cancel_one(
    profile: OutboundAgentPeerProfile,
    receipt: dict[str, Any],
    deployment_id: str,
    *,
    timeout_seconds: float,
) -> None:
    now = int(time.time())
    payload = {
        "deployment_protocol_version": 1,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.config.prepare.cancel",
        "candidate_id": receipt["candidate_id"],
        "prepare_token": receipt["prepare_token"],
    }
    response = await exchange_deployment_request(
        profile,
        payload,
        timeout_seconds=timeout_seconds,
    )
    if set(response) != {
        "deployment_protocol_version",
        "manager_id",
        "request_id",
        "operation",
        "deployment_id",
        "candidate_id",
        "cancelled",
    } or (
        response.get("deployment_protocol_version") != 1
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != payload["request_id"]
        or response.get("operation") != "waterwall.config.prepare.cancelled"
        or response.get("deployment_id") != deployment_id
        or response.get("candidate_id") != receipt["candidate_id"]
        or response.get("cancelled") is not True
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager cancellation receipt did not match")


_MULTI_TUNNEL_APPLY_OPERATIONS = {
    "commit": ("waterwall.multi_tunnel.commit", "waterwall.multi_tunnel.committed"),
    "verify": ("waterwall.multi_tunnel.verify", "waterwall.multi_tunnel.verified"),
    "activate": ("waterwall.multi_tunnel.activate", "waterwall.multi_tunnel.activated"),
    "health": ("waterwall.multi_tunnel.health", "waterwall.multi_tunnel.healthy"),
    "rollback": ("waterwall.multi_tunnel.rollback", "waterwall.multi_tunnel.rolled_back"),
}


def _multi_tunnel_apply_request_payload(
    deployment_id: str,
    receipt: dict[str, Any],
    role: str,
    action: str,
    *,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    operation = _MULTI_TUNNEL_APPLY_OPERATIONS.get(action)
    if operation is None:
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle operation is not allowed")
    if now_epoch is None:
        now_epoch = int(time.time())
    if not isinstance(receipt, dict) or not isinstance(receipt.get("prepare_token"), str):
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle capability is unavailable")
    if (
        receipt.get("deployment_id") != deployment_id
        or receipt.get("local_role") != role
        or role not in {"client", "server"}
    ):
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle receipt identity changed")
    for field in ("candidate_id", "generation_id"):
        value = receipt.get(field)
        try:
            if not isinstance(value, str) or str(uuid.UUID(value)) != value:
                raise ValueError
        except (ValueError, AttributeError, TypeError):
            raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle receipt UUID is invalid") from None
    for field in ("manifest_sha256", "generation_sha256", "core_config_sha256"):
        value = receipt.get(field)
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(character not in "0123456789abcdef" for character in value)
        ):
            raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle receipt fingerprint is invalid")
    return {
        "deployment_protocol_version": 2,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now_epoch,
        "expires_at": now_epoch + MAX_DEPLOYMENT_REQUEST_TTL_SECONDS,
        "operation": operation[0],
        "candidate_id": receipt["candidate_id"],
        "generation_id": receipt["generation_id"],
        "local_role": role,
        "manifest_sha256": receipt["manifest_sha256"],
        "generation_sha256": receipt["generation_sha256"],
        "prepare_token": receipt["prepare_token"],
    }


def _verified_multi_tunnel_apply_result(
    result: object,
    *,
    receipt: dict[str, Any],
    deployment_id: str,
    role: str,
    action: str,
) -> dict[str, Any]:
    if not isinstance(result, dict):
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle receipt is invalid")
    expected = {
        "candidate_id": receipt["candidate_id"],
        "deployment_id": deployment_id,
        "generation_id": receipt["generation_id"],
        "local_role": role,
        "manifest_sha256": receipt["manifest_sha256"],
        "generation_sha256": receipt["generation_sha256"],
        "core_config_sha256": receipt["core_config_sha256"],
    }
    if any(result.get(key) != value for key, value in expected.items()):
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle receipt does not match the exact prepared generation")

    if action == "commit":
        valid = result.get("committed") is True and result.get("service_active") is False
    elif action == "verify":
        valid = (
            result.get("verified") is True
            and result.get("phase") == "committed"
            and result.get("service_active") is False
        )
    elif action == "activate":
        valid = result.get("activated") is True and result.get("service_active") is True
    elif action == "health":
        checks = result.get("checks")
        valid = (
            result.get("healthy") is True
            and isinstance(checks, dict)
            and checks.get("manager_core_service") == "active"
            and isinstance(checks.get("tcp_listeners"), list)
            and isinstance(checks.get("tcp_connectors"), list)
            and bool(checks["tcp_listeners"] or checks["tcp_connectors"])
            and all(
                isinstance(item, dict) and item.get("status") == "accepting"
                for item in checks["tcp_listeners"]
            )
            and all(
                isinstance(item, dict) and item.get("status") == "reachable"
                for item in checks["tcp_connectors"]
            )
        )
    elif action == "rollback":
        valid = (
            result.get("rolled_back") is True
            and result.get("service_active") is False
            and result.get("service_state") == "stopped"
        )
    else:
        valid = False
    if not valid:
        raise AgentDeploymentCoordinatorError(f"Multi-tunnel {action} receipt did not confirm the requested lifecycle state")

    safe = {
        **expected,
        "action": action,
    }
    for key in (
        "state", "phase", "service_active", "service_state", "healthy",
        "already_committed", "already_activated", "already_rolled_back",
    ):
        value = result.get(key)
        if value is not None:
            safe[key] = value
    if action == "health":
        safe["checks"] = result["checks"]
        safe["scope"] = result.get("scope")
    return safe


def _apply_local_multi_tunnel_deployment_action(
    receipt: dict[str, Any],
    deployment_id: str,
    role: str,
    action: str,
) -> dict[str, Any]:
    from waterwall_manager.core_lifecycle import (
        CoreLifecycleError,
        activate_core_multi_tunnel_deployment,
        commit_prepared_core_multi_tunnel_candidate,
        probe_core_multi_tunnel_deployment_health,
        rollback_core_multi_tunnel_deployment,
        verify_core_multi_tunnel_deployment,
    )

    operations = {
        "commit": commit_prepared_core_multi_tunnel_candidate,
        "verify": verify_core_multi_tunnel_deployment,
        "activate": activate_core_multi_tunnel_deployment,
        "health": probe_core_multi_tunnel_deployment_health,
        "rollback": rollback_core_multi_tunnel_deployment,
    }
    try:
        result = operations[action](
            receipt["candidate_id"],
            deployment_id,
            role,
            receipt["prepare_token"],
            receipt["generation_id"],
            receipt["manifest_sha256"],
            receipt["generation_sha256"],
        )
    except CoreLifecycleError:
        raise AgentDeploymentCoordinatorError(f"Local multi-tunnel {action} operation failed") from None
    return _verified_multi_tunnel_apply_result(
        result,
        receipt=receipt,
        deployment_id=deployment_id,
        role=role,
        action=action,
    )


async def _apply_remote_multi_tunnel_deployment_action(
    profile: OutboundAgentPeerProfile,
    receipt: dict[str, Any],
    deployment_id: str,
    role: str,
    action: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    from waterwall_manager.agents.deployment_protocol import (
        DeploymentProtocolError,
        parse_multi_tunnel_deployment_request,
    )

    payload = _multi_tunnel_apply_request_payload(deployment_id, receipt, role, action)
    try:
        parse_multi_tunnel_deployment_request(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
    except DeploymentProtocolError:
        raise AgentDeploymentCoordinatorError("Multi-tunnel lifecycle request failed local protocol validation") from None

    response = await exchange_deployment_request(
        profile,
        payload,
        timeout_seconds=timeout_seconds,
    )
    expected_operation = _MULTI_TUNNEL_APPLY_OPERATIONS[action][1]
    if (
        not isinstance(response, dict)
        or set(response) != {"deployment_protocol_version", "manager_id", "request_id", "operation", "receipt"}
        or response.get("deployment_protocol_version") != 2
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != payload["request_id"]
        or response.get("operation") != expected_operation
        or not isinstance(response.get("receipt"), dict)
    ):
        raise AgentDeploymentCoordinatorError(f"Remote multi-tunnel {action} response identity did not match the request")
    return _verified_multi_tunnel_apply_result(
        response["receipt"],
        receipt=receipt,
        deployment_id=deployment_id,
        role=role,
        action=action,
    )


async def _apply_multi_tunnel_deployment_peer_action(
    state_root: Path,
    record: dict[str, Any],
    peer: dict[str, Any],
    action: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    receipt = peer.get("receipt")
    role = peer.get("local_role")
    if (
        not isinstance(receipt, dict)
        or not isinstance(receipt.get("prepare_token"), str)
        or receipt.get("deployment_id") != record.get("deployment_id")
        or receipt.get("local_role") != role
        or role not in {"client", "server"}
    ):
        raise AgentDeploymentCoordinatorError("Multi-tunnel peer has no matching live lifecycle capability")

    if peer.get("peer_type") == "local":
        if peer.get("manager_id") != record.get("local_manager_id"):
            raise AgentDeploymentCoordinatorError("Local Manager identity changed")
        return await asyncio.to_thread(
            _apply_local_multi_tunnel_deployment_action,
            receipt,
            record["deployment_id"],
            role,
            action,
        )

    if peer.get("peer_type") != "remote":
        raise AgentDeploymentCoordinatorError("Multi-tunnel peer type is invalid")
    try:
        profile = load_outbound_agent_peer_profile(state_root, peer.get("profile_id", ""))
    except AgentPeerProfileError:
        raise AgentDeploymentCoordinatorError("The fixed outbound multi-tunnel peer profile is unavailable") from None
    if (
        profile.remote_manager_id != peer.get("manager_id")
        or profile.remote_agent_id != peer.get("remote_agent_id")
        or profile.local_role != record.get("local_role")
        or not _profile_matches_binding(profile, peer.get("profile_binding"))
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager identity or fixed peer destination changed")
    return await _apply_remote_multi_tunnel_deployment_action(
        profile,
        receipt,
        record["deployment_id"],
        role,
        action,
        timeout_seconds=timeout_seconds,
    )


async def _rollback_multi_tunnel_two_host_locked(
    state_directory: str | os.PathLike[str],
    record: dict[str, Any],
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    record["state"] = "rollback_in_progress"
    record["phase"] = "rollback"
    record["rollback_complete"] = False
    _persist_record(state_root, record["deployment_id"], record, create=False, protocol_version=2)

    for peer in record.get("peers", []):
        if peer.get("rollback_state") in {"rolled_back", "cancelled"}:
            continue
        receipt = peer.get("receipt")
        if not isinstance(receipt, dict) or not isinstance(receipt.get("prepare_token"), str):
            peer["rollback_state"] = "rollback_required"
            peer["state"] = "rollback_required"
            peer["error_code"] = "rollback_capability_unavailable"
            _persist_record(state_root, record["deployment_id"], record, create=False, protocol_version=2)
            continue

        try:
            if peer.get("commit_attempted") is True:
                result = await _apply_multi_tunnel_deployment_peer_action(
                    state_root, record, peer, "rollback", timeout_seconds=timeout_seconds
                )
                peer.setdefault("lifecycle", {})["rollback"] = result
                peer["rollback_state"] = "rolled_back"
                peer["state"] = "rolled_back"
            else:
                raise AgentDeploymentCoordinatorError("Commit was not attempted for this peer")
        except (AgentDeploymentCoordinatorError, AgentPeerConnectionError, AgentPeerProfileError):
            # A request with an unknown Commit outcome may still be only staged.
            # Exact-token cancellation is safe in that case and fails closed if
            # the candidate was already committed.
            try:
                if peer.get("peer_type") == "local":
                    await asyncio.to_thread(_cancel_local_multi_tunnel_candidate, receipt)
                else:
                    profile = load_outbound_agent_peer_profile(state_root, peer.get("profile_id", ""))
                    if (
                        profile.remote_manager_id != peer.get("manager_id")
                        or profile.remote_agent_id != peer.get("remote_agent_id")
                        or profile.local_role != record.get("local_role")
                        or not _profile_matches_binding(profile, peer.get("profile_binding"))
                    ):
                        raise AgentDeploymentCoordinatorError("Remote Manager identity or fixed peer destination changed")
                    await _cancel_remote_multi_tunnel_candidate(
                        profile, receipt, record["deployment_id"], timeout_seconds=timeout_seconds
                    )
                peer["rollback_state"] = "cancelled"
                peer["state"] = "cancelled"
                peer.setdefault("lifecycle", {})["cancel"] = {"cancelled": True}
            except (AgentDeploymentCoordinatorError, AgentPeerConnectionError, AgentPeerProfileError):
                peer["rollback_state"] = "rollback_required"
                peer["state"] = "rollback_required"
                peer["error_code"] = "rollback_failed"
        if peer.get("rollback_state") in {"rolled_back", "cancelled"}:
            receipt.pop("prepare_token", None)
            peer["error_code"] = None
        _persist_record(state_root, record["deployment_id"], record, create=False, protocol_version=2)

    complete = all(
        peer.get("rollback_state") in {"rolled_back", "cancelled"}
        for peer in record.get("peers", [])
    )
    record["rollback_complete"] = complete
    record["state"] = "rolled_back" if complete and record.get("commit_performed") is True else (
        "cancelled" if complete else "rollback_required"
    )
    record["phase"] = "rollback_complete" if complete else "rollback_required"
    _persist_record(state_root, record["deployment_id"], record, create=False, protocol_version=2)
    return _multi_tunnel_public_record(record)


def _require_multi_tunnel_node_support_evidence(record: dict[str, Any]) -> None:
    if (
        record.get("node_support_validation_performed") is not True
        or record.get("node_support_status") != "supported"
    ):
        raise AgentDeploymentCoordinatorError(
            "Node-level WaterWall support is unknown for this exact two-Manager deployment. "
            "Live Commit and activation are blocked before either Manager changes its active Core generation. "
            "The read-only version and SHA-256 probe identifies installed builds but does not prove node or graph support."
        )


async def _deploy_multi_tunnel_two_host_locked(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    record = _load_multi_tunnel_record(state_root, deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record belongs to a different local Manager")
    if record.get("state") == "active":
        return _multi_tunnel_public_record(record)
    if record.get("state") != "prepared":
        raise AgentDeploymentCoordinatorError("Both Manager candidates must be prepared before live Commit")
    _require_multi_tunnel_node_support_evidence(record)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentDeploymentCoordinatorError("Peer timeout is outside the permitted range")
    now = int(time.time())
    peers = record.get("peers")
    if not isinstance(peers, list) or len(peers) != 2:
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment does not contain exactly two peers")
    if {peer.get("local_role") for peer in peers} != {"client", "server"}:
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment roles are not an exact Client/Server pair")
    for peer in peers:
        receipt = peer.get("receipt")
        if (
            peer.get("state") != "prepared"
            or not isinstance(receipt, dict)
            or not isinstance(receipt.get("prepare_token"), str)
            or receipt.get("deployment_id") != deployment_id
            or receipt.get("local_role") != peer.get("local_role")
            or receipt.get("manifest_sha256") != record.get("manifest_sha256")
            or receipt.get("expires_at", 0) <= now
        ):
            raise AgentDeploymentCoordinatorError("Both exact Manager candidates must be prepared and unexpired")
    if peers[0].get("peer_type") == peers[1].get("peer_type"):
        raise AgentDeploymentCoordinatorError("Multi-tunnel deployment must contain one local and one remote peer")

    for peer in peers:
        peer["commit_attempted"] = False
        peer["rollback_state"] = None
        peer["lifecycle"] = {}
        peer["capability_expires_at"] = now + 86400
    record["commit_performed"] = False
    record["rollback_complete"] = None
    record["phase"] = "commit"
    record["state"] = "committing"
    _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

    phase = "commit"
    try:
        # Both endpoints are committed while stopped; activation is deliberately later.
        for peer in peers:
            peer["commit_attempted"] = True
            peer["state"] = "committing"
            record["commit_performed"] = True
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
            result = await _apply_multi_tunnel_deployment_peer_action(
                state_root, record, peer, "commit", timeout_seconds=timeout_seconds
            )
            peer["lifecycle"]["commit"] = result
            peer["state"] = "committed"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

        phase = "verify"
        record["phase"] = phase
        record["state"] = "verifying"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        for peer in peers:
            peer["state"] = "verifying"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
            result = await _apply_multi_tunnel_deployment_peer_action(
                state_root, record, peer, "verify", timeout_seconds=timeout_seconds
            )
            peer["lifecycle"]["verify"] = result
            peer["state"] = "verified"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

        phase = "activate"
        record["phase"] = phase
        record["state"] = "activating"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        activation_order = sorted(peers, key=lambda peer: 0 if peer["local_role"] == "server" else 1)
        for peer in activation_order:
            peer["state"] = "activating"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
            result = await _apply_multi_tunnel_deployment_peer_action(
                state_root, record, peer, "activate", timeout_seconds=timeout_seconds
            )
            peer["lifecycle"]["activate"] = result
            peer["state"] = "active"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

        phase = "health"
        record["phase"] = phase
        record["state"] = "checking_health"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        for peer in activation_order:
            peer["state"] = "checking_health"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
            result = await _apply_multi_tunnel_deployment_peer_action(
                state_root, record, peer, "health", timeout_seconds=timeout_seconds
            )
            peer["lifecycle"]["health"] = result
            peer["state"] = "healthy"
            _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)

        record["state"] = "active"
        record["phase"] = "complete"
        record["activated_at"] = int(time.time())
        record["expires_at"] = int(time.time()) + 86400
        record["rollback_complete"] = False
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        return _multi_tunnel_public_record(record)
    except (AgentDeploymentCoordinatorError, AgentPeerConnectionError):
        record["failure_phase"] = phase
        record["failure_code"] = f"{phase}_failed"
        record["state"] = "rollback_in_progress"
        record["phase"] = "rollback"
        _persist_record(state_root, deployment_id, record, create=False, protocol_version=2)
        return await _rollback_multi_tunnel_two_host_locked(
            state_directory,
            record,
            timeout_seconds=timeout_seconds,
        )


async def deploy_multi_tunnel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    lock_fd = await _acquire_deployment_lock_async(state_root, deployment_id)
    try:
        return await _deploy_multi_tunnel_two_host_locked(
            state_directory,
            deployment_id,
            timeout_seconds=timeout_seconds,
        )
    finally:
        _release_deployment_lock(lock_fd)


async def rollback_multi_tunnel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    state_root = _state_root(state_directory)
    try:
        if str(uuid.UUID(deployment_id)) != deployment_id:
            raise ValueError
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID") from None
    lock_fd = await _acquire_deployment_lock_async(state_root, deployment_id)
    try:
        record = _load_multi_tunnel_record(state_root, deployment_id)
        if _local_manager_id(state_root) != record.get("local_manager_id"):
            raise AgentDeploymentCoordinatorError("Multi-tunnel deployment record belongs to a different local Manager")
        if record.get("state") in {"rolled_back", "cancelled"}:
            return _multi_tunnel_public_record(record)
        if record.get("state") not in {"active", "rollback_required", "rollback_in_progress"}:
            raise AgentDeploymentCoordinatorError("Only an active or partially rolled-back multi-tunnel deployment can be rolled back")
        return await _rollback_multi_tunnel_two_host_locked(
            state_directory,
            record,
            timeout_seconds=timeout_seconds,
        )
    finally:
        _release_deployment_lock(lock_fd)


async def _prepare_two_host_deployment_locked(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    topology: dict[str, object],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    """Prepare this Manager's local endpoint and one explicitly configured remote endpoint.

    The local Manager owns one endpoint and uses its existing local Core lifecycle
    boundary. Exactly one opposite-role remote Agent peer is contacted over mTLS.
    All known one-time cancellation tokens are encrypted before cleanup. No
    commit, activation or service lifecycle action is performed.
    """
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    if not isinstance(topology, dict):
        raise AgentDeploymentCoordinatorError("topology must be an object")
    if not isinstance(skip_runtime_validation, bool):
        raise AgentDeploymentCoordinatorError("skip_runtime_validation must be a boolean")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentDeploymentCoordinatorError("Peer timeout is outside the permitted range")
    try:
        topology_digest = topology_blueprint_sha256(topology)
    except DeploymentProtocolError:
        raise AgentDeploymentCoordinatorError("Topology blueprint does not match the strict deployment contract") from None

    local_manager_id = _local_manager_id(state_root)
    remote_profile = _load_remote_profile(
        state_root,
        remote_profile_id,
        local_role=local_role,
        local_manager_id=local_manager_id,
    )
    now = int(time.time())
    remote_role = "server" if local_role == "client" else "client"
    local_peer = {
        "peer_type": "local",
        "profile_id": None,
        "manager_id": local_manager_id,
        "remote_agent_id": None,
        "local_role": local_role,
        "state": "request_pending",
        "outcome_expires_at": now + MAX_PREPARED_CANDIDATE_TTL_SECONDS,
        "receipt": None,
        "error_code": None,
    }
    remote_peer = {
        "peer_type": "remote",
        "profile_id": remote_profile.profile_id,
        "profile_binding": _profile_binding(remote_profile),
        "manager_id": remote_profile.remote_manager_id,
        "remote_agent_id": remote_profile.remote_agent_id,
        "local_role": remote_role,
        "state": "not_contacted",
        "outcome_expires_at": now + MAX_PREPARED_CANDIDATE_TTL_SECONDS,
        "receipt": None,
        "error_code": None,
    }
    record: dict[str, Any] = {
        "schema_version": 1,
        "deployment_id": canonical_deployment_id,
        "local_manager_id": local_manager_id,
        "local_role": local_role,
        "state": "preparing",
        "topology_sha256": topology_digest,
        "runtime_validation_skipped": skip_runtime_validation,
        "created_at": now,
        "expires_at": now + 300,
        "peers": [local_peer, remote_peer],
        "pair_error": None,
    }
    # Reserve the UUID before any local or remote candidate can be created.
    _persist_record(state_root, canonical_deployment_id, record, create=True)

    try:
        local_receipt = await _prepare_local_candidate(
            deployment_id=canonical_deployment_id,
            local_role=local_role,
            topology=topology,
            topology_digest=topology_digest,
            skip_runtime_validation=skip_runtime_validation,
        )
    except AgentDeploymentCoordinatorError:
        local_peer["state"] = "failed"
        local_peer["error_code"] = "local_prepare_rejected"
        record["state"] = "prepare_failed"
        record["peers"] = [local_peer, remote_peer]
        record["pair_error"] = "local_prepare_rejected"
        _persist_record(state_root, canonical_deployment_id, record, create=False)
        return {
            **_public_record(record),
            "cleanup_required": False,
            "commit_performed": False,
        }

    local_peer["state"] = "prepared"
    local_peer["receipt"] = local_receipt
    record["state"] = "remote_preparing"
    record["expires_at"] = local_receipt["expires_at"]
    record["peers"] = [local_peer, remote_peer]
    _persist_record(state_root, canonical_deployment_id, record, create=False)

    request = _request_payload(
        deployment_id=canonical_deployment_id,
        local_role=remote_role,
        topology=topology,
        now=int(time.time()),
        skip_runtime_validation=skip_runtime_validation,
    )
    # Persist the remote dispatch boundary before network I/O. A process crash
    # after this point must be reported as an unknown outcome, never as failure.
    remote_peer["state"] = "request_pending"
    remote_peer["outcome_expires_at"] = (
        request["expires_at"] + MAX_PREPARED_CANDIDATE_TTL_SECONDS
    )
    _persist_record(state_root, canonical_deployment_id, record, create=False)
    remote_receipt: dict[str, Any] | None = None
    try:
        response = await exchange_deployment_request(
            remote_profile,
            request,
            timeout_seconds=timeout_seconds,
        )
        remote_receipt = _verified_receipt(
            response,
            profile=remote_profile,
            request_payload=request,
            deployment_id=canonical_deployment_id,
            topology_digest=topology_digest,
            now=int(time.time()),
        )
        remote_peer["state"] = "prepared"
        remote_peer["receipt"] = remote_receipt
    except (AgentDeploymentCoordinatorError, AgentPeerConnectionError):
        remote_peer["state"] = "outcome_unknown"
        remote_peer["error_code"] = "prepare_failed_or_receipt_invalid"

    pair_error = None
    if remote_receipt is not None:
        if local_receipt["candidate_id"] == remote_receipt["candidate_id"]:
            pair_error = "duplicate_candidate_id"
        elif local_receipt["waterwall_version"] != remote_receipt["waterwall_version"]:
            pair_error = "core_version_mismatch"
        elif local_receipt["topology_sha256"] != remote_receipt["topology_sha256"]:
            pair_error = "topology_digest_mismatch"

    record["peers"] = [local_peer, remote_peer]
    record["pair_error"] = pair_error
    record["expires_at"] = min(
        local_receipt["expires_at"],
        remote_receipt["expires_at"] if remote_receipt is not None else local_receipt["expires_at"],
    )
    if remote_receipt is not None and pair_error is None:
        record["state"] = "prepared"
        _persist_record(state_root, canonical_deployment_id, record, create=False)
        return {
            **_public_record(record),
            "cleanup_required": False,
            "commit_performed": False,
        }

    # Persist both known capabilities encrypted before attempting either cancellation.
    record["state"] = "cleanup_pending"
    _persist_record(state_root, canonical_deployment_id, record, create=False)
    for item in record["peers"]:
        receipt = item.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("prepare_token"):
            continue
        try:
            if item["peer_type"] == "local":
                await _cancel_local_candidate(receipt)
            else:
                await _cancel_one(
                    remote_profile,
                    receipt,
                    canonical_deployment_id,
                    timeout_seconds=timeout_seconds,
                )
        except (AgentDeploymentCoordinatorError, AgentPeerConnectionError):
            item["state"] = "cleanup_required"
            item["error_code"] = "cancel_failed"
        else:
            receipt.pop("prepare_token", None)
            item["state"] = "cancelled"
            item["error_code"] = None
        record["peers"] = [local_peer, remote_peer]
        _persist_record(state_root, canonical_deployment_id, record, create=False)

    known_cleanup_pending = any(
        isinstance(item.get("receipt"), dict)
        and bool(item["receipt"].get("prepare_token"))
        for item in record["peers"]
    )
    unknown_outcome = any(
        item.get("state") == "outcome_unknown"
        for item in record["peers"]
    )
    record["state"] = (
        "cleanup_required" if known_cleanup_pending
        else "partial_outcome_unknown" if unknown_outcome
        else "cancelled_after_partial_prepare"
    )
    _persist_record(state_root, canonical_deployment_id, record, create=False)
    result = {
        **_public_record(record),
        "cleanup_required": record["state"] == "cleanup_required",
        "commit_performed": False,
    }
    if record["state"] == "partial_outcome_unknown":
        result["note"] = "The remote result is unknown; any unverified remote candidate expires automatically."
    return result


async def prepare_two_host_deployment(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    topology: dict[str, object],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    """Serialize all work for one deployment ID across Manager processes."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = await _acquire_deployment_lock_async(state_root, canonical_deployment_id)
    try:
        return await _prepare_two_host_deployment_locked(
            state_directory,
            deployment_id=canonical_deployment_id,
            topology=topology,
            local_role=local_role,
            remote_profile_id=remote_profile_id,
            timeout_seconds=timeout_seconds,
            skip_runtime_validation=skip_runtime_validation,
        )
    finally:
        _release_deployment_lock(lock_fd)




_DEPLOYMENT_ACTIONS = {
    "commit": ("waterwall.config.commit", "waterwall.config.committed"),
    "verify": ("waterwall.config.verify", "waterwall.config.verified"),
    "activate": ("waterwall.config.activate", "waterwall.config.activated"),
    "health": ("waterwall.config.health", "waterwall.config.healthy"),
    "rollback": ("waterwall.config.rollback", "waterwall.config.rolled_back"),
}


def _deployment_action_payload(
    deployment_id: str,
    receipt: dict[str, Any],
    role: str,
    action: str,
) -> dict[str, Any]:
    operation = _DEPLOYMENT_ACTIONS[action][0]
    now = int(time.time())
    return {
        "deployment_protocol_version": 1,
        "request_id": str(uuid.uuid4()),
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": operation,
        "candidate_id": receipt["candidate_id"],
        "local_role": role,
        "prepare_token": receipt["prepare_token"],
    }


def _apply_local_deployment_action(
    receipt: dict[str, Any],
    deployment_id: str,
    role: str,
    action: str,
) -> dict[str, Any]:
    from waterwall_manager.core_lifecycle import (
        activate_core_config_deployment,
        commit_prepared_core_config,
        probe_core_config_deployment_health,
        rollback_core_config_deployment,
        verify_core_config_deployment,
    )

    operations = {
        "commit": commit_prepared_core_config,
        "verify": verify_core_config_deployment,
        "activate": activate_core_config_deployment,
        "health": probe_core_config_deployment_health,
        "rollback": rollback_core_config_deployment,
    }
    try:
        result = operations[action](
            receipt["candidate_id"],
            deployment_id,
            role,
            receipt["prepare_token"],
        )
    except Exception as exc:
        # Lifecycle wrappers expose only bounded, non-secret errors. Do not retain
        # their text in the encrypted record or return it to a remote peer.
        if isinstance(exc, AgentDeploymentCoordinatorError):
            raise
        raise AgentDeploymentCoordinatorError(f"Local {action} operation failed") from None
    if not isinstance(result, dict):
        raise AgentDeploymentCoordinatorError(f"Local {action} receipt is invalid")
    return result


async def _apply_remote_deployment_action(
    profile: OutboundAgentPeerProfile,
    receipt: dict[str, Any],
    deployment_id: str,
    role: str,
    action: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    payload = _deployment_action_payload(deployment_id, receipt, role, action)
    response = await exchange_deployment_request(
        profile,
        payload,
        timeout_seconds=timeout_seconds,
    )
    expected_operation = _DEPLOYMENT_ACTIONS[action][1]
    expected_fields = {
        "deployment_protocol_version", "manager_id", "request_id", "operation",
        "deployment_id", "candidate_id", "local_role", "result",
    }
    if (
        set(response) != expected_fields
        or response.get("deployment_protocol_version") != 1
        or response.get("manager_id") != profile.remote_manager_id
        or response.get("request_id") != payload["request_id"]
        or response.get("operation") != expected_operation
        or response.get("deployment_id") != deployment_id
        or response.get("candidate_id") != receipt["candidate_id"]
        or response.get("local_role") != role
        or not isinstance(response.get("result"), dict)
    ):
        raise AgentDeploymentCoordinatorError(f"Remote {action} receipt did not match this deployment")
    return response["result"]


async def _apply_deployment_peer_action(
    state_root: Path,
    record: dict[str, Any],
    peer: dict[str, Any],
    action: str,
    *,
    timeout_seconds: float,
) -> dict[str, Any]:
    receipt = peer.get("receipt")
    if not isinstance(receipt, dict) or not isinstance(receipt.get("prepare_token"), str):
        raise AgentDeploymentCoordinatorError("Deployment peer has no live one-time capability")
    if receipt.get("deployment_id") != record.get("deployment_id"):
        raise AgentDeploymentCoordinatorError("Deployment peer receipt identity changed")
    role = peer.get("local_role")
    if role not in {"client", "server"} or receipt.get("local_role") != role:
        raise AgentDeploymentCoordinatorError("Deployment peer role binding changed")

    if peer.get("peer_type") == "local":
        if peer.get("manager_id") != record.get("local_manager_id"):
            raise AgentDeploymentCoordinatorError("Local Manager identity changed")
        return await asyncio.to_thread(
            _apply_local_deployment_action,
            receipt,
            record["deployment_id"],
            role,
            action,
        )

    if peer.get("peer_type") != "remote":
        raise AgentDeploymentCoordinatorError("Deployment peer type is invalid")
    try:
        profile = load_outbound_agent_peer_profile(
            state_root,
            peer.get("profile_id", ""),
        )
    except AgentPeerProfileError:
        raise AgentDeploymentCoordinatorError("The fixed outbound peer profile is unavailable") from None
    if (
        profile.remote_manager_id != peer.get("manager_id")
        or profile.remote_agent_id != peer.get("remote_agent_id")
        or profile.local_role != role
        or (
            peer.get("profile_binding") is not None
            and not _profile_matches_binding(profile, peer.get("profile_binding"))
        )
    ):
        raise AgentDeploymentCoordinatorError("Remote Manager identity or fixed peer destination changed")
    return await _apply_remote_deployment_action(
        profile,
        receipt,
        record["deployment_id"],
        role,
        action,
        timeout_seconds=timeout_seconds,
    )


async def _rollback_deployment_locked(
    state_root: Path,
    record: dict[str, Any],
    *,
    timeout_seconds: float,
) -> bool:
    """Compensate in reverse activation order using only each exact candidate capability."""
    complete = True
    peers = sorted(
        record.get("peers", []),
        key=lambda item: 0 if item.get("local_role") == "client" else 1,
    )
    for peer in peers:
        receipt = peer.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("prepare_token"):
            if peer.get("state") in {"outcome_unknown", "request_pending"}:
                peer["state"] = "rollback_required"
                peer["error_code"] = "candidate_outcome_unknown"
                complete = False
            continue
        peer["state"] = "rolling_back"
        _persist_record(state_root, record["deployment_id"], record, create=False)
        try:
            result = await _apply_deployment_peer_action(
                state_root,
                record,
                peer,
                "rollback",
                timeout_seconds=timeout_seconds,
            )
        except (AgentDeploymentCoordinatorError, AgentPeerConnectionError, AgentPeerProfileError):
            peer["state"] = "rollback_required"
            peer["error_code"] = "owner_bound_rollback_failed"
            complete = False
        else:
            peer["rollback_result"] = {
                "rolled_back": result.get("rolled_back") is True,
                "already_rolled_back": result.get("already_rolled_back") is True,
                "discarded_uncommitted_candidate": result.get("discarded_uncommitted_candidate") is True,
                "previous_config_restored": result.get("previous_config_restored") is True,
                "service_active": result.get("service_active") is True,
            }
            if result.get("rolled_back") is not True or result.get("service_active") is not False:
                peer["state"] = "rollback_required"
                peer["error_code"] = "rollback_receipt_invalid"
                complete = False
            else:
                peer["state"] = "rolled_back"
                peer["error_code"] = None
                receipt.pop("prepare_token", None)
        _persist_record(state_root, record["deployment_id"], record, create=False)
    record["rollback_complete"] = complete
    record["state"] = "rolled_back" if complete else "rollback_required"
    _persist_record(state_root, record["deployment_id"], record, create=False)
    return complete


async def _deploy_two_host_deployment_locked(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    topology: dict[str, object],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    """Prepare, commit, verify, activate and health-check one exact two-host tunnel."""
    state_root = _state_root(state_directory)
    prepared = await _prepare_two_host_deployment_locked(
        state_directory,
        deployment_id=deployment_id,
        topology=topology,
        local_role=local_role,
        remote_profile_id=remote_profile_id,
        timeout_seconds=timeout_seconds,
        skip_runtime_validation=skip_runtime_validation,
    )
    if prepared.get("state") != "prepared":
        return {**prepared, "commit_performed": False, "rollback_complete": False}
    record = _load_record(state_root, deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Deployment record belongs to a different local Manager")
    peers = record.get("peers")
    now = int(time.time())
    if not isinstance(peers, list) or len(peers) != 2:
        raise AgentDeploymentCoordinatorError("Deployment does not contain exactly two Manager-owned peers")
    for peer in peers:
        receipt = peer.get("receipt") if isinstance(peer, dict) else None
        if (
            peer.get("state") != "prepared"
            or not isinstance(receipt, dict)
            or not isinstance(receipt.get("prepare_token"), str)
            or receipt.get("expires_at", 0) <= now
            or receipt.get("deployment_id") != deployment_id
            or receipt.get("topology_sha256") != record.get("topology_sha256")
        ):
            raise AgentDeploymentCoordinatorError("Both Manager-owned endpoints must be prepared and unexpired")
    if {peer.get("local_role") for peer in peers} != {"client", "server"}:
        raise AgentDeploymentCoordinatorError("Deployment roles are not an exact client/server pair")

    record["commit_performed"] = False
    record["rollback_complete"] = None
    record["state"] = "committing"
    _persist_record(state_root, deployment_id, record, create=False)

    phase = "commit"
    try:
        # Commit each staged graph while both dedicated Core services are stopped.
        # The marker is written before cleanup, so an exact retry is idempotent.
        for peer in peers:
            peer["state"] = "committing"
            _persist_record(state_root, deployment_id, record, create=False)
            result = await _apply_deployment_peer_action(
                state_root, record, peer, "commit", timeout_seconds=timeout_seconds
            )
            peer["commit_result"] = {
                "committed": result.get("committed") is True,
                "already_committed": result.get("already_committed") is True,
                "config_id": result.get("config_id"),
                "config_sha256": result.get("config_sha256"),
                "nodes_sha256": result.get("nodes_sha256"),
            }
            if result.get("committed") is not True or result.get("service_active") is not False:
                raise AgentDeploymentCoordinatorError("A Manager-owned endpoint did not commit while stopped")
            peer["state"] = "committed"
            record["commit_performed"] = True
            _persist_record(state_root, deployment_id, record, create=False)

        record["state"] = "committed"
        _persist_record(state_root, deployment_id, record, create=False)

        phase = "verify"
        for peer in peers:
            peer["state"] = "verifying"
            _persist_record(state_root, deployment_id, record, create=False)
            result = await _apply_deployment_peer_action(
                state_root, record, peer, "verify", timeout_seconds=timeout_seconds
            )
            if (
                result.get("verified") is not True
                or result.get("deployment_id") != deployment_id
                or result.get("candidate_id") != peer["receipt"]["candidate_id"]
                or result.get("local_role") != peer["local_role"]
                or result.get("phase") != "committed"
                or result.get("service_active") is not False
            ):
                raise AgentDeploymentCoordinatorError("A committed endpoint failed owner/hash verification")
            peer["state"] = "verified"
            _persist_record(state_root, deployment_id, record, create=False)

        record["state"] = "verified"
        _persist_record(state_root, deployment_id, record, create=False)

        phase = "activate"
        # Open the server listener before starting the client connector.
        activation_order = sorted(peers, key=lambda item: 0 if item["local_role"] == "server" else 1)
        for peer in activation_order:
            peer["state"] = "activating"
            _persist_record(state_root, deployment_id, record, create=False)
            result = await _apply_deployment_peer_action(
                state_root, record, peer, "activate", timeout_seconds=timeout_seconds
            )
            if (
                result.get("activated") is not True
                or result.get("deployment_id") != deployment_id
                or result.get("candidate_id") != peer["receipt"]["candidate_id"]
                or result.get("local_role") != peer["local_role"]
                or result.get("service_active") is not True
            ):
                raise AgentDeploymentCoordinatorError("A Manager-owned endpoint failed activation")
            peer["state"] = "active"
            _persist_record(state_root, deployment_id, record, create=False)

        phase = "health"
        for peer in activation_order:
            peer["state"] = "checking_health"
            _persist_record(state_root, deployment_id, record, create=False)
            result = await _apply_deployment_peer_action(
                state_root, record, peer, "health", timeout_seconds=timeout_seconds
            )
            if (
                result.get("healthy") is not True
                or result.get("deployment_id") != deployment_id
                or result.get("candidate_id") != peer["receipt"]["candidate_id"]
                or result.get("local_role") != peer["local_role"]
            ):
                raise AgentDeploymentCoordinatorError("An activated endpoint failed its TCP health checks")
            peer["health"] = result.get("checks")
            peer["state"] = "healthy"
            _persist_record(state_root, deployment_id, record, create=False)

        for peer in peers:
            receipt = peer.get("receipt")
            if isinstance(receipt, dict):
                receipt.pop("prepare_token", None)
        record["state"] = "active"
        record["rollback_complete"] = False
        _persist_record(state_root, deployment_id, record, create=False)
        return _public_record(record)
    except Exception:  # noqa: BLE001 - every post-Commit failure must trigger compensation
        # Any unexpected failure after Commit begins is also a reason to compensate;
        # never leave the first activated endpoint running just because an error
        # escaped a narrower network/lifecycle exception type.
        record["failure_phase"] = phase
        record["failure_code"] = f"{phase}_failed"
        record["state"] = "rollback_in_progress"
        _persist_record(state_root, deployment_id, record, create=False)
        await _rollback_deployment_locked(
            state_root,
            record,
            timeout_seconds=timeout_seconds,
        )
        return _public_record(record)


async def deploy_two_host_deployment(
    state_directory: str | os.PathLike[str],
    *,
    deployment_id: str,
    topology: dict[str, object],
    local_role: str,
    remote_profile_id: str,
    timeout_seconds: float = 20.0,
    skip_runtime_validation: bool = False,
) -> dict[str, Any]:
    """Serialize a full two-host deployment and its compensating rollback."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = await _acquire_deployment_lock_async(state_root, canonical_deployment_id)
    try:
        return await _deploy_two_host_deployment_locked(
            state_directory,
            deployment_id=canonical_deployment_id,
            topology=topology,
            local_role=local_role,
            remote_profile_id=remote_profile_id,
            timeout_seconds=timeout_seconds,
            skip_runtime_validation=skip_runtime_validation,
        )
    finally:
        _release_deployment_lock(lock_fd)



async def rollback_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Retry a previously incomplete automatic rollback for one deployment only."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = await _acquire_deployment_lock_async(state_root, canonical_deployment_id)
    try:
        record = _load_record(state_root, canonical_deployment_id)
        if _local_manager_id(state_root) != record.get("local_manager_id"):
            raise AgentDeploymentCoordinatorError("Deployment record belongs to a different local Manager")
        if record.get("state") == "rolled_back":
            return _public_record(record)
        if record.get("state") != "rollback_required":
            raise AgentDeploymentCoordinatorError("Only an incomplete automatic rollback can be retried")
        record["state"] = "rollback_in_progress"
        _persist_record(state_root, canonical_deployment_id, record, create=False)
        await _rollback_deployment_locked(
            state_root,
            record,
            timeout_seconds=timeout_seconds,
        )
        return _public_record(record)
    finally:
        _release_deployment_lock(lock_fd)


async def _cancel_two_host_deployment_locked(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Cancel the local and remote candidates recorded for exactly one deployment."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not _MIN_TIMEOUT_SECONDS <= timeout_seconds <= _MAX_TIMEOUT_SECONDS
    ):
        raise AgentDeploymentCoordinatorError("Peer timeout is outside the permitted range")
    record = _load_record(state_root, canonical_deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Deployment record belongs to a different local Manager")
    if record.get("state") in {
        "prepare_failed",
        "cancelled",
        "cancelled_after_partial_prepare",
        "expired",
    }:
        return {**_public_record(record), "cleanup_required": False}
    now = int(time.time())
    if record.get("state") in {"preparing", "remote_preparing"}:
        if now - record.get("created_at", now) <= 180:
            raise AgentDeploymentCoordinatorError("Deployment preparation is still in progress")
        for pending_peer in record.get("peers", []):
            if pending_peer.get("state") == "request_pending":
                pending_peer["state"] = "outcome_unknown"
                pending_peer["error_code"] = "coordinator_interrupted"
        record["state"] = "partial_outcome_unknown"
        _persist_record(state_root, canonical_deployment_id, record, create=False)
    for item in record.get("peers", []):
        if item.get("state") == "request_pending":
            item["state"] = "outcome_unknown"
            item["error_code"] = "coordinator_interrupted"
        if (
            item.get("state") == "outcome_unknown"
            and isinstance(item.get("outcome_expires_at"), int)
            and item["outcome_expires_at"] <= now
        ):
            item["state"] = "expired"
            item["error_code"] = "candidate_ttl_elapsed"
        receipt = item.get("receipt")
        if not isinstance(receipt, dict) or not receipt.get("prepare_token"):
            continue
        if receipt.get("expires_at", 0) <= now:
            receipt.pop("prepare_token", None)
            item["state"] = "expired"
            item["error_code"] = "candidate_expired"
            continue

        try:
            if item.get("peer_type") == "local":
                if item.get("manager_id") != record.get("local_manager_id"):
                    raise AgentDeploymentCoordinatorError("Local Manager identity changed")
                await _cancel_local_candidate(receipt)
            elif item.get("peer_type") == "remote":
                profile = load_outbound_agent_peer_profile(
                    state_root,
                    item.get("profile_id", ""),
                )
                if (
                    profile.remote_manager_id != item.get("manager_id")
                    or profile.remote_agent_id != item.get("remote_agent_id")
                    or profile.local_role != item.get("local_role")
                    or (
                        item.get("profile_binding") is not None
                        and not _profile_matches_binding(profile, item.get("profile_binding"))
                    )
                ):
                    raise AgentDeploymentCoordinatorError("Remote peer profile identity or endpoint changed")
                await _cancel_one(
                    profile,
                    receipt,
                    canonical_deployment_id,
                    timeout_seconds=timeout_seconds,
                )
            else:
                raise AgentDeploymentCoordinatorError("Deployment peer type is invalid")
        except (AgentDeploymentCoordinatorError, AgentPeerProfileError, AgentPeerConnectionError):
            item["state"] = "cleanup_required"
            item["error_code"] = "cancel_failed"
            continue
        receipt.pop("prepare_token", None)
        item["state"] = "cancelled"
        item["error_code"] = None
        _persist_record(state_root, canonical_deployment_id, record, create=False)

    remaining = any(
        isinstance(item.get("receipt"), dict)
        and bool(item["receipt"].get("prepare_token"))
        for item in record.get("peers", [])
    )
    unknown_outcome = any(
        item.get("state") == "outcome_unknown"
        for item in record.get("peers", [])
    )
    expired_outcome = any(
        item.get("state") == "expired"
        for item in record.get("peers", [])
    )
    record["state"] = (
        "cleanup_required" if remaining
        else "partial_outcome_unknown" if unknown_outcome
        else "expired" if expired_outcome
        else "cancelled"
    )
    _persist_record(state_root, canonical_deployment_id, record, create=False)
    return {
        **_public_record(record),
        "cleanup_required": remaining,
        "commit_performed": False,
    }


async def cancel_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    *,
    timeout_seconds: float = 20.0,
) -> dict[str, Any]:
    """Serialize candidate cancellation with prepare and other cancellation attempts."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = await _acquire_deployment_lock_async(state_root, canonical_deployment_id)
    try:
        return await _cancel_two_host_deployment_locked(
            state_directory,
            canonical_deployment_id,
            timeout_seconds=timeout_seconds,
        )
    finally:
        _release_deployment_lock(lock_fd)


def rebind_two_host_deployment_profile(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
    replacement_profile_id: str,
) -> dict[str, Any]:
    """Bind a pending remote cleanup token to a renewed profile for the same peer.

    Only the remote TLS trust bundle and certificate validity interval may
    change. Manager/Agent identity, enrolled Ed25519 public key, Core role,
    fixed host/port and TLS hostname remain pinned to the original deployment.
    """
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = _acquire_deployment_lock(state_root, canonical_deployment_id)
    try:
        record = _load_record(state_root, canonical_deployment_id)
        if _local_manager_id(state_root) != record.get("local_manager_id"):
            raise AgentDeploymentCoordinatorError("Deployment record belongs to a different local Manager")
        remote_peers = [
            item for item in record.get("peers", [])
            if isinstance(item, dict) and item.get("peer_type") == "remote"
        ]
        if len(remote_peers) != 1:
            raise AgentDeploymentCoordinatorError("Deployment does not contain exactly one remote peer")
        remote_peer = remote_peers[0]
        receipt = remote_peer.get("receipt")
        now = int(time.time())
        if (
            remote_peer.get("state") not in {"prepared", "cleanup_required"}
            or not isinstance(receipt, dict)
            or not isinstance(receipt.get("prepare_token"), str)
            or not receipt.get("prepare_token")
            or isinstance(receipt.get("expires_at"), bool)
            or not isinstance(receipt.get("expires_at"), int)
            or receipt["expires_at"] <= now
        ):
            raise AgentDeploymentCoordinatorError(
                "A live, known remote candidate token is required for profile recovery"
            )
        binding = remote_peer.get("profile_binding")
        if not isinstance(binding, dict) or set(binding) != {
            "remote_manager_id",
            "remote_agent_id",
            "local_role",
            "host",
            "port",
            "server_hostname",
            "client_certificate_sha256",
        }:
            raise AgentDeploymentCoordinatorError(
                "This deployment has no complete immutable peer binding; recovery is unavailable"
            )
        try:
            replacement = load_outbound_agent_peer_profile(state_root, replacement_profile_id)
        except AgentPeerProfileError:
            raise AgentDeploymentCoordinatorError("Replacement outbound peer profile is unavailable") from None
        if replacement.profile_id == remote_peer.get("profile_id"):
            raise AgentDeploymentCoordinatorError("A different replacement profile ID is required")
        if not _profile_matches_binding(replacement, binding):
            raise AgentDeploymentCoordinatorError(
                "Replacement profile must preserve the exact Manager, Agent key, role and endpoint"
            )

        history = record.get("profile_rebindings", [])
        if not isinstance(history, list) or any(
            not isinstance(item, dict)
            or set(item) != {"from_profile_id", "to_profile_id", "at"}
            or not isinstance(item.get("from_profile_id"), str)
            or not isinstance(item.get("to_profile_id"), str)
            or isinstance(item.get("at"), bool)
            or not isinstance(item.get("at"), int)
            for item in history
        ):
            raise AgentDeploymentCoordinatorError("Deployment profile recovery history is invalid")
        history.append({
            "from_profile_id": remote_peer["profile_id"],
            "to_profile_id": replacement.profile_id,
            "at": now,
        })
        record["profile_rebindings"] = history[-8:]
        remote_peer["profile_id"] = replacement.profile_id
        _persist_record(state_root, canonical_deployment_id, record, create=False)
        return _public_record(record)
    finally:
        _release_deployment_lock(lock_fd)


def _get_two_host_deployment_locked(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
) -> dict[str, Any]:
    """Return non-secret status for one coordinator record."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    record = _load_record(state_root, canonical_deployment_id)
    if _local_manager_id(state_root) != record.get("local_manager_id"):
        raise AgentDeploymentCoordinatorError("Deployment record belongs to a different local Manager")
    now = int(time.time())
    changed = False
    if record.get("state") in {"preparing", "remote_preparing"} and now - record.get("created_at", now) > 180:
        for item in record.get("peers", []):
            if item.get("state") == "request_pending":
                item["state"] = "outcome_unknown"
                item["error_code"] = "coordinator_interrupted"
        record["state"] = "partial_outcome_unknown"
        changed = True
    for item in record.get("peers", []):
        if (
            item.get("state") == "outcome_unknown"
            and isinstance(item.get("outcome_expires_at"), int)
            and item["outcome_expires_at"] <= now
        ):
            item["state"] = "expired"
            item["error_code"] = "candidate_ttl_elapsed"
            changed = True
        receipt = item.get("receipt")
        if (
            isinstance(receipt, dict)
            and receipt.get("prepare_token")
            and receipt.get("expires_at", 0) <= now
        ):
            receipt.pop("prepare_token", None)
            item["state"] = "expired"
            item["error_code"] = "candidate_expired"
            changed = True
    if changed:
        has_live_tokens = any(
            isinstance(item.get("receipt"), dict)
            and bool(item["receipt"].get("prepare_token"))
            for item in record.get("peers", [])
        )
        unknown_outcome = any(
            item.get("state") == "outcome_unknown"
            for item in record.get("peers", [])
        )
        expired_outcome = any(
            item.get("state") == "expired"
            for item in record.get("peers", [])
        )
        record["state"] = (
            "expiry_cleanup_required" if has_live_tokens
            else "partial_outcome_unknown" if unknown_outcome
            else "expired" if expired_outcome
            else record.get("state")
        )
        _persist_record(state_root, canonical_deployment_id, record, create=False)
    return _public_record(record)


def get_two_host_deployment(
    state_directory: str | os.PathLike[str],
    deployment_id: str,
) -> dict[str, Any]:
    """Read or expire one record under the same lock used by prepare and cancel."""
    state_root = _state_root(state_directory)
    try:
        canonical_deployment_id = str(uuid.UUID(deployment_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical UUID") from None
    if canonical_deployment_id != deployment_id:
        raise AgentDeploymentCoordinatorError("deployment_id must be a canonical lowercase UUID")
    lock_fd = _acquire_deployment_lock(state_root, canonical_deployment_id)
    try:
        return _get_two_host_deployment_locked(state_directory, canonical_deployment_id)
    finally:
        _release_deployment_lock(lock_fd)
