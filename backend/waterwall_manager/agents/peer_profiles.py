"""Locally provisioned, fixed-destination mTLS profiles for outbound Manager peers.

Profiles are created by a local CLI from already-issued credentials. Panel
requests can select profile IDs, but can never supply hosts, URLs, paths or PEM
material. Private keys remain in the Manager-owned state directory.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID

_MAX_CERTIFICATE_BYTES = 64 * 1024
_MAX_PRIVATE_KEY_BYTES = 64 * 1024
_MAX_CA_BYTES = 64 * 1024
_MAX_PEER_PROFILES = 32
_ROOT_NAME = "agent-outbound-peers"
_CERT_NAME = "agent-cert.pem"
_KEY_NAME = "agent-key.pem"
_CA_NAME = "server-ca.pem"
_MANIFEST_NAME = "profile.json"
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PROFILE_FIELDS = {
    "schema_version",
    "profile_id",
    "remote_manager_id",
    "remote_agent_id",
    "local_role",
    "host",
    "port",
    "server_hostname",
    "trust_mode",
    "client_certificate_sha256",
    "client_certificate_pem_sha256",
    "client_certificate_not_after",
    "server_ca_sha256",
}


class AgentPeerProfileError(ValueError):
    """Raised when an outbound Manager peer profile is invalid or unsafe."""


@dataclass(frozen=True)
class OutboundAgentPeerProfile:
    """Validated, fixed-destination peer connection and local client identity."""

    profile_id: str
    remote_manager_id: str
    remote_agent_id: str
    local_role: str
    host: str
    port: int
    server_hostname: str
    trust_mode: str
    server_ca_sha256: str | None
    client_certificate_sha256: str
    client_certificate_not_after: int
    directory: Path

    @property
    def certificate_path(self) -> Path:
        return self.directory / _CERT_NAME

    @property
    def private_key_path(self) -> Path:
        return self.directory / _KEY_NAME

    @property
    def server_ca_path(self) -> Path | None:
        if self.trust_mode == "system":
            return None
        return self.directory / _CA_NAME


def _canonical_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise AgentPeerProfileError(f"{field} must be a canonical UUID")
    try:
        canonical = str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError):
        raise AgentPeerProfileError(f"{field} must be a canonical UUID") from None
    if canonical != value:
        raise AgentPeerProfileError(f"{field} must be a canonical lowercase UUID")
    return canonical


def _normalize_host(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 253
        or any(char in value for char in "/\\@?#[]%")
    ):
        raise AgentPeerProfileError(f"{field} is invalid")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        pass
    try:
        normalized = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise AgentPeerProfileError(f"{field} is invalid") from None
    if not normalized or len(normalized) > 253:
        raise AgentPeerProfileError(f"{field} is invalid")
    if any(not _DNS_LABEL.fullmatch(label) for label in normalized.split(".")):
        raise AgentPeerProfileError(f"{field} is invalid")
    return normalized


def _private_directory(path_value: str | os.PathLike[str]) -> Path:
    path = Path(path_value)
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        raise AgentPeerProfileError("Manager state directory is unavailable") from None
    if (
        not path.is_absolute()
        or resolved != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise AgentPeerProfileError("Manager state directory must be private and service-owned")
    return path


def _ensure_profiles_root(state_directory: Path) -> Path:
    root = state_directory / _ROOT_NAME
    try:
        os.mkdir(root, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile storage is unavailable") from None
    try:
        resolved = root.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        raise AgentPeerProfileError("Outbound peer profile storage is unavailable") from None
    if (
        resolved != root
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise AgentPeerProfileError("Outbound peer profile storage has unsafe permissions")
    return root


def _read_source_file(
    path_value: str | os.PathLike[str],
    *,
    max_bytes: int,
) -> bytes:
    path = Path(path_value)
    if not path.is_absolute():
        raise AgentPeerProfileError("Credential source paths must be absolute")
    try:
        if path.resolve(strict=True) != path:
            raise AgentPeerProfileError("Credential source paths must not traverse symlinks")
        parent = path.parent.stat()
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077
        ):
            raise AgentPeerProfileError("Credential source directory must be private and service-owned")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentPeerProfileError:
        raise
    except (OSError, RuntimeError):
        raise AgentPeerProfileError("Credential source file is unavailable") from None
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
            raise AgentPeerProfileError("Credential source file must be owner-only mode 0600")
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
            raise AgentPeerProfileError("Credential source file has an invalid size")
        return data
    finally:
        os.close(descriptor)


def _write_new_private_file(path: Path, data: bytes) -> None:
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile file already exists or cannot be created") from None
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise AgentPeerProfileError("New outbound peer profile file has unsafe metadata")
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, AgentPeerProfileError):
        os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise AgentPeerProfileError("Outbound peer profile could not be stored safely") from None
    else:
        os.close(descriptor)


def _read_profile_file(path: Path, *, max_bytes: int) -> bytes:
    try:
        if path.resolve(strict=True) != path:
            raise AgentPeerProfileError("Outbound peer profile files must not be symlinks")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentPeerProfileError:
        raise
    except (OSError, RuntimeError):
        raise AgentPeerProfileError("Outbound peer profile file is unavailable") from None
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
            raise AgentPeerProfileError("Outbound peer profile file has unsafe metadata")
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
            raise AgentPeerProfileError("Outbound peer profile file has an invalid size")
        return data
    finally:
        os.close(descriptor)


def _validate_client_credentials(
    certificate_pem: bytes,
    private_key_pem: bytes,
    *,
    remote_agent_id: str,
    now_epoch: int | None = None,
) -> tuple[str, int]:
    if (
        not isinstance(certificate_pem, bytes)
        or not certificate_pem
        or len(certificate_pem) > _MAX_CERTIFICATE_BYTES
        or not isinstance(private_key_pem, bytes)
        or not private_key_pem
        or len(private_key_pem) > _MAX_PRIVATE_KEY_BYTES
    ):
        raise AgentPeerProfileError("Outbound Agent client credentials are invalid")
    now_value = int(datetime.now(UTC).timestamp()) if now_epoch is None else now_epoch
    if isinstance(now_value, bool) or not isinstance(now_value, int) or now_value < 0:
        raise AgentPeerProfileError("Outbound Agent certificate clock is invalid")
    try:
        now = datetime.fromtimestamp(now_value, UTC)
        certificate = x509.load_pem_x509_certificate(certificate_pem)
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        public_key = certificate.public_key()
    except (OverflowError, OSError, TypeError, ValueError, UnsupportedAlgorithm):
        raise AgentPeerProfileError("Outbound Agent client credentials are invalid") from None
    if not isinstance(private_key, Ed25519PrivateKey) or not isinstance(public_key, Ed25519PublicKey):
        raise AgentPeerProfileError("Outbound Agent identity must use its enrolled Ed25519 key")
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        extended_usage = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        alternative_names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise AgentPeerProfileError("Outbound Agent certificate extensions are incomplete") from None
    expected_uri = f"urn:waterwall-manager:agent:{remote_agent_id}"
    actual_uris = alternative_names.get_values_for_type(x509.UniformResourceIdentifier)
    cert_public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if (
        constraints.ca
        or not usage.digital_signature
        or usage.key_cert_sign
        or ExtendedKeyUsageOID.CLIENT_AUTH not in extended_usage
        or actual_uris != [expected_uri]
        or cert_public_raw != key_public_raw
        or not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc
    ):
        raise AgentPeerProfileError("Outbound Agent certificate is not valid for this peer identity")
    return (
        "sha256:" + hashlib.sha256(cert_public_raw).hexdigest(),
        int(certificate.not_valid_after_utc.timestamp()),
    )


def _validate_server_ca(ca_pem: bytes) -> None:
    if not isinstance(ca_pem, bytes) or not ca_pem or len(ca_pem) > _MAX_CA_BYTES:
        raise AgentPeerProfileError("Remote Manager server CA certificate is invalid")
    try:
        certificate = x509.load_pem_x509_certificate(ca_pem)
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except (TypeError, ValueError, UnsupportedAlgorithm, x509.ExtensionNotFound):
        raise AgentPeerProfileError("Remote Manager server CA certificate is invalid") from None
    if not constraints.ca or not usage.key_cert_sign:
        raise AgentPeerProfileError("Remote Manager server trust certificate is not a CA")


def configure_outbound_agent_peer_profile(
    state_directory: str | os.PathLike[str],
    *,
    remote_manager_id: str,
    remote_agent_id: str,
    local_role: str,
    host: str,
    port: int,
    server_hostname: str,
    client_certificate_pem: bytes,
    client_private_key_pem: bytes,
    server_ca_pem: bytes | None = None,
    profile_id: str | None = None,
    now_epoch: int | None = None,
) -> OutboundAgentPeerProfile:
    """Install one fixed remote peer profile from already-enrolled client credentials.

    The remote Agent ID must be the URI identity in the issued client
    certificate. This function never enrolls a peer, sends credentials, opens
    a network connection, or overwrites an existing profile.
    """
    state_path = _private_directory(state_directory)
    remote_manager = _canonical_uuid(remote_manager_id, "remote_manager_id")
    remote_agent = _canonical_uuid(remote_agent_id, "remote_agent_id")
    if not isinstance(local_role, str) or local_role not in {"client", "server"}:
        raise AgentPeerProfileError("local_role must be client or server")
    normalized_host = _normalize_host(host, "host")
    normalized_server_name = _normalize_host(server_hostname, "server_hostname")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise AgentPeerProfileError("Peer port must be between 1 and 65535")
    selected_profile_id = str(uuid.uuid4()) if profile_id is None else _canonical_uuid(profile_id, "profile_id")
    cert_fingerprint, cert_expiry = _validate_client_credentials(
        client_certificate_pem,
        client_private_key_pem,
        remote_agent_id=remote_agent,
        now_epoch=now_epoch,
    )
    trust_mode = "system"
    server_ca_sha256 = None
    if server_ca_pem is not None:
        _validate_server_ca(server_ca_pem)
        trust_mode = "private_ca"
        server_ca_sha256 = hashlib.sha256(server_ca_pem).hexdigest()

    root = _ensure_profiles_root(state_path)
    try:
        existing_profiles = tuple(root.iterdir())
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile inventory is unavailable") from None
    if len(existing_profiles) >= _MAX_PEER_PROFILES:
        raise AgentPeerProfileError("Outbound peer profile limit has been reached")
    for entry in existing_profiles:
        try:
            entry_info = entry.stat(follow_symlinks=False)
            resolved_entry = entry.resolve(strict=True)
        except (OSError, RuntimeError):
            raise AgentPeerProfileError("Outbound peer profile inventory is invalid") from None
        if (
            not stat.S_ISDIR(entry_info.st_mode)
            or entry_info.st_uid != os.geteuid()
            or stat.S_IMODE(entry_info.st_mode) != 0o700
            or resolved_entry != entry
        ):
            raise AgentPeerProfileError("Outbound peer profile inventory has unsafe entries")
        _canonical_uuid(entry.name, "profile_id")

    profile_directory = root / selected_profile_id
    try:
        os.mkdir(profile_directory, 0o700)
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile already exists or cannot be created") from None

    created: list[Path] = []
    try:
        directory_fd = os.open(
            profile_directory,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            directory_info = os.fstat(directory_fd)
            if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != os.geteuid():
                raise AgentPeerProfileError("New outbound peer profile directory has unsafe metadata")
            os.fchmod(directory_fd, 0o700)
        finally:
            os.close(directory_fd)
        _write_new_private_file(profile_directory / _CERT_NAME, client_certificate_pem)
        created.append(profile_directory / _CERT_NAME)
        _write_new_private_file(profile_directory / _KEY_NAME, client_private_key_pem)
        created.append(profile_directory / _KEY_NAME)
        if server_ca_pem is not None:
            _write_new_private_file(profile_directory / _CA_NAME, server_ca_pem)
            created.append(profile_directory / _CA_NAME)
        metadata = {
            "schema_version": 1,
            "profile_id": selected_profile_id,
            "remote_manager_id": remote_manager,
            "remote_agent_id": remote_agent,
            "local_role": local_role,
            "host": normalized_host,
            "port": port,
            "server_hostname": normalized_server_name,
            "trust_mode": trust_mode,
            "client_certificate_sha256": cert_fingerprint,
            "client_certificate_pem_sha256": hashlib.sha256(client_certificate_pem).hexdigest(),
            "client_certificate_not_after": cert_expiry,
            "server_ca_sha256": server_ca_sha256,
        }
        encoded = (json.dumps(metadata, sort_keys=True, separators=(",", ":")) + "\n").encode()
        _write_new_private_file(profile_directory / _MANIFEST_NAME, encoded)
        created.append(profile_directory / _MANIFEST_NAME)
        directory_fd = os.open(profile_directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except (OSError, AgentPeerProfileError):
        for path in created:
            try:
                path.unlink()
            except OSError:
                pass
        try:
            profile_directory.rmdir()
        except OSError:
            pass
        raise AgentPeerProfileError("Outbound peer profile could not be installed atomically") from None

    return load_outbound_agent_peer_profile(state_path, selected_profile_id)


def _decode_manifest(raw: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (RecursionError, ValueError):
        raise AgentPeerProfileError("Outbound peer profile manifest is invalid") from None
    if not isinstance(value, dict) or set(value) != _PROFILE_FIELDS:
        raise AgentPeerProfileError("Outbound peer profile manifest has unexpected fields")
    return value


def load_outbound_agent_peer_profile(
    state_directory: str | os.PathLike[str],
    profile_id: str,
    *,
    now_epoch: int | None = None,
) -> OutboundAgentPeerProfile:
    """Load one profile only if its directory inventory and all credential bindings match."""
    state_path = _private_directory(state_directory)
    selected_id = _canonical_uuid(profile_id, "profile_id")
    root = state_path / _ROOT_NAME
    profile_directory = root / selected_id
    try:
        root_info = root.stat(follow_symlinks=False)
        directory_info = profile_directory.stat(follow_symlinks=False)
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile was not found") from None
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or root_info.st_uid != os.geteuid()
        or stat.S_IMODE(root_info.st_mode) != 0o700
        or not stat.S_ISDIR(directory_info.st_mode)
        or directory_info.st_uid != os.geteuid()
        or stat.S_IMODE(directory_info.st_mode) != 0o700
        or profile_directory.resolve(strict=True) != profile_directory
    ):
        raise AgentPeerProfileError("Outbound peer profile directory has unsafe metadata")

    try:
        manifest_raw = _read_profile_file(profile_directory / _MANIFEST_NAME, max_bytes=16 * 1024)
        certificate_pem = _read_profile_file(profile_directory / _CERT_NAME, max_bytes=_MAX_CERTIFICATE_BYTES)
        private_key_pem = _read_profile_file(profile_directory / _KEY_NAME, max_bytes=_MAX_PRIVATE_KEY_BYTES)
        metadata = _decode_manifest(manifest_raw)
    except (OSError, RuntimeError):
        raise AgentPeerProfileError("Outbound peer profile is unavailable") from None

    try:
        trust_mode = metadata["trust_mode"]
        expected_names = {_MANIFEST_NAME, _CERT_NAME, _KEY_NAME}
        server_ca_pem = None
        if trust_mode == "private_ca":
            expected_names.add(_CA_NAME)
            server_ca_pem = _read_profile_file(profile_directory / _CA_NAME, max_bytes=_MAX_CA_BYTES)
            _validate_server_ca(server_ca_pem)
            actual_ca_digest = hashlib.sha256(server_ca_pem).hexdigest()
            if metadata["server_ca_sha256"] != actual_ca_digest:
                raise AgentPeerProfileError("Outbound peer profile CA fingerprint is inconsistent")
        elif trust_mode == "system":
            if metadata["server_ca_sha256"] is not None:
                raise AgentPeerProfileError("System-trust profile must not include a private CA fingerprint")
        else:
            raise AgentPeerProfileError("Outbound peer profile trust mode is invalid")
        if {entry.name for entry in profile_directory.iterdir()} != expected_names:
            raise AgentPeerProfileError("Outbound peer profile directory inventory is invalid")

        if (
            type(metadata["schema_version"]) is not int
            or metadata["schema_version"] != 1
            or metadata["profile_id"] != selected_id
        ):
            raise AgentPeerProfileError("Outbound peer profile identity is invalid")
        remote_manager = _canonical_uuid(metadata["remote_manager_id"], "remote_manager_id")
        remote_agent = _canonical_uuid(metadata["remote_agent_id"], "remote_agent_id")
        local_role = metadata["local_role"]
        if local_role not in {"client", "server"}:
            raise AgentPeerProfileError("Outbound peer profile role is invalid")
        host = _normalize_host(metadata["host"], "host")
        server_name = _normalize_host(metadata["server_hostname"], "server_hostname")
        if host != metadata["host"] or server_name != metadata["server_hostname"]:
            raise AgentPeerProfileError("Outbound peer profile endpoint metadata is not canonical")
        port = metadata["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise AgentPeerProfileError("Outbound peer profile port is invalid")
        fingerprint, expiry = _validate_client_credentials(
            certificate_pem,
            private_key_pem,
            remote_agent_id=remote_agent,
            now_epoch=now_epoch,
        )
        if (
            not isinstance(metadata["client_certificate_sha256"], str)
            or fingerprint != metadata["client_certificate_sha256"]
            or not isinstance(metadata["client_certificate_pem_sha256"], str)
            or hashlib.sha256(certificate_pem).hexdigest() != metadata["client_certificate_pem_sha256"]
            or isinstance(metadata["client_certificate_not_after"], bool)
            or not isinstance(metadata["client_certificate_not_after"], int)
            or expiry != metadata["client_certificate_not_after"]
        ):
            raise AgentPeerProfileError("Outbound peer profile certificate metadata is inconsistent")
    except (KeyError, TypeError):
        raise AgentPeerProfileError("Outbound peer profile metadata is invalid") from None

    return OutboundAgentPeerProfile(
        profile_id=selected_id,
        remote_manager_id=remote_manager,
        remote_agent_id=remote_agent,
        local_role=local_role,
        host=host,
        port=port,
        server_hostname=server_name,
        trust_mode=trust_mode,
        server_ca_sha256=metadata["server_ca_sha256"],
        client_certificate_sha256=fingerprint,
        client_certificate_not_after=expiry,
        directory=profile_directory,
    )


def list_outbound_agent_peer_profiles(
    state_directory: str | os.PathLike[str],
) -> tuple[OutboundAgentPeerProfile, ...]:
    """List only exact, locally provisioned peer profile directories."""
    state_path = _private_directory(state_directory)
    root = _ensure_profiles_root(state_path)
    try:
        entries = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError:
        raise AgentPeerProfileError("Outbound peer profile inventory is unavailable") from None
    if len(entries) > _MAX_PEER_PROFILES:
        raise AgentPeerProfileError("Outbound peer profile inventory exceeds its limit")
    profiles: list[OutboundAgentPeerProfile] = []
    for entry in entries:
        profiles.append(load_outbound_agent_peer_profile(state_path, entry.name))
    return tuple(profiles)


def public_outbound_agent_peer_profile(profile: OutboundAgentPeerProfile) -> dict[str, object]:
    """Return safe connection metadata; never expose keys, certificates, or PEM paths."""
    return {
        "profile_id": profile.profile_id,
        "remote_manager_id": profile.remote_manager_id,
        "remote_agent_id": profile.remote_agent_id,
        "remote_role": profile.local_role,
        "host": profile.host,
        "port": profile.port,
        "server_hostname": profile.server_hostname,
        "trust_mode": profile.trust_mode,
        "server_ca_sha256": profile.server_ca_sha256,
        "client_certificate_sha256": profile.client_certificate_sha256,
        "client_certificate_not_after": profile.client_certificate_not_after,
    }
