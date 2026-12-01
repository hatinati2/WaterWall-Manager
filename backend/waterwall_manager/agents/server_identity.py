"""Provision and persist the WaterWall Manager's TLS server identity.

The server key is generated locally and never returned. Provisioning requires
explicit DNS/IP Subject Alternative Names; this module does not guess network
addresses, configure a listener, or distribute the CA trust anchor.
"""
from __future__ import annotations

import fcntl
import ipaddress
import os
import re
import secrets
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    _load_or_create_manager_ca_material,
    _private_directory,
)

DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS = 90 * 24 * 60 * 60
MIN_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS = 60 * 60
MAX_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS = 90 * 24 * 60 * 60
_MAX_CERTIFICATE_BYTES = 64 * 1024
_MAX_SAN_ENTRIES = 32
_IDENTITY_DIRECTORY_NAME = "manager-server-identity"
_CERTIFICATE_FILE_NAME = "server-cert.pem"
_PRIVATE_KEY_FILE_NAME = "server-key.pem"
_LOCK_FILE_NAME = ".manager-server-identity.lock"
_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class ManagerServerIdentityError(ValueError):
    """Raised when Manager server identity provisioning is invalid or unsafe."""


@dataclass(frozen=True)
class ManagerServerIdentity:
    """Public metadata and certificate only; the private key is never returned."""

    certificate_pem: bytes
    certificate_fingerprint: str
    serial_number: int
    not_before_epoch: int
    not_after_epoch: int
    dns_names: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    certificate_path: str
    private_key_path: str


def _clock(now_epoch: int | None) -> datetime:
    value = int(datetime.now(UTC).timestamp()) if now_epoch is None else now_epoch
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ManagerServerIdentityError("Manager server certificate clock value is invalid")
    try:
        return datetime.fromtimestamp(value, UTC)
    except (OverflowError, OSError, ValueError):
        raise ManagerServerIdentityError(
            "Manager server certificate clock value is invalid"
        ) from None


def _normalize_names(
    dns_names: Sequence[str],
    ip_addresses: Sequence[str],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if isinstance(dns_names, (str, bytes)) or isinstance(ip_addresses, (str, bytes)):
        raise ManagerServerIdentityError("DNS names and IP addresses must be separate lists")
    try:
        raw_dns = tuple(dns_names)
        raw_ips = tuple(ip_addresses)
    except TypeError:
        raise ManagerServerIdentityError("DNS names and IP addresses must be iterable") from None

    if not raw_dns and not raw_ips:
        raise ManagerServerIdentityError("At least one explicit DNS name or IP address is required")
    if len(raw_dns) + len(raw_ips) > _MAX_SAN_ENTRIES:
        raise ManagerServerIdentityError("Too many Manager server certificate names")

    normalized_dns: set[str] = set()
    for value in raw_dns:
        if not isinstance(value, str) or not value or value != value.strip():
            raise ManagerServerIdentityError("Manager DNS name is invalid")
        if "*" in value or "%" in value or "/" in value:
            raise ManagerServerIdentityError("Wildcard and scoped Manager DNS names are not allowed")
        try:
            name = value.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ManagerServerIdentityError("Manager DNS name is invalid") from None
        if not name or len(name) > 253:
            raise ManagerServerIdentityError("Manager DNS name is invalid")
        labels = name.split(".")
        if any(not _DNS_LABEL.fullmatch(label) for label in labels):
            raise ManagerServerIdentityError("Manager DNS name is invalid")
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            raise ManagerServerIdentityError("IP literals must be supplied as IP addresses")
        normalized_dns.add(name)

    normalized_ips: set[str] = set()
    for value in raw_ips:
        if not isinstance(value, str) or not value or value != value.strip() or "%" in value:
            raise ManagerServerIdentityError("Manager IP address is invalid")
        try:
            normalized_ips.add(ipaddress.ip_address(value).compressed)
        except ValueError:
            raise ManagerServerIdentityError("Manager IP address is invalid") from None

    if len(normalized_dns) + len(normalized_ips) > _MAX_SAN_ENTRIES:
        raise ManagerServerIdentityError("Too many unique Manager server certificate names")
    return tuple(sorted(normalized_dns)), tuple(sorted(normalized_ips))


def _open_lock(state_directory: Path) -> int:
    path = state_directory / _LOCK_FILE_NAME
    try:
        descriptor = os.open(
            path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ManagerServerIdentityError("Manager server identity lock is unavailable") from None
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o600 != 0o600
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(descriptor)
        raise ManagerServerIdentityError("Manager server identity lock has unsafe permissions")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError:
        os.close(descriptor)
        raise ManagerServerIdentityError("Manager server identity lock is unavailable") from None
    return descriptor


def _read_private_file(path: Path) -> bytes:
    try:
        if path.resolve(strict=True) != path:
            raise ManagerServerIdentityError("Manager server identity file must not be a symlink")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except ManagerServerIdentityError:
        raise
    except (OSError, RuntimeError):
        raise ManagerServerIdentityError("Manager server identity file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o600 != 0o600
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > _MAX_CERTIFICATE_BYTES
        ):
            raise ManagerServerIdentityError(
                "Manager server identity files must be regular owner-only files with one link"
            )
        chunks: list[bytes] = []
        remaining = _MAX_CERTIFICATE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > _MAX_CERTIFICATE_BYTES or len(data) != info.st_size:
            raise ManagerServerIdentityError("Manager server identity file has an invalid size")
        return data
    finally:
        os.close(descriptor)


def _write_private_file(path: Path, data: bytes) -> None:
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ManagerServerIdentityError("Manager server identity file already exists or cannot be created") from None
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise ManagerServerIdentityError("New Manager server identity file has unsafe metadata")
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, ManagerServerIdentityError):
        os.close(descriptor)
        raise ManagerServerIdentityError("Manager server identity file could not be stored safely") from None
    else:
        os.close(descriptor)


def _validate_identity(
    *,
    certificate_pem: bytes,
    private_key_pem: bytes,
    ca_certificate_pem: bytes,
    dns_names: tuple[str, ...],
    ip_addresses: tuple[str, ...],
    now: datetime,
) -> x509.Certificate:
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        ca_certificate = x509.load_pem_x509_certificate(ca_certificate_pem)
        ca_public_key = ca_certificate.public_key()
        public_key = certificate.public_key()
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerServerIdentityError("Manager server identity material is invalid") from None

    if not isinstance(private_key, Ed25519PrivateKey) or not isinstance(
        public_key, Ed25519PublicKey
    ) or not isinstance(ca_public_key, Ed25519PublicKey):
        raise ManagerServerIdentityError("Manager server and CA identities must use Ed25519")
    if certificate.issuer != ca_certificate.subject:
        raise ManagerServerIdentityError("Manager server certificate has the wrong issuer")

    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        extended_usage = certificate.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        alternative_names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        raise ManagerServerIdentityError(
            "Manager server certificate extensions are incomplete"
        ) from None

    actual_dns = tuple(sorted(
        value.lower()
        for value in alternative_names.get_values_for_type(x509.DNSName)
    ))
    actual_ips = tuple(sorted(
        value.compressed
        for value in alternative_names.get_values_for_type(x509.IPAddress)
    ))
    if actual_dns != dns_names or actual_ips != ip_addresses:
        raise ManagerServerIdentityError(
            "Existing Manager server certificate does not match the requested DNS/IP names"
        )
    if (
        constraints.ca
        or not usage.digital_signature
        or usage.key_cert_sign
        or ExtendedKeyUsageOID.SERVER_AUTH not in extended_usage
    ):
        raise ManagerServerIdentityError(
            "Manager server certificate is not restricted to TLS server authentication"
        )

    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    private_public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if public_raw != private_public_raw:
        raise ManagerServerIdentityError("Manager server certificate and private key do not match")

    try:
        ca_public_key.verify(
            certificate.signature,
            certificate.tbs_certificate_bytes,
        )
    except (InvalidSignature, ValueError):
        raise ManagerServerIdentityError("Manager server certificate signature is invalid") from None

    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ManagerServerIdentityError("Manager server certificate is not currently valid")
    return certificate


def _generate_identity(
    *,
    ca_certificate_pem: bytes,
    ca_private_key_pem: bytes,
    dns_names: tuple[str, ...],
    ip_addresses: tuple[str, ...],
    now: datetime,
    ttl_seconds: int,
) -> tuple[bytes, bytes]:
    try:
        ca_certificate = x509.load_pem_x509_certificate(ca_certificate_pem)
        ca_private_key = serialization.load_pem_private_key(
            ca_private_key_pem,
            password=None,
        )
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerServerIdentityError("Manager CA material is invalid") from None
    if not isinstance(ca_private_key, Ed25519PrivateKey):
        raise ManagerServerIdentityError("Manager CA must use Ed25519")
    if ca_certificate.not_valid_before_utc > now or ca_certificate.not_valid_after_utc <= now:
        raise ManagerServerIdentityError("Manager CA is not currently valid")

    not_before = max(now - timedelta(minutes=5), ca_certificate.not_valid_before_utc)
    not_after = min(
        now + timedelta(seconds=ttl_seconds),
        ca_certificate.not_valid_after_utc,
    )
    if not_before >= not_after or not_after <= now:
        raise ManagerServerIdentityError("Manager CA validity is too short for the server certificate")

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "WaterWall Manager TLS Server")]
    )
    san_values = [
        *(x509.DNSName(name) for name in dns_names),
        *(x509.IPAddress(ipaddress.ip_address(value)) for value in ip_addresses),
    ]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(san_values),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_certificate.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .sign(private_key=ca_private_key, algorithm=None)
    )
    certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    return certificate_pem, private_key_pem


def provision_manager_server_identity(
    state_directory: str | os.PathLike[str],
    *,
    dns_names: Sequence[str] = (),
    ip_addresses: Sequence[str] = (),
    ttl_seconds: int = DEFAULT_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS,
    now_epoch: int | None = None,
) -> ManagerServerIdentity:
    """Create or safely reuse a CA-signed Manager server identity.

    DNS/IP names must be explicitly supplied by the operator. Existing identity
    material is never overwritten: an existing certificate is reused only when
    it is valid and its SAN set exactly matches the requested names. A changed
    address requires a separately designed rotation and trust-transition flow.
    """
    now_value = int(datetime.now(UTC).timestamp()) if now_epoch is None else now_epoch
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or not MIN_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS
        <= ttl_seconds
        <= MAX_MANAGER_SERVER_CERTIFICATE_TTL_SECONDS
    ):
        raise ManagerServerIdentityError(
            "Manager server certificate lifetime must be between 1 hour and 90 days"
        )
    now = _clock(now_value)
    normalized_dns, normalized_ips = _normalize_names(dns_names, ip_addresses)
    try:
        state_path = _private_directory(state_directory)
    except ManagerCAStoreError:
        raise ManagerServerIdentityError("Manager state directory is unavailable or insecure") from None

    lock_descriptor = _open_lock(state_path)
    try:
        try:
            ca_certificate_pem, ca_private_key_pem, _ = _load_or_create_manager_ca_material(
                state_path,
                now_epoch=now_value,
            )
        except (ManagerCAStoreError, OSError):
            raise ManagerServerIdentityError("Manager CA storage is unavailable or invalid") from None

        identity_directory = state_path / _IDENTITY_DIRECTORY_NAME
        certificate_path = identity_directory / _CERTIFICATE_FILE_NAME
        private_key_path = identity_directory / _PRIVATE_KEY_FILE_NAME

        if os.path.lexists(identity_directory):
            try:
                if identity_directory.resolve(strict=True) != identity_directory:
                    raise ManagerServerIdentityError(
                        "Manager server identity directory must not be a symlink"
                    )
                directory_info = identity_directory.stat()
            except ManagerServerIdentityError:
                raise
            except (OSError, RuntimeError):
                raise ManagerServerIdentityError(
                    "Manager server identity directory is unavailable"
                ) from None
            if (
                not stat.S_ISDIR(directory_info.st_mode)
                or directory_info.st_uid != os.geteuid()
                or directory_info.st_mode & 0o700 != 0o700
                or directory_info.st_mode & 0o077
            ):
                raise ManagerServerIdentityError(
                    "Manager server identity directory must be service-owned and mode 0700"
                )
            try:
                names = {entry.name for entry in os.scandir(identity_directory)}
            except OSError:
                raise ManagerServerIdentityError(
                    "Manager server identity directory cannot be inspected"
                ) from None
            if names != {_CERTIFICATE_FILE_NAME, _PRIVATE_KEY_FILE_NAME}:
                raise ManagerServerIdentityError(
                    "Manager server identity directory is incomplete or contains unexpected files"
                )
            certificate_pem = _read_private_file(certificate_path)
            private_key_pem = _read_private_file(private_key_path)
        else:
            certificate_pem, private_key_pem = _generate_identity(
                ca_certificate_pem=ca_certificate_pem,
                ca_private_key_pem=ca_private_key_pem,
                dns_names=normalized_dns,
                ip_addresses=normalized_ips,
                now=now,
                ttl_seconds=ttl_seconds,
            )
            staging_directory = state_path / (
                f".{_IDENTITY_DIRECTORY_NAME}.tmp-{secrets.token_hex(8)}"
            )
            try:
                os.mkdir(staging_directory, 0o700)
                _write_private_file(staging_directory / _PRIVATE_KEY_FILE_NAME, private_key_pem)
                _write_private_file(staging_directory / _CERTIFICATE_FILE_NAME, certificate_pem)
                directory_descriptor = os.open(
                    staging_directory,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(directory_descriptor)
                finally:
                    os.close(directory_descriptor)
                if os.path.lexists(identity_directory):
                    raise ManagerServerIdentityError(
                        "Manager server identity was provisioned concurrently"
                    )
                os.rename(staging_directory, identity_directory)
                state_descriptor = os.open(
                    state_path,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(state_descriptor)
                finally:
                    os.close(state_descriptor)
            except (OSError, ManagerServerIdentityError):
                for filename in (_PRIVATE_KEY_FILE_NAME, _CERTIFICATE_FILE_NAME):
                    try:
                        (staging_directory / filename).unlink()
                    except OSError:
                        pass
                try:
                    staging_directory.rmdir()
                except OSError:
                    pass
                raise ManagerServerIdentityError(
                    "Manager server identity could not be stored atomically"
                ) from None

        try:
            certificate = _validate_identity(
                certificate_pem=certificate_pem,
                private_key_pem=private_key_pem,
                ca_certificate_pem=ca_certificate_pem,
                dns_names=normalized_dns,
                ip_addresses=normalized_ips,
                now=now,
            )
        except ManagerServerIdentityError:
            raise
        except (OSError, ValueError):
            raise ManagerServerIdentityError("Manager server identity is invalid") from None

        return ManagerServerIdentity(
            certificate_pem=certificate_pem,
            certificate_fingerprint="sha256:" + certificate.fingerprint(hashes.SHA256()).hex(),
            serial_number=certificate.serial_number,
            not_before_epoch=int(certificate.not_valid_before_utc.timestamp()),
            not_after_epoch=int(certificate.not_valid_after_utc.timestamp()),
            dns_names=normalized_dns,
            ip_addresses=normalized_ips,
            certificate_path=str(certificate_path),
            private_key_path=str(private_key_path),
        )
    finally:
        fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        os.close(lock_descriptor)
