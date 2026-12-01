"""Secure, one-time storage for the WaterWall Manager Agent CA.

The CA is created only when this primitive is explicitly called. Its
unencrypted Ed25519 private key is kept in a single owner-only PEM bundle
inside the Manager's private systemd state directory. No API, listener,
backup, rotation, or trust-distribution workflow is created here.
"""
from __future__ import annotations

import fcntl
import os
import stat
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
from cryptography.x509.oid import NameOID

MANAGER_CA_VALIDITY_SECONDS = 10 * 365 * 24 * 60 * 60
_MAX_BUNDLE_BYTES = 64 * 1024
_CA_DIRECTORY_NAME = "manager-ca"
_CA_BUNDLE_NAME = "manager-ca.pem"
_LOCK_FILE_NAME = ".manager-ca.lock"


class ManagerCAStoreError(ValueError):
    """Raised when Manager CA provisioning or private storage is unsafe."""


@dataclass(frozen=True)
class ManagerCAInfo:
    """Public Manager CA metadata; the private key is intentionally absent."""

    certificate_pem: bytes
    fingerprint: str
    serial_number: int
    not_before_epoch: int
    not_after_epoch: int


def _clock(now_epoch: int | None) -> datetime:
    value = int(datetime.now(UTC).timestamp()) if now_epoch is None else now_epoch
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ManagerCAStoreError("Manager CA clock value is invalid")
    try:
        return datetime.fromtimestamp(value, UTC)
    except (OverflowError, OSError, ValueError):
        raise ManagerCAStoreError("Manager CA clock value is invalid") from None


def _private_directory(path_value: str | os.PathLike[str]) -> Path:
    path = Path(path_value)
    if not path.is_absolute():
        raise ManagerCAStoreError("Manager state directory must be an absolute path")
    try:
        if path.resolve(strict=True) != path:
            raise ManagerCAStoreError("Manager state directory must not traverse symlinks")
        info = path.stat()
    except ManagerCAStoreError:
        raise
    except (OSError, RuntimeError):
        raise ManagerCAStoreError("Manager state directory is unavailable") from None
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o700 != 0o700
        or info.st_mode & 0o077
    ):
        raise ManagerCAStoreError(
            "Manager state directory must be service-owned and mode 0700"
        )
    return path


def _open_lock(state_directory: Path) -> int:
    path = state_directory / _LOCK_FILE_NAME
    try:
        descriptor = os.open(
            path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ManagerCAStoreError("Manager CA lock file is unavailable") from None
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o600 != 0o600
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(descriptor)
        raise ManagerCAStoreError("Manager CA lock file has unsafe ownership or permissions")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError:
        os.close(descriptor)
        raise ManagerCAStoreError("Manager CA provisioning lock is unavailable") from None
    return descriptor


def _ensure_ca_directory(state_directory: Path) -> Path:
    directory = state_directory / _CA_DIRECTORY_NAME
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise ManagerCAStoreError("Manager CA directory could not be created") from None
    return _private_directory(directory)


def _read_bundle(path: Path) -> bytes | None:
    try:
        if path.resolve(strict=True) != path:
            raise ManagerCAStoreError("Manager CA bundle must not be a symlink")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except ManagerCAStoreError:
        raise
    except (OSError, RuntimeError):
        raise ManagerCAStoreError("Manager CA bundle is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o600 != 0o600
            or info.st_mode & 0o077
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > _MAX_BUNDLE_BYTES
        ):
            raise ManagerCAStoreError(
                "Manager CA bundle must be a regular owner-only file with one link"
            )
        chunks: list[bytes] = []
        remaining = _MAX_BUNDLE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        bundle = b"".join(chunks)
        if len(bundle) > _MAX_BUNDLE_BYTES or len(bundle) != info.st_size:
            raise ManagerCAStoreError("Manager CA bundle has an invalid size")
        return bundle
    finally:
        os.close(descriptor)


def _split_bundle(bundle: bytes) -> tuple[bytes, bytes]:
    key_begin = b"-----BEGIN PRIVATE KEY-----"
    key_end = b"-----END PRIVATE KEY-----"
    cert_begin = b"-----BEGIN CERTIFICATE-----"
    cert_end = b"-----END CERTIFICATE-----"

    key_start = bundle.find(key_begin)
    key_end_position = bundle.find(key_end)
    cert_start = bundle.find(cert_begin)
    cert_end_position = bundle.find(cert_end)
    if (
        key_start != 0
        or key_end_position < len(key_begin)
        or cert_start <= key_end_position
        or cert_end_position < cert_start
        or bundle.count(key_begin) != 1
        or bundle.count(key_end) != 1
        or bundle.count(cert_begin) != 1
        or bundle.count(cert_end) != 1
        or bundle[key_end_position + len(key_end) : cert_start].strip()
        or bundle[cert_end_position + len(cert_end) :].strip()
    ):
        raise ManagerCAStoreError("Manager CA bundle is malformed")

    private_key_pem = bundle[: key_end_position + len(key_end)] + b"\n"
    certificate_pem = bundle[cert_start : cert_end_position + len(cert_end)] + b"\n"
    return certificate_pem, private_key_pem


def _validate_material(
    certificate_pem: bytes,
    private_key_pem: bytes,
    *,
    now: datetime,
) -> x509.Certificate:
    try:
        certificate = x509.load_pem_x509_certificate(certificate_pem)
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        public_key = certificate.public_key()
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerCAStoreError("Manager CA bundle is invalid") from None

    if not isinstance(private_key, Ed25519PrivateKey) or not isinstance(
        public_key, Ed25519PublicKey
    ):
        raise ManagerCAStoreError("Manager CA must use Ed25519")
    if certificate.subject != certificate.issuer:
        raise ManagerCAStoreError("Manager CA must be a self-signed root certificate")

    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ManagerCAStoreError("Manager CA signing extensions are incomplete") from None

    if not constraints.ca or constraints.path_length != 0 or not usage.key_cert_sign:
        raise ManagerCAStoreError("Manager CA is not authorized to sign Agent identities")
    try:
        public_key.verify(certificate.signature, certificate.tbs_certificate_bytes)
    except (InvalidSignature, ValueError):
        raise ManagerCAStoreError("Manager CA self-signature is invalid") from None

    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    private_public_raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    if public_raw != private_public_raw:
        raise ManagerCAStoreError("Manager CA certificate and private key do not match")
    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ManagerCAStoreError("Manager CA certificate is not currently valid")
    return certificate


def _generate_bundle(now: datetime) -> bytes:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "WaterWall Manager Agent CA")]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(seconds=MANAGER_CA_VALIDITY_SECONDS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False,
        )
        .sign(private_key=private_key, algorithm=None)
    )
    private_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    certificate_pem = certificate.public_bytes(serialization.Encoding.PEM)
    return private_key_pem + certificate_pem


def _write_bundle_exclusive(path: Path, bundle: bytes) -> None:
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ManagerCAStoreError("Manager CA bundle already exists or cannot be created") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise ManagerCAStoreError("New Manager CA bundle has unsafe file metadata")
        os.fchmod(descriptor, 0o600)
        view = memoryview(bundle)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, ManagerCAStoreError):
        os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise ManagerCAStoreError("Manager CA bundle could not be stored safely") from None
    else:
        os.close(descriptor)


def _info(certificate_pem: bytes, certificate: x509.Certificate) -> ManagerCAInfo:
    return ManagerCAInfo(
        certificate_pem=certificate_pem,
        fingerprint="sha256:" + certificate.fingerprint(hashes.SHA256()).hex(),
        serial_number=certificate.serial_number,
        not_before_epoch=int(certificate.not_valid_before_utc.timestamp()),
        not_after_epoch=int(certificate.not_valid_after_utc.timestamp()),
    )


def _load_or_create_manager_ca_material(
    state_directory: str | os.PathLike[str],
    *,
    now_epoch: int | None = None,
) -> tuple[bytes, bytes, ManagerCAInfo]:
    """Internal signing path; private key bytes never leave the certificate module."""
    now = _clock(now_epoch)
    state_path = _private_directory(state_directory)
    lock_descriptor = _open_lock(state_path)
    try:
        ca_directory = _ensure_ca_directory(state_path)
        bundle_path = ca_directory / _CA_BUNDLE_NAME
        bundle = _read_bundle(bundle_path)
        if bundle is None:
            bundle = _generate_bundle(now)
            _write_bundle_exclusive(bundle_path, bundle)
            directory_descriptor = os.open(
                ca_directory,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)

        certificate_pem, private_key_pem = _split_bundle(bundle)
        certificate = _validate_material(certificate_pem, private_key_pem, now=now)
        return certificate_pem, private_key_pem, _info(certificate_pem, certificate)
    finally:
        fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        os.close(lock_descriptor)


def provision_manager_ca(
    state_directory: str | os.PathLike[str],
    *,
    now_epoch: int | None = None,
) -> ManagerCAInfo:
    """Create the Manager Agent CA once, or return its existing public metadata.

    Existing material is never overwritten or silently regenerated. A damaged,
    expired, mismatched, symlinked, or improperly permissioned bundle fails
    closed and requires deliberate operator recovery.
    """
    _, _, info = _load_or_create_manager_ca_material(
        state_directory,
        now_epoch=now_epoch,
    )
    return info



def _read_ca_trust_file(path: Path, expected_pem: bytes) -> None:
    try:
        if path.resolve(strict=True) != path:
            raise ManagerCAStoreError("Manager CA trust file must not be a symlink")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except ManagerCAStoreError:
        raise
    except (OSError, RuntimeError):
        raise ManagerCAStoreError("Manager CA trust file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o644
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > _MAX_BUNDLE_BYTES
        ):
            raise ManagerCAStoreError(
                "Manager CA trust file must be a regular mode-0644 file owned by this service"
            )
        chunks: list[bytes] = []
        remaining = _MAX_BUNDLE_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        actual = b"".join(chunks)
        if len(actual) > _MAX_BUNDLE_BYTES or len(actual) != info.st_size:
            raise ManagerCAStoreError("Manager CA trust file has an invalid size")
        if actual != expected_pem:
            raise ManagerCAStoreError(
                "Manager CA trust file does not match the stored Manager CA"
            )
        if b"PRIVATE KEY" in actual:
            raise ManagerCAStoreError("Manager CA trust file must never contain private key material")
    finally:
        os.close(descriptor)


def ensure_manager_ca_trust_file(
    state_directory: str | os.PathLike[str],
    *,
    now_epoch: int | None = None,
) -> Path:
    """Create or verify a public-only CA trust file for local TLS context loading.

    The PEM file contains only the CA certificate, never the CA private key.
    It remains inside the Manager's mode-0700 state directory; this function
    does not transmit or copy trust material to an Agent or another host.
    """
    state_path = _private_directory(state_directory)
    try:
        certificate_pem, _, _ = _load_or_create_manager_ca_material(
            state_path,
            now_epoch=now_epoch,
        )
    except ManagerCAStoreError:
        raise
    except OSError:
        raise ManagerCAStoreError("Manager CA storage is unavailable or invalid") from None

    ca_directory = _private_directory(state_path / _CA_DIRECTORY_NAME)
    trust_path = ca_directory / "ca-cert.pem"
    if os.path.lexists(trust_path):
        _read_ca_trust_file(trust_path, certificate_pem)
        return trust_path

    try:
        descriptor = os.open(
            trust_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o644,
        )
    except FileExistsError:
        _read_ca_trust_file(trust_path, certificate_pem)
        return trust_path
    except OSError:
        raise ManagerCAStoreError("Manager CA trust file could not be created") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise ManagerCAStoreError("New Manager CA trust file has unsafe file metadata")
        os.fchmod(descriptor, 0o644)
        view = memoryview(certificate_pem)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, ManagerCAStoreError):
        os.close(descriptor)
        raise ManagerCAStoreError("Manager CA trust file could not be stored safely") from None
    else:
        os.close(descriptor)

    directory_descriptor = os.open(
        ca_directory,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
    )
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)

    _read_ca_trust_file(trust_path, certificate_pem)
    return trust_path
