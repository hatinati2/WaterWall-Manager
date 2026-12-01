"""Import and privately store an externally issued Manager domain certificate.

The certificate is supplied by the operator (for example, from an existing
ACME/Certbot workflow). This module does not contact a certificate authority,
perform DNS/HTTP challenges, modify ports, or install external tooling.
"""
from __future__ import annotations

import fcntl
import os
import re
import secrets
import stat
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    dsa,
    ec,
    ed25519,
    ed448,
    rsa,
)

from waterwall_manager.agents.ca_store import ManagerCAStoreError, _private_directory
from waterwall_manager.agents.server_identity import _normalize_names

_MAX_CHAIN_BYTES = 256 * 1024
_MAX_KEY_BYTES = 64 * 1024
_MAX_CHAIN_CERTIFICATES = 8
_DIRECTORY_NAME = "manager-domain-identity"
_CERTIFICATE_FILE_NAME = "fullchain.pem"
_PRIVATE_KEY_FILE_NAME = "privkey.pem"
_LOCK_FILE_NAME = ".manager-domain-identity.lock"
_CERTIFICATE_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)


class ManagerDomainCertificateError(ValueError):
    """Raised when an external Manager domain certificate is invalid or unsafe."""


@dataclass(frozen=True)
class ManagerDomainServerIdentity:
    """Externally issued Manager server identity; private key is never returned."""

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
        raise ManagerDomainCertificateError("Domain certificate clock value is invalid")
    try:
        return datetime.fromtimestamp(value, UTC)
    except (OverflowError, OSError, ValueError):
        raise ManagerDomainCertificateError("Domain certificate clock value is invalid") from None


def _dns_san_matches(pattern: str, requested: str) -> bool:
    if pattern == requested:
        return True
    if not pattern.startswith("*."):
        return False
    suffix = pattern[1:]
    return requested.endswith(suffix) and requested.count(".") == pattern.count(".")


def _parse_chain(
    certificate_chain_pem: bytes,
) -> tuple[list[x509.Certificate], bytes]:
    if (
        not isinstance(certificate_chain_pem, bytes)
        or not certificate_chain_pem
        or len(certificate_chain_pem) > _MAX_CHAIN_BYTES
        or b"PRIVATE KEY" in certificate_chain_pem
    ):
        raise ManagerDomainCertificateError("Domain certificate chain is invalid")

    blocks = _CERTIFICATE_BLOCK.findall(certificate_chain_pem)
    if not 1 <= len(blocks) <= _MAX_CHAIN_CERTIFICATES:
        raise ManagerDomainCertificateError(
            "Domain certificate chain must contain between 1 and 8 certificates"
        )

    residual = _CERTIFICATE_BLOCK.sub(b"", certificate_chain_pem)
    if residual.strip():
        raise ManagerDomainCertificateError("Domain certificate chain contains unexpected data")

    try:
        certificates = [x509.load_pem_x509_certificate(block + b"\n") for block in blocks]
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerDomainCertificateError("Domain certificate chain is malformed") from None

    return certificates, b"\\n".join(block + b"\\n" for block in blocks)




def _verify_certificate_signature(
    certificate: x509.Certificate,
    issuer_public_key: object,
) -> None:
    try:
        if isinstance(issuer_public_key, rsa.RSAPublicKey):
            issuer_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                certificate.signature_algorithm_parameters,
                certificate.signature_hash_algorithm,
            )
        elif isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
            issuer_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                ec.ECDSA(certificate.signature_hash_algorithm),
            )
        elif isinstance(issuer_public_key, dsa.DSAPublicKey):
            issuer_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                certificate.signature_hash_algorithm,
            )
        elif isinstance(
            issuer_public_key,
            (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey),
        ):
            issuer_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
            )
        else:
            raise ManagerDomainCertificateError(
                "Domain certificate issuer key algorithm is unsupported"
            )
    except (InvalidSignature, TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerDomainCertificateError(
            "Domain certificate chain signature is invalid"
        ) from None


def _validate_ca_certificate(
    certificate: x509.Certificate,
    now: datetime,
) -> x509.BasicConstraints:
    try:
        constraints = certificate.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ManagerDomainCertificateError(
            "Domain certificate chain issuer is missing CA signing extensions"
        ) from None
    if not constraints.ca or not usage.key_cert_sign:
        raise ManagerDomainCertificateError(
            "Domain certificate chain issuer is not authorized to sign certificates"
        )
    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ManagerDomainCertificateError(
            "Domain certificate chain issuer is not currently valid"
        )
    return constraints


def _validate_chain_to_system_trust(
    certificates: list[x509.Certificate],
    *,
    now: datetime,
) -> None:
    for issuer_index in range(1, len(certificates)):
        child = certificates[issuer_index - 1]
        issuer = certificates[issuer_index]
        if child.issuer != issuer.subject:
            raise ManagerDomainCertificateError(
                "Domain certificate chain order or issuer relationship is invalid"
            )
        constraints = _validate_ca_certificate(issuer, now)
        subordinate_ca_count = issuer_index - 1
        if (
            constraints.path_length is not None
            and subordinate_ca_count > constraints.path_length
        ):
            raise ManagerDomainCertificateError(
                "Domain certificate chain exceeds an issuer path-length constraint"
            )
        _verify_certificate_signature(child, issuer.public_key())

    last = certificates[-1]
    try:
        anchors_der = ssl.create_default_context().get_ca_certs(binary_form=True)
    except (OSError, ssl.SSLError):
        raise ManagerDomainCertificateError(
            "System trusted CA store is unavailable"
        ) from None

    for anchor_der in anchors_der:
        try:
            anchor = x509.load_der_x509_certificate(anchor_der)
            if last.fingerprint(hashes.SHA256()) == anchor.fingerprint(hashes.SHA256()):
                constraints = _validate_ca_certificate(anchor, now)
                subordinate_ca_count = max(0, len(certificates) - 2)
                if (
                    constraints.path_length is not None
                    and subordinate_ca_count > constraints.path_length
                ):
                    continue
                return
            if last.issuer != anchor.subject:
                continue
            anchor_constraints = _validate_ca_certificate(anchor, now)
            if (
                anchor_constraints.path_length is not None
                and len(certificates) - 1 > anchor_constraints.path_length
            ):
                continue
            _verify_certificate_signature(last, anchor.public_key())
            if last is not certificates[0]:
                _validate_ca_certificate(last, now)
            return
        except (TypeError, ValueError, UnsupportedAlgorithm):
            continue
        except ManagerDomainCertificateError:
            continue

    raise ManagerDomainCertificateError(
        "Domain certificate chain does not terminate at a trusted system CA"
    )

def _validate_domain_identity(
    *,
    certificate_chain_pem: bytes,
    private_key_pem: bytes,
    dns_names: tuple[str, ...],
    ip_addresses: tuple[str, ...],
    now: datetime,
) -> x509.Certificate:
    if (
        not isinstance(private_key_pem, bytes)
        or not private_key_pem
        or len(private_key_pem) > _MAX_KEY_BYTES
    ):
        raise ManagerDomainCertificateError("Domain certificate private key is invalid")

    certificates, _ = _parse_chain(certificate_chain_pem)
    leaf = certificates[0]
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        leaf_public_key = leaf.public_key()
    except (TypeError, ValueError, UnsupportedAlgorithm):
        raise ManagerDomainCertificateError(
            "Domain certificate or private key is invalid"
        ) from None

    supported_keys = (
        rsa.RSAPublicKey,
        ec.EllipticCurvePublicKey,
        ed25519.Ed25519PublicKey,
        ed448.Ed448PublicKey,
    )
    if not isinstance(
        private_key,
        (
            rsa.RSAPrivateKey,
            ec.EllipticCurvePrivateKey,
            ed25519.Ed25519PrivateKey,
            ed448.Ed448PrivateKey,
        ),
    ):
        raise ManagerDomainCertificateError("Domain private key algorithm is unsupported")
    if not isinstance(leaf_public_key, supported_keys):
        raise ManagerDomainCertificateError("Domain certificate public key is unsupported")

    leaf_public_der = leaf_public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    if leaf_public_der != private_public_der:
        raise ManagerDomainCertificateError(
            "Domain certificate and private key do not match"
        )

    if leaf.subject == leaf.issuer:
        raise ManagerDomainCertificateError(
            "Domain certificate mode requires a certificate issued by an external CA"
        )
    _validate_chain_to_system_trust(certificates, now=now)
    try:
        constraints = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        extended_usage = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        alternative_names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
    except x509.ExtensionNotFound:
        raise ManagerDomainCertificateError(
            "Domain certificate is missing required TLS server extensions"
        ) from None

    if (
        constraints.ca
        or not usage.digital_signature
        or x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in extended_usage
    ):
        raise ManagerDomainCertificateError(
            "Domain certificate is not restricted to TLS server authentication"
        )

    actual_dns = alternative_names.get_values_for_type(x509.DNSName)
    actual_ips = {
        value.compressed
        for value in alternative_names.get_values_for_type(x509.IPAddress)
    }
    for requested in dns_names:
        if not any(_dns_san_matches(pattern.lower(), requested) for pattern in actual_dns):
            raise ManagerDomainCertificateError(
                "Domain certificate does not cover every requested DNS name"
            )
    if not set(ip_addresses).issubset(actual_ips):
        raise ManagerDomainCertificateError(
            "Domain certificate does not cover every requested IP address"
        )

    if not leaf.not_valid_before_utc <= now <= leaf.not_valid_after_utc:
        raise ManagerDomainCertificateError("Domain certificate is not currently valid")
    return leaf


def _open_lock(state_directory: Path) -> int:
    path = state_directory / _LOCK_FILE_NAME
    try:
        descriptor = os.open(
            path,
            os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ManagerDomainCertificateError(
            "Domain certificate import lock is unavailable"
        ) from None
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o600 != 0o600
        or info.st_mode & 0o077
        or info.st_nlink != 1
    ):
        os.close(descriptor)
        raise ManagerDomainCertificateError(
            "Domain certificate import lock has unsafe permissions"
        )
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
    except OSError:
        os.close(descriptor)
        raise ManagerDomainCertificateError(
            "Domain certificate import lock is unavailable"
        ) from None
    return descriptor


def _read_private_file(path: Path, *, max_bytes: int, mode: int) -> bytes:
    try:
        if path.resolve(strict=True) != path:
            raise ManagerDomainCertificateError("Domain identity file must not be a symlink")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except ManagerDomainCertificateError:
        raise
    except (OSError, RuntimeError):
        raise ManagerDomainCertificateError("Domain identity file is unavailable") from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != mode
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > max_bytes
        ):
            raise ManagerDomainCertificateError(
                "Domain identity file has unsafe ownership, permissions or size"
            )
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes or len(data) != info.st_size:
            raise ManagerDomainCertificateError("Domain identity file has an invalid size")
        return data
    finally:
        os.close(descriptor)


def _write_private_file(path: Path, data: bytes, *, mode: int) -> None:
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            mode,
        )
    except OSError:
        raise ManagerDomainCertificateError(
            "Domain identity file already exists or cannot be created"
        ) from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
            raise ManagerDomainCertificateError("New domain identity file has unsafe metadata")
        os.fchmod(descriptor, mode)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, ManagerDomainCertificateError):
        os.close(descriptor)
        raise ManagerDomainCertificateError(
            "Domain identity file could not be stored safely"
        ) from None
    else:
        os.close(descriptor)


def provision_manager_domain_server_identity(
    state_directory: str | os.PathLike[str],
    *,
    certificate_chain_pem: bytes,
    private_key_pem: bytes,
    dns_names: Sequence[str],
    ip_addresses: Sequence[str] = (),
    now_epoch: int | None = None,
) -> ManagerDomainServerIdentity:
    """Import an externally issued domain certificate and private key.

    Supply the full certificate chain (leaf first, then intermediates) and
    matching unencrypted private key PEM from an existing ACME/Certbot or
    certificate-authority workflow. No external CA is contacted. Existing
    imported material is never overwritten; changed/renewed material requires
    an explicit renewal/rotation workflow.
    """
    now_value = int(datetime.now(UTC).timestamp()) if now_epoch is None else now_epoch
    now = _clock(now_value)
    try:
        normalized_dns, normalized_ips = _normalize_names(dns_names, ip_addresses)
    except (TypeError, ValueError):
        raise ManagerDomainCertificateError(
            "Requested Manager DNS/IP certificate names are invalid"
        ) from None
    try:
        state_path = _private_directory(state_directory)
    except ManagerCAStoreError:
        raise ManagerDomainCertificateError(
            "Manager state directory is unavailable or insecure"
        ) from None

    leaf = _validate_domain_identity(
        certificate_chain_pem=certificate_chain_pem,
        private_key_pem=private_key_pem,
        dns_names=normalized_dns,
        ip_addresses=normalized_ips,
        now=now,
    )
    _, normalized_chain = _parse_chain(certificate_chain_pem)

    lock_descriptor = _open_lock(state_path)
    try:
        identity_directory = state_path / _DIRECTORY_NAME
        certificate_path = identity_directory / _CERTIFICATE_FILE_NAME
        private_key_path = identity_directory / _PRIVATE_KEY_FILE_NAME

        if os.path.lexists(identity_directory):
            try:
                if identity_directory.resolve(strict=True) != identity_directory:
                    raise ManagerDomainCertificateError(
                        "Domain identity directory must not be a symlink"
                    )
                directory_info = identity_directory.stat()
            except ManagerDomainCertificateError:
                raise
            except (OSError, RuntimeError):
                raise ManagerDomainCertificateError(
                    "Domain identity directory is unavailable"
                ) from None
            if (
                not stat.S_ISDIR(directory_info.st_mode)
                or directory_info.st_uid != os.geteuid()
                or stat.S_IMODE(directory_info.st_mode) != 0o700
            ):
                raise ManagerDomainCertificateError(
                    "Domain identity directory must be service-owned and mode 0700"
                )
            try:
                entries = {entry.name for entry in os.scandir(identity_directory)}
            except OSError:
                raise ManagerDomainCertificateError(
                    "Domain identity directory cannot be inspected"
                ) from None
            if entries != {_CERTIFICATE_FILE_NAME, _PRIVATE_KEY_FILE_NAME}:
                raise ManagerDomainCertificateError(
                    "Domain identity directory is incomplete or contains unexpected files"
                )
            stored_chain = _read_private_file(
                certificate_path,
                max_bytes=_MAX_CHAIN_BYTES,
                mode=0o600,
            )
            stored_key = _read_private_file(
                private_key_path,
                max_bytes=_MAX_KEY_BYTES,
                mode=0o600,
            )
            if stored_chain != normalized_chain or stored_key != private_key_pem:
                raise ManagerDomainCertificateError(
                    "Different domain identity already exists; explicit renewal/rotation is required"
                )
        else:
            staging_directory = state_path / (
                f".{_DIRECTORY_NAME}.tmp-{secrets.token_hex(8)}"
            )
            try:
                os.mkdir(staging_directory, 0o700)
                _write_private_file(
                    staging_directory / _CERTIFICATE_FILE_NAME,
                    normalized_chain,
                    mode=0o600,
                )
                _write_private_file(
                    staging_directory / _PRIVATE_KEY_FILE_NAME,
                    private_key_pem,
                    mode=0o600,
                )
                descriptor = os.open(
                    staging_directory,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                if os.path.lexists(identity_directory):
                    raise ManagerDomainCertificateError(
                        "Domain identity was provisioned concurrently"
                    )
                os.rename(staging_directory, identity_directory)
                descriptor = os.open(
                    state_path,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
                )
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            except (OSError, ManagerDomainCertificateError):
                for filename in (_CERTIFICATE_FILE_NAME, _PRIVATE_KEY_FILE_NAME):
                    try:
                        (staging_directory / filename).unlink()
                    except OSError:
                        pass
                try:
                    staging_directory.rmdir()
                except OSError:
                    pass
                raise ManagerDomainCertificateError(
                    "Domain identity could not be stored atomically"
                ) from None

        # Re-read the exact persisted files before reporting them usable.
        stored_chain = _read_private_file(
            certificate_path,
            max_bytes=_MAX_CHAIN_BYTES,
            mode=0o600,
        )
        stored_key = _read_private_file(
            private_key_path,
            max_bytes=_MAX_KEY_BYTES,
            mode=0o600,
        )
        leaf = _validate_domain_identity(
            certificate_chain_pem=stored_chain,
            private_key_pem=stored_key,
            dns_names=normalized_dns,
            ip_addresses=normalized_ips,
            now=now,
        )
        return ManagerDomainServerIdentity(
            certificate_pem=stored_chain,
            certificate_fingerprint="sha256:" + leaf.fingerprint(hashes.SHA256()).hex(),
            serial_number=leaf.serial_number,
            not_before_epoch=int(leaf.not_valid_before_utc.timestamp()),
            not_after_epoch=int(leaf.not_valid_after_utc.timestamp()),
            dns_names=normalized_dns,
            ip_addresses=normalized_ips,
            certificate_path=str(certificate_path),
            private_key_path=str(private_key_path),
        )
    finally:
        fcntl.flock(lock_descriptor, fcntl.LOCK_UN)
        os.close(lock_descriptor)
