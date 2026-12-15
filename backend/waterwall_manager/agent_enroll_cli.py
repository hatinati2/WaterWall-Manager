"""Operator-driven bootstrap for one authenticated WaterWall Manager peer.

The enrollment request contains a short-lived one-use invitation plus public
identity proof. The Agent's Ed25519 private key never leaves the initiating
host. Client certificates are issued only after an administrator has approved
the matching pending identity on the receiving Manager.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import stat
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    _private_directory,
    ensure_manager_ca_trust_file,
)
from waterwall_manager.agents.certificates import (
    DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS,
    AgentCertificateError,
    issue_approved_agent_certificate_from_store,
)
from waterwall_manager.agents.registry import (
    AgentRegistryError,
    complete_pairing,
    generate_agent_keypair,
    get_or_create_manager_id,
    sign_enrollment_proof,
)

_IDENTITY_DIRECTORY = "agent-identity"
_AGENT_KEY_FILE = "agent-key.pem"
_MAX_PRIVATE_FILE_BYTES = 256 * 1024
_MAX_ENROLLMENT_REQUEST_BYTES = 32 * 1024


class AgentEnrollmentCLIError(ValueError):
    """Raised when a local Agent bootstrap file or operation is unsafe."""


def _state_directory(value: str | None) -> Path:
    if not value:
        raise AgentEnrollmentCLIError(
            "Set WATERWALL_MANAGER_STATE_DIR or pass --state-dir to the private "
            "Manager state directory."
        )
    try:
        return _private_directory(value)
    except ManagerCAStoreError:
        raise AgentEnrollmentCLIError(
            "Manager state directory is unavailable or not private."
        ) from None


def _ensure_private_directory(path: Path) -> Path:
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except OSError:
        raise AgentEnrollmentCLIError("A private Agent directory could not be created.") from None
    try:
        return _private_directory(path)
    except ManagerCAStoreError:
        raise AgentEnrollmentCLIError(
            "An Agent directory has unsafe ownership, permissions or path metadata."
        ) from None


def _read_private_file(path_value: str | os.PathLike[str], *, max_bytes: int) -> bytes:
    path = Path(path_value)
    if not path.is_absolute():
        raise AgentEnrollmentCLIError("Private input file paths must be absolute.")
    try:
        if path.resolve(strict=True) != path:
            raise AgentEnrollmentCLIError("Private input files must not be symlinks.")
        _private_directory(path.parent)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentEnrollmentCLIError:
        raise
    except (OSError, RuntimeError, ManagerCAStoreError):
        raise AgentEnrollmentCLIError(
            "A private input file or its directory is unavailable."
        ) from None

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
            raise AgentEnrollmentCLIError(
                "Private input files must be regular, service-owned, mode 0600, and size-limited."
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
            raise AgentEnrollmentCLIError("A private input file has an invalid size.")
        return data
    finally:
        os.close(descriptor)


def _write_new_private_file(path: Path, data: bytes) -> None:
    if not path.is_absolute():
        raise AgentEnrollmentCLIError("Output paths must be absolute.")
    _private_directory(path.parent)
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise AgentEnrollmentCLIError(
            "The output file already exists or could not be created safely."
        ) from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
        ):
            raise AgentEnrollmentCLIError("The new output file has unsafe metadata.")
        os.fchmod(descriptor, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, AgentEnrollmentCLIError):
        os.close(descriptor)
        try:
            path.unlink()
        except OSError:
            pass
        raise AgentEnrollmentCLIError(
            "A private Agent output file could not be stored safely."
        ) from None
    else:
        os.close(descriptor)
    directory_descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(directory_descriptor)
    finally:
        os.close(directory_descriptor)


def _identity_private_key(state_directory: Path) -> tuple[Path, Ed25519PrivateKey]:
    identity_directory = _ensure_private_directory(state_directory / _IDENTITY_DIRECTORY)
    key_path = identity_directory / _AGENT_KEY_FILE
    key_pem = _read_private_file(key_path, max_bytes=64 * 1024)
    try:
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (TypeError, ValueError):
        raise AgentEnrollmentCLIError("The local Agent private key is invalid.") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise AgentEnrollmentCLIError("The local Agent private key must use Ed25519.")
    return key_path, key


def _public_key_text(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _private_key_raw(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _identity_create(state_directory: Path) -> int:
    identity_directory = _ensure_private_directory(state_directory / _IDENTITY_DIRECTORY)
    key_path = identity_directory / _AGENT_KEY_FILE
    key_pair = generate_agent_keypair()
    private_key = Ed25519PrivateKey.from_private_bytes(key_pair.private_key_raw)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    _write_new_private_file(key_path, private_pem)
    padding = "=" * (-len(key_pair.public_key) % 4)
    raw_public_key = base64.urlsafe_b64decode(key_pair.public_key + padding)

    print(json.dumps({
        "status": "created",
        "public_key": key_pair.public_key,
        "fingerprint": "sha256:" + hashlib.sha256(raw_public_key).hexdigest(),
        "private_key_path": str(key_path),
        "private_key_exported": False,
    }, sort_keys=True))
    return 0

def _identity_rotate(state_directory: Path, *, confirm: bool) -> int:
    """Replace this Manager's local pairing identity without deleting its prior key."""
    if not confirm:
        raise AgentEnrollmentCLIError(
            "Identity rotation changes this host's identity for future pairings. "
            "Pass --confirm to proceed."
        )

    key_path, current_key = _identity_private_key(state_directory)
    current_pem = _read_private_file(key_path, max_bytes=64 * 1024)
    current_public_raw = current_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    current_fingerprint = "sha256:" + hashlib.sha256(current_public_raw).hexdigest()

    identity_directory = _ensure_private_directory(state_directory / _IDENTITY_DIRECTORY)
    retired_directory = _ensure_private_directory(identity_directory / "retired")
    retired_filename = f"agent-key-{current_fingerprint.removeprefix('sha256:')}.pem"
    retired_path = retired_directory / retired_filename

    # Preserve the old private key under a private, fingerprint-addressed name.
    # A retry may reuse an identical archive left by an interrupted prior run,
    # but it must never overwrite a different file.
    if os.path.lexists(retired_path):
        archived_pem = _read_private_file(retired_path, max_bytes=64 * 1024)
        if archived_pem != current_pem:
            raise AgentEnrollmentCLIError(
                "The retired-key archive path is occupied by different content; "
                "no identity was changed."
            )
    else:
        _write_new_private_file(retired_path, current_pem)

    key_pair = generate_agent_keypair()
    replacement_key = Ed25519PrivateKey.from_private_bytes(key_pair.private_key_raw)
    replacement_pem = replacement_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    replacement_public_raw = replacement_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    replacement_fingerprint = "sha256:" + hashlib.sha256(replacement_public_raw).hexdigest()
    staged_path = identity_directory / f".agent-key-{uuid.uuid4()}.pending"

    try:
        _write_new_private_file(staged_path, replacement_pem)
        os.replace(staged_path, key_path)
        directory_fd = os.open(
            identity_directory,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except (OSError, AgentEnrollmentCLIError):
        try:
            if os.path.lexists(staged_path):
                staged_path.unlink()
        except OSError:
            pass

        # If the atomic replacement happened but its durability check failed,
        # restore the previous key from the verified private archive.
        restored = True
        try:
            installed_pem = _read_private_file(key_path, max_bytes=64 * 1024)
            if installed_pem == replacement_pem:
                restore_path = identity_directory / f".agent-key-{uuid.uuid4()}.restore"
                _write_new_private_file(restore_path, current_pem)
                os.replace(restore_path, key_path)
                directory_fd = os.open(
                    identity_directory,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                )
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        except (OSError, AgentEnrollmentCLIError):
            restored = False

        if not restored:
            raise AgentEnrollmentCLIError(
                "Identity rotation could not be confirmed or automatically restored. "
                "The previous private key is preserved at "
                f"{retired_path}; do not retry pairing yet."
            ) from None
        raise AgentEnrollmentCLIError(
            "Identity rotation failed safely; the previous identity remains active and its "
            "private-key "
            f"archive is preserved at {retired_path}."
        ) from None

    print(json.dumps({
        "status": "rotated",
        "previous_fingerprint": current_fingerprint,
        "fingerprint": replacement_fingerprint,
        "private_key_path": str(key_path),
        "previous_private_key_archive": str(retired_path),
        "private_key_exported": False,
    }, sort_keys=True))
    return 0


def _prepare_request(
    state_directory: Path,
    *,
    manager_id: str,
    display_name: str,
    output_path: str | None,
    token_file: str | None,
) -> int:
    try:
        canonical_manager_id = str(uuid.UUID(manager_id))
    except (ValueError, AttributeError, TypeError):
        raise AgentEnrollmentCLIError(
            "The receiving Manager ID must be a canonical UUID."
        ) from None

    key_path, private_key = _identity_private_key(state_directory)
    if token_file:
        token_bytes = _read_private_file(token_file, max_bytes=256)
        try:
            token = token_bytes.decode("ascii").strip()
        except UnicodeError:
            raise AgentEnrollmentCLIError("The pairing token file is not valid ASCII.") from None
    else:
        token = getpass.getpass("One-time pairing token: ").strip()

    public_key = _public_key_text(private_key)
    proof_signature = sign_enrollment_proof(
        _private_key_raw(private_key),
        canonical_manager_id,
        token,
        public_key,
    )
    request: dict[str, Any] = {
        "version": 1,
        "manager_id": canonical_manager_id,
        "display_name": display_name,
        "token": token,
        "public_key": public_key,
        "proof_signature": proof_signature,
    }
    destination = (
        Path(output_path)
        if output_path
        else key_path.parent / "enrollment-request.json"
    )
    encoded = (json.dumps(request, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(encoded) > _MAX_ENROLLMENT_REQUEST_BYTES:
        raise AgentEnrollmentCLIError("The enrollment request exceeds its size limit.")
    _write_new_private_file(destination, encoded)
    print(json.dumps({
        "status": "prepared",
        "manager_id": canonical_manager_id,
        "display_name": display_name,
        "request_path": str(destination),
        "request_file_mode": "0600",
        "private_key_path": str(key_path),
        "private_key_exported": False,
        "invitation_token_printed": False,
    }, sort_keys=True))
    return 0


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AgentEnrollmentCLIError("The enrollment request contains duplicate JSON keys.")
        result[key] = value
    return result


def _accept_request(state_directory: Path, request_file: str) -> int:
    database_path = state_directory / "agents.sqlite3"
    raw = _read_private_file(request_file, max_bytes=_MAX_ENROLLMENT_REQUEST_BYTES)
    try:
        request = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError):
        raise AgentEnrollmentCLIError("The enrollment request is not valid JSON.") from None
    if not isinstance(request, dict) or set(request) != {
        "version", "manager_id", "display_name", "token", "public_key", "proof_signature"
    }:
        raise AgentEnrollmentCLIError("The enrollment request has an unexpected shape.")
    if request.get("version") != 1 or isinstance(request.get("version"), bool):
        raise AgentEnrollmentCLIError("The enrollment request version is unsupported.")
    try:
        supplied_manager_id = str(uuid.UUID(request["manager_id"]))
        expected_manager_id = get_or_create_manager_id(database_path)
    except (KeyError, ValueError, TypeError, AttributeError, AgentRegistryError):
        raise AgentEnrollmentCLIError(
            "The enrollment request Manager identity is invalid."
        ) from None
    if supplied_manager_id != expected_manager_id:
        raise AgentEnrollmentCLIError("The enrollment request belongs to a different Manager.")

    try:
        peer = complete_pairing(
            database_path,
            token=request["token"],
            display_name=request["display_name"],
            public_key=request["public_key"],
            proof_signature=request["proof_signature"],
        )
    except (AgentRegistryError, TypeError):
        raise AgentEnrollmentCLIError(
            "The enrollment request was rejected. Check its invitation expiry and one-time use."
        ) from None

    print(json.dumps({
        "status": peer.status,
        "agent_id": peer.agent_id,
        "manager_id": peer.manager_id,
        "display_name": peer.display_name,
        "fingerprint": peer.fingerprint,
        "administrator_approval_required": True,
    }, sort_keys=True))
    return 0


def _issue_certificate(
    state_directory: Path,
    *,
    agent_id: str,
    ttl_seconds: int,
) -> int:
    database_path = state_directory / "agents.sqlite3"
    try:
        issued = issue_approved_agent_certificate_from_store(
            database_path,
            state_directory=state_directory,
            agent_id=agent_id,
            ttl_seconds=ttl_seconds,
        )
        trust_path = ensure_manager_ca_trust_file(state_directory)
        trust_pem = trust_path.read_bytes()
    except (AgentCertificateError, AgentRegistryError, ManagerCAStoreError):
        raise AgentEnrollmentCLIError(
            "A certificate can be issued only for an approved Agent with valid Manager CA storage."
        ) from None

    export_root = _ensure_private_directory(state_directory / "agent-exports")
    agent_root = _ensure_private_directory(export_root / issued.peer.agent_id)
    export_directory = _ensure_private_directory(
        agent_root / f"certificate-{issued.serial_number:x}"
    )
    certificate_path = export_directory / "agent-client-cert.pem"
    server_ca_path = export_directory / "manager-server-ca.pem"
    _write_new_private_file(certificate_path, issued.certificate_pem)
    _write_new_private_file(server_ca_path, trust_pem)

    certificate = x509.load_pem_x509_certificate(issued.certificate_pem)
    print(json.dumps({
        "status": "issued",
        "manager_id": issued.peer.manager_id,
        "agent_id": issued.peer.agent_id,
        "fingerprint": issued.peer.fingerprint,
        "certificate_path": str(certificate_path),
        "server_ca_path": str(server_ca_path),
        "certificate_serial": format(issued.serial_number, "x"),
        "certificate_not_after": issued.not_after_epoch,
        "certificate_sha256": certificate.fingerprint(hashes.SHA256()).hex(),
        "private_key_exported": False,
    }, sort_keys=True))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-agent-enroll",
        description=(
            "Create a local Agent identity, prepare a one-time pairing request, "
            "complete it on the receiving Manager, and issue a certificate after approval."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    identity = subparsers.add_parser("identity", help="manage this host's local Agent identity")
    identity_commands = identity.add_subparsers(dest="identity_command", required=True)
    identity_create = identity_commands.add_parser(
        "create",
        help="create a local Ed25519 identity once",
    )
    identity_create.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"),
    )
    identity_rotate = identity_commands.add_parser(
        "rotate",
        help="replace the local Ed25519 identity while preserving the previous private key",
    )
    identity_rotate.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"),
    )
    identity_rotate.add_argument(
        "--confirm",
        action="store_true",
        help="confirm that future pairings on this host will use a new Agent identity",
    )

    prepare = subparsers.add_parser(
        "prepare",
        help="prepare a one-use enrollment request on the initiating host",
    )
    prepare.add_argument("--state-dir", default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"))
    prepare.add_argument(
        "--manager-id",
        required=True,
        help="Manager ID shown with the receiving Manager invitation",
    )
    prepare.add_argument(
        "--display-name",
        required=True,
        help="short operator-readable name for this Agent",
    )
    prepare.add_argument(
        "--output",
        help="private request path; defaults to agent-identity/enrollment-request.json",
    )
    prepare.add_argument(
        "--token-file",
        help="optional owner-only file containing the one-time invitation token",
    )

    accept = subparsers.add_parser(
        "accept",
        help="consume an enrollment request on the receiving Manager",
    )
    accept.add_argument("--state-dir", default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"))
    accept.add_argument(
        "--request-file",
        required=True,
        help="private mode-0600 enrollment request JSON",
    )

    issue = subparsers.add_parser(
        "issue-certificate",
        help="issue a client certificate for an approved Agent",
    )
    issue.add_argument("--state-dir", default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"))
    issue.add_argument("--agent-id", required=True)
    issue.add_argument(
        "--ttl-seconds",
        type=int,
        default=DEFAULT_AGENT_CERTIFICATE_TTL_SECONDS,
        help="client-certificate lifetime from 3600 to 7776000 seconds (default: 30 days)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "identity" and args.identity_command == "create":
            return _identity_create(_state_directory(args.state_dir))
        if args.command == "identity" and args.identity_command == "rotate":
            return _identity_rotate(
                _state_directory(args.state_dir),
                confirm=args.confirm,
            )
        state_directory = _state_directory(args.state_dir)
        if args.command == "prepare":
            return _prepare_request(
                state_directory,
                manager_id=args.manager_id,
                display_name=args.display_name,
                output_path=args.output,
                token_file=args.token_file,
            )
        if args.command == "accept":
            return _accept_request(state_directory, args.request_file)
        if args.command == "issue-certificate":
            return _issue_certificate(
                state_directory,
                agent_id=args.agent_id,
                ttl_seconds=args.ttl_seconds,
            )
    except (
        AgentEnrollmentCLIError,
        AgentCertificateError,
        AgentRegistryError,
        ManagerCAStoreError,
        OSError,
        ValueError,
    ) as exc:
        print(f"WaterWall Manager Agent enrollment failed: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
