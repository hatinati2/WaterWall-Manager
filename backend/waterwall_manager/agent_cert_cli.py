"""Local, one-time provisioning for the Manager-Agent TLS server identity.

This command is intentionally local: it prepares certificate material and a
TLS context but never starts a listener, opens a socket, or changes firewall
or WaterWall tunnel configuration.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from waterwall_manager.agents.ca_store import (
    ManagerCAStoreError,
    _private_directory,
    provision_manager_ca,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)

_MAX_FULLCHAIN_BYTES = 256 * 1024
_MAX_PRIVATE_KEY_BYTES = 64 * 1024
_MANIFEST_NAME = "manager-agent-tls.json"


def _read_secure_input(
    path_value: str,
    *,
    expected_mode: int,
    max_bytes: int,
) -> bytes:
    """Read PEM from a private, service-owned directory without following links."""
    path = Path(path_value)
    if not path.is_absolute():
        raise ValueError("Certificate input paths must be absolute.")
    try:
        if path.resolve(strict=True) != path:
            raise ValueError("Certificate input files must not be symlinks.")
        _private_directory(path.parent)
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except (OSError, RuntimeError, ManagerCAStoreError):
        raise ValueError("A certificate input file or its private directory is unavailable.") from None
    except ValueError:
        raise

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != expected_mode
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > max_bytes
        ):
            raise ValueError("A certificate input file has unsafe ownership, permissions or size.")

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
            raise ValueError("A certificate input file has an invalid size.")
        return data
    finally:
        os.close(descriptor)


def _write_manifest_exclusive(state_directory: Path, payload: dict[str, object]) -> None:
    """Persist non-secret selection metadata exactly once with owner-only access."""
    path = state_directory / _MANIFEST_NAME
    encoded = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        raise ValueError(
            "Manager-Agent TLS configuration already exists or cannot be created."
        ) from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise ValueError("Manager-Agent TLS configuration has unsafe file metadata.")
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    except (OSError, ValueError):
        raise ValueError("Manager-Agent TLS configuration could not be stored safely.") from None
    finally:
        os.close(descriptor)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-agent-cert",
        description=(
            "Prepare the local WaterWall Manager-Agent TLS certificate identity. "
            "This command does not start a network listener."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    configure = subparsers.add_parser(
        "configure",
        help="provision one Manager-Agent TLS certificate identity (one-time operation)",
    )
    configure.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"),
        help="private Manager state directory (defaults to WATERWALL_MANAGER_STATE_DIR)",
    )
    configure.add_argument(
        "--mode",
        choices=("private-ca", "public-certificate"),
        required=True,
        help="private self-signed Manager CA or an already-issued public certificate",
    )
    configure.add_argument(
        "--dns-name",
        action="append",
        default=[],
        help="Manager DNS name to place in the certificate SAN; repeat as needed",
    )
    configure.add_argument(
        "--ip-address",
        action="append",
        default=[],
        help="Manager IPv4/IPv6 address to place in the certificate SAN; repeat as needed",
    )
    configure.add_argument(
        "--fullchain-file",
        help="absolute path to an externally issued fullchain PEM (public-certificate mode)",
    )
    configure.add_argument(
        "--private-key-file",
        help="absolute path to its matching private key PEM (public-certificate mode)",
    )
    return parser


def _configure(args: argparse.Namespace) -> int:
    if not args.state_dir:
        raise ValueError(
            "Set WATERWALL_MANAGER_STATE_DIR or pass --state-dir to the Manager state directory."
        )
    if not args.dns_name and not args.ip_address:
        raise ValueError("Provide at least one --dns-name or --ip-address.")

    try:
        state_directory = _private_directory(args.state_dir)
    except ManagerCAStoreError:
        raise ValueError("Manager state directory is unavailable or not private.") from None

    manifest_path = state_directory / _MANIFEST_NAME
    if os.path.lexists(manifest_path):
        raise ValueError(
            "Manager-Agent TLS identity is already configured; replacement and rotation are not enabled."
        )

    if args.mode == "private-ca":
        if args.fullchain_file or args.private_key_file:
            raise ValueError(
                "--fullchain-file and --private-key-file are valid only in public-certificate mode."
            )
        mode = "private_ca"
        certificate_chain = None
        private_key = None
    else:
        if not args.fullchain_file or not args.private_key_file:
            raise ValueError(
                "public-certificate mode requires both --fullchain-file and --private-key-file."
            )
        fullchain_path = Path(args.fullchain_file)
        key_path = Path(args.private_key_file)
        if fullchain_path == key_path or fullchain_path.parent != key_path.parent:
            raise ValueError(
                "The fullchain and private key must be separate files in the same private directory."
            )
        certificate_chain = _read_secure_input(
            args.fullchain_file,
            expected_mode=0o644,
            max_bytes=_MAX_FULLCHAIN_BYTES,
        )
        private_key = _read_secure_input(
            args.private_key_file,
            expected_mode=0o600,
            max_bytes=_MAX_PRIVATE_KEY_BYTES,
        )
        mode = "domain"

    context = build_manager_mtls_server_context(
        state_directory,
        dns_names=tuple(args.dns_name),
        ip_addresses=tuple(args.ip_address),
        certificate_mode=mode,
        domain_certificate_chain_pem=certificate_chain,
        domain_private_key_pem=private_key,
    )
    manager_ca = provision_manager_ca(state_directory)
    identity = context.identity
    manifest: dict[str, object] = {
        "version": 1,
        "certificate_mode": context.certificate_mode,
        "dns_names": list(identity.dns_names),
        "ip_addresses": list(identity.ip_addresses),
        "server_certificate_fingerprint": identity.certificate_fingerprint,
        "server_certificate_serial": identity.serial_number,
        "server_certificate_not_before": identity.not_before_epoch,
        "server_certificate_not_after": identity.not_after_epoch,
        "agent_client_ca_fingerprint": manager_ca.fingerprint,
    }
    _write_manifest_exclusive(state_directory, manifest)

    result = {
        "status": "prepared",
        "certificate_mode": context.certificate_mode,
        "dns_names": list(identity.dns_names),
        "ip_addresses": list(identity.ip_addresses),
        "server_certificate_fingerprint": identity.certificate_fingerprint,
        "server_certificate_not_after": identity.not_after_epoch,
        "agent_client_ca_fingerprint": manager_ca.fingerprint,
        "listener_enabled": False,
        "private_key_exported": False,
    }
    print(json.dumps(result, sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the local provisioning command and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "configure":
            return _configure(args)
    except (ManagerTLSContextError, ManagerCAStoreError, OSError, ValueError) as exc:
        print(f"WaterWall Manager Agent certificate setup failed: {exc}", file=sys.stderr)
        return 2
    parser.error("Unsupported command.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
