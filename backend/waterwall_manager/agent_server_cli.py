"""Explicit CLI entry point for the TLS 1.3 mutual-authenticated Agent listener."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import ssl
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from waterwall_manager.agents.listener import (
    AgentListenerError,
    start_agent_listener,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)

_CONFIG_NAME = "agent-listener.json"
_MAX_CONFIG_BYTES = 16 * 1024


def _state_directory_from_environment() -> Path:
    configured = os.environ.get("WATERWALL_MANAGER_STATE_DIR", "")
    if not configured:
        raise AgentListenerError("WATERWALL_MANAGER_STATE_DIR is not configured.")
    path = Path(configured)
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        raise AgentListenerError("Manager state directory is unavailable.") from None
    if (
        not path.is_absolute()
        or resolved != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise AgentListenerError("Manager state directory is not private and service-owned.")
    return path


def _config_path(state_directory: Path) -> Path:
    return state_directory / _CONFIG_NAME


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AgentListenerError("The Agent listener config contains duplicate JSON keys.")
        result[key] = value
    return result


def _validate_args(args: argparse.Namespace) -> None:
    if not isinstance(getattr(args, "pairing_bootstrap", False), bool):
        raise AgentListenerError("The Agent pairing-bootstrap setting must be boolean.")
    try:
        ipaddress.ip_address(args.listen_host)
    except (ValueError, TypeError):
        raise AgentListenerError("--listen-host must be an explicit IP address.") from None
    if (
        isinstance(args.listen_port, bool)
        or not isinstance(args.listen_port, int)
        or not 1024 <= args.listen_port <= 65535
    ):
        raise AgentListenerError("--listen-port must be between 1024 and 65535.")
    if not isinstance(args.dns_name, list) or not isinstance(args.ip_address, list):
        raise AgentListenerError("TLS identity names have an invalid format.")
    if len(args.dns_name) > 8 or len(args.ip_address) > 8:
        raise AgentListenerError("At most eight DNS names and eight IP addresses are accepted.")
    if not args.dns_name and not args.ip_address:
        raise AgentListenerError(
            "At least one --dns-name or --ip-address is required for TLS identity verification."
        )
    for value in args.dns_name:
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 253
            or value != value.strip()
            or any(character.isspace() for character in value)
        ):
            raise AgentListenerError("--dns-name contains an invalid DNS name.")
    for value in args.ip_address:
        try:
            ipaddress.ip_address(value)
        except (ValueError, TypeError):
            raise AgentListenerError("--ip-address contains an invalid IP address.") from None
    if len(set(args.dns_name)) != len(args.dns_name) or len(set(args.ip_address)) != len(
        args.ip_address
    ):
        raise AgentListenerError("Duplicate TLS identity names are not accepted.")


def _config_document(args: argparse.Namespace) -> dict[str, Any]:
    pairing_bootstrap = getattr(
        args,
        "pairing_bootstrap",
        getattr(args, "allow_pairing_bootstrap", False),
    )
    if not isinstance(pairing_bootstrap, bool):
        raise AgentListenerError("The Agent pairing-bootstrap setting must be boolean.")
    return {
        "version": 1,
        "listen_host": args.listen_host,
        "listen_port": args.listen_port,
        "dns_names": list(args.dns_name),
        "ip_addresses": list(args.ip_address),
        "pairing_bootstrap": pairing_bootstrap,
    }


def _read_private_config(state_directory: Path) -> argparse.Namespace:
    path = _config_path(state_directory)
    try:
        if path.resolve(strict=True) != path:
            raise AgentListenerError("The Agent listener config must not be a symlink.")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except AgentListenerError:
        raise
    except (OSError, RuntimeError):
        raise AgentListenerError(
            "The Agent listener config is missing or cannot be opened safely."
        ) from None

    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size <= 0
            or info.st_size > _MAX_CONFIG_BYTES
        ):
            raise AgentListenerError(
                "The Agent listener config must be a regular service-owned mode-0600 file."
            )
        chunks: list[bytes] = []
        remaining = _MAX_CONFIG_BYTES + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 4096))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) != info.st_size or len(raw) > _MAX_CONFIG_BYTES:
            raise AgentListenerError("The Agent listener config has an invalid size.")
    finally:
        os.close(descriptor)

    try:
        payload = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError):
        raise AgentListenerError("The Agent listener config is not valid JSON.") from None
    expected = {"version", "listen_host", "listen_port", "dns_names", "ip_addresses"}
    allowed = expected | {"pairing_bootstrap"}
    if not isinstance(payload, dict) or set(payload) not in (expected, allowed):
        raise AgentListenerError("The Agent listener config has an unexpected shape.")
    if payload.get("version") != 1 or isinstance(payload.get("version"), bool):
        raise AgentListenerError("The Agent listener config version is unsupported.")
    if (
        not isinstance(payload.get("listen_host"), str)
        or not isinstance(payload.get("listen_port"), int)
        or isinstance(payload.get("listen_port"), bool)
        or not isinstance(payload.get("dns_names"), list)
        or not isinstance(payload.get("ip_addresses"), list)
        or any(not isinstance(value, str) for value in payload["dns_names"])
        or any(not isinstance(value, str) for value in payload["ip_addresses"])
        or not isinstance(payload.get("pairing_bootstrap", False), bool)
    ):
        raise AgentListenerError("The Agent listener config contains invalid field types.")

    args = argparse.Namespace(
        listen_host=payload["listen_host"],
        listen_port=payload["listen_port"],
        dns_name=payload["dns_names"],
        ip_address=payload["ip_addresses"],
        pairing_bootstrap=payload.get("pairing_bootstrap", False),
    )
    _validate_args(args)
    return args


def _write_private_config(state_directory: Path, args: argparse.Namespace, *, replace: bool) -> int:
    path = _config_path(state_directory)
    if path.exists() or path.is_symlink():
        if not replace:
            raise AgentListenerError(
                "An Agent listener config already exists; use --replace-config after stopping the service."
            )
        # Reconfiguration is allowed only over a known-valid, service-owned config.
        _read_private_config(state_directory)
    elif replace:
        raise AgentListenerError("--replace-config requires an existing valid listener config.")

    encoded = (
        json.dumps(_config_document(args), sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")
    if len(encoded) > _MAX_CONFIG_BYTES:
        raise AgentListenerError("The Agent listener config exceeds its size limit.")

    descriptor = -1
    temporary_path: Path | None = None
    created_new = False
    try:
        if replace:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".agent-listener.",
                suffix=".tmp",
                dir=state_directory,
            )
            temporary_path = Path(temporary_name)
            os.fchmod(descriptor, 0o600)
        else:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            created_new = True
        view = memoryview(encoded)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1

        if replace:
            if temporary_path is None:
                raise AgentListenerError("The private config staging file is unavailable.")
            # Refuse a symlink or non-regular destination immediately before replacement.
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
            ):
                raise AgentListenerError("The existing Agent listener config has unsafe metadata.")
            os.replace(temporary_path, path)
            temporary_path = None

        directory_descriptor = os.open(
            state_directory,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    except (OSError, AgentListenerError):
        if descriptor >= 0:
            os.close(descriptor)
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except OSError:
                pass
        if created_new and not replace:
            try:
                path.unlink()
            except OSError:
                pass
        raise AgentListenerError("The private Agent listener config could not be stored safely.") from None

    print(json.dumps({
        "status": "configured",
        "config_path": str(path),
        "listen_host": args.listen_host,
        "listen_port": args.listen_port,
        "dns_names": args.dns_name,
        "ip_addresses": args.ip_address,
        "file_mode": "0600",
        "listener_started": False,
        "service_enabled": False,
        "firewall_changed": False,
    }, sort_keys=True))
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-agent-server",
        description=(
            "Configure or start the TLS 1.3 mutual-authenticated Agent listener "
            "(read-only v1 plus owner-bound deployment operations). "
            "No firewall rules are changed."
        ),
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--write-config",
        action="store_true",
        help="validate and store a private config without starting the listener",
    )
    mode.add_argument(
        "--config-file",
        action="store_true",
        help="start from the fixed private agent-listener.json in the Manager state directory",
    )
    parser.add_argument(
        "--replace-config",
        action="store_true",
        help="replace an existing valid config; stop the Agent listener service first",
    )
    parser.add_argument(
        "--listen-host",
        help="explicit local IP address to bind (use a VPN/private interface where possible)",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        help="explicit TCP port between 1024 and 65535",
    )
    parser.add_argument(
        "--allow-pairing-bootstrap",
        action="store_true",
        help="allow only the bounded one-time enrollment operation without a client certificate",
    )
    parser.add_argument(
        "--dns-name",
        action="append",
        default=[],
        help="DNS name Agents will use to verify this Manager; may be supplied more than once",
    )
    parser.add_argument(
        "--ip-address",
        action="append",
        default=[],
        help="IP address Agents will use to verify this Manager; may be supplied more than once",
    )
    return parser


async def _serve(args: argparse.Namespace, state_directory: Path) -> None:
    identity = build_manager_mtls_server_context(
        state_directory,
        dns_names=tuple(args.dns_name),
        ip_addresses=tuple(args.ip_address),
        certificate_mode="private_ca",
    )
    if getattr(args, "pairing_bootstrap", False):
        identity.context.verify_mode = ssl.CERT_OPTIONAL
    server = await start_agent_listener(
        state_directory,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        tls_context=identity.context,
        allow_pairing_bootstrap=getattr(args, "pairing_bootstrap", False),
    )
    sockets = server.sockets or []
    actual_address = sockets[0].getsockname() if sockets else (args.listen_host, args.listen_port)
    print(f"Agent mTLS listener active on {actual_address[0]}:{actual_address[1]}")
    print(f"Server certificate fingerprint: {identity.identity.certificate_fingerprint}")
    print(f"Public Manager CA trust file: {identity.client_ca_path}")
    print("Only already-enrolled and approved Agents are accepted.")
    print("No firewall rules are changed. Restrict access to trusted peer addresses.")
    print("Deployment writes are limited to role-scoped owner-bound operations.")
    async with server:
        await server.serve_forever()


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        state_directory = _state_directory_from_environment()
        if args.write_config:
            if args.config_file or args.listen_host is None or args.listen_port is None:
                raise AgentListenerError(
                    "--write-config requires --listen-host and --listen-port only."
                )
            _validate_args(args)
            return _write_private_config(
                state_directory,
                args,
                replace=args.replace_config,
            )
        if args.replace_config:
            raise AgentListenerError("--replace-config is valid only with --write-config.")
        if args.config_file:
            if (
                args.listen_host is not None
                or args.listen_port is not None
                or args.dns_name
                or args.ip_address
            ):
                raise AgentListenerError("--config-file cannot be combined with inline listener settings.")
            args = _read_private_config(state_directory)
        else:
            if args.listen_host is None or args.listen_port is None:
                raise AgentListenerError(
                    "Provide --listen-host and --listen-port, or use --config-file."
                )
            _validate_args(args)
        asyncio.run(_serve(args, state_directory))
    except KeyboardInterrupt:
        return 0
    except (AgentListenerError, ManagerTLSContextError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
