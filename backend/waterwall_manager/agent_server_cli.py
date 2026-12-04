"""Explicit CLI entry point for the read-only and prepare-only Agent mTLS listener."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from waterwall_manager.agents.listener import (
    AgentListenerError,
    start_agent_listener,
)
from waterwall_manager.agents.manager_tls import (
    ManagerTLSContextError,
    build_manager_mtls_server_context,
)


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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-agent-server",
        description=(
            "Start the TLS 1.3 mutual-authenticated Agent listener (read-only v1 plus prepare-only deployment v1). "
            "This command does not enroll peers or change firewall rules."
        ),
    )
    parser.add_argument(
        "--listen-host",
        required=True,
        help="Explicit local IP address to bind (use a VPN/private interface where possible).",
    )
    parser.add_argument(
        "--listen-port",
        required=True,
        type=int,
        help="Explicit TCP port between 1024 and 65535.",
    )
    parser.add_argument(
        "--dns-name",
        action="append",
        default=[],
        help="DNS name Agents will use to verify this Manager; may be supplied more than once.",
    )
    parser.add_argument(
        "--ip-address",
        action="append",
        default=[],
        help="IP address Agents will use to verify this Manager; may be supplied more than once.",
    )
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    try:
        ipaddress.ip_address(args.listen_host)
    except ValueError:
        raise AgentListenerError("--listen-host must be an explicit IP address.") from None
    if not 1024 <= args.listen_port <= 65535:
        raise AgentListenerError("--listen-port must be between 1024 and 65535.")
    if not args.dns_name and not args.ip_address:
        raise AgentListenerError(
            "At least one --dns-name or --ip-address is required for TLS identity verification."
        )
    for value in args.ip_address:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise AgentListenerError("--ip-address contains an invalid IP address.") from None


async def _serve(args: argparse.Namespace, state_directory: Path) -> None:
    identity = build_manager_mtls_server_context(
        state_directory,
        dns_names=tuple(args.dns_name),
        ip_addresses=tuple(args.ip_address),
        certificate_mode="private_ca",
    )
    server = await start_agent_listener(
        state_directory,
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        tls_context=identity.context,
    )
    sockets = server.sockets or []
    actual_address = sockets[0].getsockname() if sockets else (args.listen_host, args.listen_port)
    print(f"Agent mTLS listener active on {actual_address[0]}:{actual_address[1]}")
    print(f"Server certificate fingerprint: {identity.identity.certificate_fingerprint}")
    print(f"Public Manager CA trust file: {identity.client_ca_path}")
    print("Only already-enrolled and approved Agents are accepted.")
    print("No firewall rules are changed. Restrict access to trusted peer addresses.")
    print("Deployment writes are limited to role-scoped prepare and token-bound cancellation.")
    print("No commit, Core activation, service control, shell or arbitrary-path operation is available.")
    async with server:
        await server.serve_forever()


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        _validate_args(args)
        state_directory = _state_directory_from_environment()
        asyncio.run(_serve(args, state_directory))
    except KeyboardInterrupt:
        return 0
    except (AgentListenerError, ManagerTLSContextError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
