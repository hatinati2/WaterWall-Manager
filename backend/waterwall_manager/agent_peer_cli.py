"""Local provisioning for fixed-destination outbound Manager peer profiles.

The command copies already-issued credentials into the Manager's private state
directory. It does not enroll peers, export keys, open sockets, or alter firewall
or WaterWall configuration.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from waterwall_manager.agents.peer_profiles import (
    AgentPeerProfileError,
    _private_directory,
    _read_source_file,
    configure_outbound_agent_peer_profile,
    list_outbound_agent_peer_profiles,
    public_outbound_agent_peer_profile,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waterwall-manager-agent-peer",
        description="Provision fixed outbound Manager peer profiles from already-issued credentials.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    configure = subparsers.add_parser(
        "configure",
        help="install one fixed outbound peer profile (profile IDs are immutable)",
    )
    configure.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"),
        help="private Manager state directory",
    )
    configure.add_argument("--remote-manager-id", required=True)
    configure.add_argument("--remote-agent-id", required=True)
    configure.add_argument(
        "--remote-role",
        dest="local_role",
        choices=("client", "server"),
        required=True,
        help="Core endpoint role assigned to the remote Manager",
    )
    configure.add_argument("--host", required=True, help="explicit peer IP address or DNS name")
    configure.add_argument("--port", type=int, required=True)
    configure.add_argument("--server-name", required=True, help="TLS hostname/IP expected in the peer certificate")
    configure.add_argument("--client-certificate-file", required=True)
    configure.add_argument("--client-private-key-file", required=True)
    configure.add_argument(
        "--server-ca-file",
        help="remote Manager server CA certificate; omit only for a publicly trusted server certificate",
    )
    configure.add_argument("--profile-id", help="optional canonical UUID; generated when omitted")

    listing = subparsers.add_parser("list", help="list safe metadata for installed outbound profiles")
    listing.add_argument(
        "--state-dir",
        default=os.environ.get("WATERWALL_MANAGER_STATE_DIR"),
        help="private Manager state directory",
    )
    return parser


def _state_directory(value: str | None) -> Path:
    if not value:
        raise AgentPeerProfileError(
            "Set WATERWALL_MANAGER_STATE_DIR or pass --state-dir to the private Manager state directory."
        )
    return _private_directory(value)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        state_directory = _state_directory(args.state_dir)
        if args.command == "configure":
            certificate = _read_source_file(
                args.client_certificate_file,
                max_bytes=64 * 1024,
            )
            private_key = _read_source_file(
                args.client_private_key_file,
                max_bytes=64 * 1024,
            )
            server_ca = (
                _read_source_file(args.server_ca_file, max_bytes=64 * 1024)
                if args.server_ca_file
                else None
            )
            profile = configure_outbound_agent_peer_profile(
                state_directory,
                remote_manager_id=args.remote_manager_id,
                remote_agent_id=args.remote_agent_id,
                local_role=args.local_role,
                host=args.host,
                port=args.port,
                server_hostname=args.server_name,
                client_certificate_pem=certificate,
                client_private_key_pem=private_key,
                server_ca_pem=server_ca,
                profile_id=args.profile_id,
            )
            print(json.dumps({
                "status": "configured",
                "profile": public_outbound_agent_peer_profile(profile),
                "private_key_exported": False,
                "network_connection_opened": False,
            }, sort_keys=True))
            return 0
        if args.command == "list":
            profiles = list_outbound_agent_peer_profiles(state_directory)
            print(json.dumps({
                "profiles": [public_outbound_agent_peer_profile(item) for item in profiles]
            }, sort_keys=True))
            return 0
    except (OSError, ValueError) as exc:
        print(f"WaterWall Manager outbound peer setup failed: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
