"""Cross-check the two ends of a WaterWall tunnel without changing either host.

This is a documentation-level validator. It verifies both local graph documents
and explicitly mapped client/server node pairs; it never writes or deploys files.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import re
import uuid as uuidlib
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from waterwall_manager.graph_validator import (
    GraphValidationError,
    _router_targets,
    validate_config_graph,
)

CLIENT_SERVER_PAIRS = {
    "AuthenticationClient": "AuthenticationServer",
    "HalfDuplexClient": "HalfDuplexServer",
    "PingClient": "PingServer",
    "Ping6Client": "Ping6Server",
    "ReverseClient": "ReverseServer",
    "TcpConnector": "TcpListener",
    "TcpUdpConnector": "TcpUdpListener",
    "TesterClient": "TesterServer",
    "SpeedTestClient": "SpeedTestServer",
    "Bgp4Client": "Bgp4Server",
    "ConnectionStripeClient": "ConnectionStripeServer",
    "PacketsToStream": "StreamToPackets",
    "RtmpClient": "RtmpServer",
    "EnetClient": "EnetServer",
    "GnsClient": "GnsServer",
    "ObfuscatorClient": "ObfuscatorServer",
    "EncryptionClient": "EncryptionServer",
    "MuxClient": "MuxServer",
    "HeaderClient": "HeaderServer",
    "TlsClient": "TlsServer",
    "RealityClient": "RealityServer",
    "QuicClient": "QuicServer",
    "KcpClient": "KcpServer",
    "UdpOverTcpClient": "UdpOverTcpServer",
    "HttpClient": "HttpServer",
    "KeepAliveClient": "KeepAliveServer",
    "ConnectionFisherClient": "ConnectionFisherServer",
    "Socks5Client": "Socks5Server",
    "VlessClient": "VlessServer",
    "WireGuardClient": "WireGuardServer",
    "VmessClient": "VmessServer",
    "TrojanClient": "TrojanServer",
}

# Transport connector/listener pairs are accepted for explicit type checks, but
# are optional mappings: one endpoint can contain connectors/listeners for
# local application paths as well as the inter-endpoint transport.
OPTIONAL_TRANSPORT_CLIENT_TYPES = {"TcpConnector", "TcpUdpConnector"}

ALGORITHM_ALIASES = {
    "chacha20-poly1305": "chacha20-poly1305",
    "chacha20poly1305": "chacha20-poly1305",
    "chacha20": "chacha20-poly1305",
    "chacha": "chacha20-poly1305",
    "aes-gcm": "aes-256-gcm",
    "aes256gcm": "aes-256-gcm",
    "aes-256-gcm": "aes-256-gcm",
    "aes256-gcm": "aes-256-gcm",
    "xchacha20-poly1305": "xchacha20-poly1305",
}

HEADER_PORT_DATA = {
    "src_context->port",
    "line->src_ctx->port",
}
HEADER_PROTOCOL_DATA = {
    "src_context->protocol",
    "line->src_ctx->protocol",
    "dest_context->protocol",
    "line->dest_ctx->protocol",
}
HEADER_LINE_MARK_DATA = "line-mark"
HEADER_PROXY_DATA = {
    "proxy-protocol",
    "proxy-protocol-v1",
    "proxy-protocol-v2",
}
HEADER_DEST_PORT_OVERRIDE = {
    "dest_context->port",
    "line->dest_ctx->port",
}
HEADER_DEST_PROTOCOL_OVERRIDE = {
    "dest_context->protocol",
    "line->dest_ctx->protocol",
}
HEADER_LINE_MARK_OVERRIDE = "line-mark"
HEADER_PROXY_OVERRIDE = "proxy-protocol->source-fields"


class PairValidationError(RuntimeError):
    """Raised when a pair-validation dependency is unavailable."""


def _issue(path: str, message: str) -> dict[str, str]:
    return {"path": path, "message": message}


def _named_nodes(document: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    nodes = document.get("nodes")
    if not isinstance(nodes, list):
        return {}, {}

    by_name: dict[str, dict[str, Any]] = {}
    positions: dict[str, int] = {}
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            continue
        name = node.get("name")
        if isinstance(name, str) and name and name not in by_name:
            by_name[name] = node
            positions[name] = index
    return by_name, positions


def _check_authentication_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Match one AuthenticationClient credential entry on AuthenticationServer."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Authentication settings are not objects; per-node schema validation is required.",
        )
        return ["AuthenticationClient/AuthenticationServer node-type pairing only"]

    client_name = client_settings.get("name")
    client_secret = client_settings.get("secret")
    auth_clients = server_settings.get("auth-clients")
    if not isinstance(client_name, str) or not client_name:
        add_warning(
            f"{path}.client.name",
            "AuthenticationClient name is not a non-empty string; per-node schema validation is required.",
        )
        return ["AuthenticationClient/AuthenticationServer credential comparison unavailable"]
    if not isinstance(client_secret, str) or not client_secret:
        add_warning(
            f"{path}.client.secret",
            "AuthenticationClient secret is not a non-empty string; per-node schema validation is required.",
        )
        return ["AuthenticationClient/AuthenticationServer credential comparison unavailable"]
    if not isinstance(auth_clients, list):
        add_warning(
            f"{path}.server.auth-clients",
            "AuthenticationServer auth-clients is not an array; per-node schema validation is required.",
        )
        return ["AuthenticationClient/AuthenticationServer credential comparison unavailable"]

    matches = [
        item for item in auth_clients
        if isinstance(item, dict) and item.get("name") == client_name
    ]
    if not matches:
        add_error(
            f"{path}.credentials.name",
            "AuthenticationClient name must match an entry in AuthenticationServer auth-clients.",
        )
        return ["AuthenticationClient name matched against server auth-clients"]
    if len(matches) != 1:
        add_error(
            f"{path}.credentials.name",
            "AuthenticationClient name must identify exactly one AuthenticationServer auth-clients entry.",
        )
        return ["AuthenticationClient name matched against server auth-clients"]

    server_secret = matches[0].get("secret")
    if not isinstance(server_secret, str) or not server_secret:
        add_warning(
            f"{path}.server.auth-clients.secret",
            "Matched AuthenticationServer secret is not a non-empty string; per-node schema validation is required.",
        )
        return ["AuthenticationClient name matched; secret comparison unavailable"]
    if client_secret != server_secret:
        add_error(
            f"{path}.credentials.secret",
            "AuthenticationClient secret must match the selected AuthenticationServer auth-clients entry.",
        )

    return [
        "AuthenticationClient name matches exactly one AuthenticationServer auth-clients entry",
        "shared Authentication control-plane secret matches",
        "server-side session permissions remain controlled by AuthenticationServer",
    ]


def _check_reverse_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare the shared reverse-link handshake settings documented by WaterWall."""
    client_settings = client_node.get("settings", {})
    server_settings = server_node.get("settings", {})
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Reverse node settings are not objects; per-node schema validation is required.",
        )
        return ["ReverseClient/ReverseServer node-type pairing only"]

    client_length = client_settings.get("reverse-secret-length", 640)
    server_length = server_settings.get("reverse-secret-length", 640)
    if type(client_length) is int and type(server_length) is int:
        if client_length != server_length:
            add_error(
                f"{path}.reverse-secret-length",
                "ReverseClient and ReverseServer must use the same reverse-secret-length.",
            )
    else:
        add_warning(
            f"{path}.reverse-secret-length",
            "Reverse handshake length compatibility requires integer values on both peers.",
        )

    client_has_secret = "reverse-secret" in client_settings
    server_has_secret = "reverse-secret" in server_settings
    if client_has_secret != server_has_secret:
        add_error(
            f"{path}.reverse-secret",
            "ReverseClient and ReverseServer must either both configure reverse-secret or both leave it unset.",
        )
    elif client_has_secret:
        client_secret = client_settings.get("reverse-secret")
        server_secret = server_settings.get("reverse-secret")
        if isinstance(client_secret, str) and isinstance(server_secret, str):
            if client_secret != server_secret:
                add_error(
                    f"{path}.reverse-secret",
                    "ReverseClient and ReverseServer must use the same reverse-secret.",
                )
        else:
            add_warning(
                f"{path}.reverse-secret",
                "Reverse secret compatibility requires string values on both peers.",
            )

    return [
        "shared reverse-secret-length (default 640)",
        "shared optional reverse-secret handshake transformation",
        "Bridge adjacency and SniffRouter reverse-detector settings are not checked by this pair mapping",
    ]


def _check_ping6_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Check Ping6 mode and mirrored inner IPv6 endpoint identifiers."""
    client_settings = client_node.get("settings", {})
    server_settings = server_node.get("settings", {})
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Ping6 settings are not objects; per-node schema validation is required.",
        )
        return ["Ping6Client/Ping6Server node-type pairing only"]

    client_mode = client_settings.get("mode", "direct")
    server_mode = server_settings.get("mode", "direct")
    if not isinstance(client_mode, str) or not isinstance(server_mode, str):
        add_warning(
            f"{path}.mode",
            "Ping6 mode compatibility requires string values on both peers.",
        )
        return ["Ping6 mode comparison unavailable"]
    if client_mode != server_mode:
        add_error(
            f"{path}.mode",
            "Ping6Client and Ping6Server must use the same immutable mode.",
        )
        return ["shared Ping6 mode", "mirrored IPv6 endpoints when ipv6-in-ipv4 mode is selected"]

    if client_mode == "ipv6-in-ipv4":
        mirrored_fields = (
            ("local-ipv6", "peer-ipv6"),
            ("peer-ipv6", "local-ipv6"),
        )
        for client_field, server_field in mirrored_fields:
            client_value = client_settings.get(client_field)
            server_value = server_settings.get(server_field)
            if not isinstance(client_value, str) or not isinstance(server_value, str):
                # The per-node schemas report required/malformed endpoint values.
                continue
            try:
                client_address = ipaddress.IPv6Address(client_value)
                server_address = ipaddress.IPv6Address(server_value)
            except ipaddress.AddressValueError:
                continue
            if client_address != server_address:
                add_error(
                    f"{path}.{client_field}",
                    "Ping6Client and Ping6Server inner IPv6 endpoints must be mirrored across the peers.",
                )

    return [
        "shared immutable Ping6 mode",
        "mirrored local/peer IPv6 endpoint identifiers in ipv6-in-ipv4 mode",
        "local ICMP identifier, sequence and reply settings remain endpoint-local",
    ]


def _check_tester_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare the deterministic test mode and request chunk prefix."""
    client_settings = client_node.get("settings", {})
    server_settings = server_node.get("settings", {})
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Tester settings are not objects; per-node schema validation is required.",
        )
        return ["TesterClient/TesterServer node-type pairing only"]

    client_packet_mode = client_settings.get("packet-mode", False)
    server_packet_mode = server_settings.get("packet-mode", False)
    if type(client_packet_mode) is bool and type(server_packet_mode) is bool:
        if client_packet_mode != server_packet_mode:
            add_error(
                f"{path}.packet-mode",
                "TesterClient and TesterServer must use the same packet-mode value.",
            )
    else:
        add_warning(
            f"{path}.packet-mode",
            "Tester packet-mode compatibility requires JSON boolean values on both peers.",
        )

    client_chunk_count = client_settings.get("chunk-count", 11)
    server_chunk_count = server_settings.get("chunk-count", 11)
    if type(client_chunk_count) is int and type(server_chunk_count) is int:
        if client_chunk_count != server_chunk_count:
            add_error(
                f"{path}.chunk-count",
                "TesterClient and TesterServer must select the same deterministic chunk-count prefix.",
            )
    else:
        add_warning(
            f"{path}.chunk-count",
            "Tester chunk-count compatibility requires JSON integer values on both peers.",
        )

    client_ipv4 = client_settings.get("packet-ipv4")
    server_ipv4 = server_settings.get("packet-ipv4")
    client_has_ipv4 = isinstance(client_ipv4, dict)
    server_has_ipv4 = isinstance(server_ipv4, dict)
    if client_has_ipv4 != server_has_ipv4:
        add_error(
            f"{path}.packet-ipv4",
            "TesterClient and TesterServer must both configure packet-ipv4 or both omit it.",
        )
    elif client_has_ipv4 and server_has_ipv4:
        assert isinstance(client_ipv4, dict) and isinstance(server_ipv4, dict)
        for field in ("source-ip", "dest-ip"):
            left = client_ipv4.get(field)
            right = server_ipv4.get(field)
            if isinstance(left, str) and isinstance(right, str):
                try:
                    equal = ipaddress.IPv4Address(left) == ipaddress.IPv4Address(right)
                except ipaddress.AddressValueError:
                    continue
                if not equal:
                    add_error(
                        f"{path}.packet-ipv4.{field}",
                        f"TesterClient and TesterServer packet-ipv4 {field} must describe the same request envelope.",
                    )
        client_transport = client_ipv4.get("transport", "none")
        server_transport = server_ipv4.get("transport", "none")
        if client_transport != server_transport:
            add_error(
                f"{path}.packet-ipv4.transport",
                "TesterClient and TesterServer packet-ipv4 transport values must match.",
            )
        derived_protocols = {"tcp": 6, "udp": 17, "icmp": 1}
        client_protocol = client_ipv4.get(
            "protocol", derived_protocols.get(client_transport, 253)
        )
        server_protocol = server_ipv4.get(
            "protocol", derived_protocols.get(server_transport, 253)
        )
        if (
            type(client_protocol) is int
            and type(server_protocol) is int
            and client_protocol != server_protocol
        ):
            add_error(
                f"{path}.packet-ipv4.protocol",
                "TesterClient and TesterServer packet-ipv4 protocol values must match.",
            )
        client_worker_affine = client_ipv4.get("worker-affine-flow", False)
        server_worker_affine = server_ipv4.get("worker-affine-flow", False)
        if (
            type(client_worker_affine) is bool
            and type(server_worker_affine) is bool
            and client_worker_affine != server_worker_affine
        ):
            add_error(
                f"{path}.packet-ipv4.worker-affine-flow",
                "TesterClient and TesterServer packet-ipv4 worker-affine-flow values must match.",
            )
        elif type(client_worker_affine) is not bool or type(server_worker_affine) is not bool:
            add_warning(
                f"{path}.packet-ipv4.worker-affine-flow",
                "Tester worker-affine-flow compatibility requires boolean values on both peers.",
            )

    return [
        "shared Tester stream/packet mode",
        "shared deterministic chunk-count prefix",
        "shared synthetic IPv4 request envelope when packet-ipv4 is configured",
        "packet-stateless and payload pacing controls remain directional",
    ]


def _check_ping_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
) -> list[str]:
    """Record the shared ICMPv4 frame contract without comparing directional controls."""
    return [
        "PingClient/PingServer share the documented ICMPv4 frame layout",
        "each peer independently selects its outbound icmp-type and icmp-code",
        "identifier, sequence-start, and send-replies remain endpoint-local",
        "packet-chain placement and capture filters are separate graph/topology concerns",
    ]


def _check_enet_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
) -> list[str]:
    """Record ENet negotiation and endpoint-local settings without false equality checks."""
    return [
        "EnetClient/EnetServer use the native ENet 1.3.18 reliable ordered channel-0 protocol",
        "each application stream uses one ENet connection over a datagram-preserving carrier",
        "the effective send-mtu is negotiated to the smaller peer budget",
        "timeouts, ping intervals, buffers, queue limits, and bandwidth settings remain endpoint-local",
    ]


def _check_gns_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
) -> list[str]:
    """Record GNS pair behavior; its documented settings are not negotiated."""
    return [
        "GnsClient/GnsServer use the native GameNetworkingSockets reliable-message protocol",
        "each application stream uses one GNS connection over a datagram-preserving carrier",
        "send-mtu, send-rate, timeout, and buffer settings are applied independently at each endpoint",
        "GameNetworkingSockets does not negotiate WaterWall node settings between peers",
    ]


def _wireguard_public_key(private_key: Any) -> str | None:
    """Derive a canonical WireGuard public key from a canonical Base64 private key."""
    if not isinstance(private_key, str):
        return None
    try:
        private_bytes = base64.b64decode(private_key, validate=True)
    except (binascii.Error, ValueError):
        return None
    if (
        len(private_bytes) != 32
        or base64.b64encode(private_bytes).decode("ascii") != private_key
    ):
        return None
    try:
        public_bytes = (
            X25519PrivateKey.from_private_bytes(private_bytes)
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
    except ValueError:
        return None
    return base64.b64encode(public_bytes).decode("ascii")


def _check_wireguard_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    server_nodes: dict[str, dict[str, Any]],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Validate static WireGuard peer identity/PSK or connection-mode auth binding."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "WireGuard settings are not objects; per-node schema validation is required.",
        )
        return ["WireGuardClient/WireGuardServer node-type pairing only"]

    client_peers = client_settings.get("peers")
    client_peer: dict[str, Any] | None = None
    if (
        isinstance(client_peers, list)
        and len(client_peers) == 1
        and isinstance(client_peers[0], dict)
    ):
        client_peer = client_peers[0]
    else:
        add_warning(
            f"{path}.client.peers",
            "The WireGuardClient peer entry is unavailable for cross-side checks; per-node schema validation is required.",
        )

    checks = [
        "WireGuardClient peer publickey matches the public key derived from WireGuardServer privatekey",
        "packet mode matches the client's derived public key to exactly one static server peer and checks optional PSK symmetry",
        "connection mode validates the AuthenticationClient reference and rejects static peer/PSK configuration",
        "allowedips, endpoint, mtu, and keepalive remain directional or endpoint-local and are not compared",
    ]

    server_public_key = _wireguard_public_key(server_settings.get("privatekey"))
    if client_peer is not None:
        configured_server_public = client_peer.get("publickey")
        if server_public_key is None or not isinstance(configured_server_public, str):
            add_warning(
                f"{path}.client.peers[0].publickey",
                "The server public-key comparison requires valid canonical 32-byte Base64 key material on both sides.",
            )
        elif not hmac.compare_digest(server_public_key, configured_server_public):
            add_error(
                f"{path}.client.peers[0].publickey",
                "WireGuardClient peer publickey must match the public key derived from WireGuardServer privatekey.",
            )

    mode = server_settings.get("mode")
    if mode == "packet":
        if "auth-client-node-name" in server_settings:
            add_error(
                f"{path}.server.auth-client-node-name",
                "WireGuardServer packet mode must not configure auth-client-node-name.",
            )
        server_peers = server_settings.get("peers")
        if not isinstance(server_peers, list) or not server_peers:
            add_error(
                f"{path}.server.peers",
                "WireGuardServer packet mode requires a non-empty static peers array.",
            )
            return checks

        client_public_key = _wireguard_public_key(client_settings.get("privatekey"))
        if client_public_key is None:
            add_warning(
                f"{path}.client.privatekey",
                "The static peer identity comparison requires a valid canonical 32-byte Base64 client privatekey.",
            )
            return checks

        matching_peers = [
            peer
            for peer in server_peers
            if isinstance(peer, dict)
            and isinstance(peer.get("publickey"), str)
            and hmac.compare_digest(peer["publickey"], client_public_key)
        ]
        if len(matching_peers) != 1:
            add_error(
                f"{path}.server.peers",
                "The WireGuardServer packet-mode peers array must contain exactly one entry for the public key derived from this WireGuardClient privatekey.",
            )
            return checks

        server_peer = matching_peers[0]
        if client_peer is None:
            return checks
        client_has_psk = "presharedkey" in client_peer
        server_has_psk = "presharedkey" in server_peer
        if client_has_psk != server_has_psk:
            add_error(
                f"{path}.presharedkey",
                "WireGuardClient and its matching WireGuardServer static peer must either both configure presharedkey or both omit it.",
            )
        elif client_has_psk:
            client_psk = client_peer.get("presharedkey") if client_peer is not None else None
            server_psk = server_peer.get("presharedkey")
            if not isinstance(client_psk, str) or not isinstance(server_psk, str):
                add_warning(
                    f"{path}.presharedkey",
                    "WireGuard presharedkey comparison requires string values; per-node schema validation is required.",
                )
            elif not hmac.compare_digest(client_psk, server_psk):
                add_error(
                    f"{path}.presharedkey",
                    "WireGuardClient and its matching WireGuardServer static peer must use the same presharedkey.",
                )
        return checks

    if mode == "connection":
        if "peers" in server_settings:
            add_error(
                f"{path}.server.peers",
                "WireGuardServer connection mode must not configure a static peers array.",
            )
        if "presharedkey" in server_settings:
            add_error(
                f"{path}.server.presharedkey",
                "WireGuardServer connection mode must not configure a top-level presharedkey.",
            )
        if client_peer is not None and "presharedkey" in client_peer:
            add_error(
                f"{path}.client.peers[0].presharedkey",
                "WireGuardClient connection-mode peer must omit presharedkey because the server creates dynamic peers without one.",
            )

        auth_name = server_settings.get("auth-client-node-name")
        auth_node = server_nodes.get(auth_name) if isinstance(auth_name, str) else None
        if not isinstance(auth_name, str) or not auth_name:
            add_error(
                f"{path}.server.auth-client-node-name",
                "WireGuardServer connection mode requires a non-empty auth-client-node-name.",
            )
        elif auth_node is None or auth_node.get("type") != "AuthenticationClient":
            add_error(
                f"{path}.server.auth-client-node-name",
                "WireGuardServer connection mode must reference an AuthenticationClient node in the same server_config.",
            )
        add_warning(
            f"{path}.server.auth-client-node-name",
            "Dynamic WireGuard account public keys and wireguard-allowed-ips are supplied by the AuthenticationClient user table and cannot be verified from these config documents.",
        )
        return checks

    add_warning(
        f"{path}.server.mode",
        "WireGuard cross-side checks require server mode 'packet' or 'connection'; per-node schema validation is required.",
    )
    return checks


def _check_half_duplex_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_warning: Any,
) -> list[str]:
    """Document the HalfDuplex pair's dynamically generated wire association."""
    return [
        "HalfDuplexClient/HalfDuplexServer node-type pairing",
        "the server matches the two transport halves using the generated 17-byte intro and pair ID",
        "no static setting equality is required by the documented pair",
    ]


def _check_speedtest_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
) -> list[str]:
    """Record that SpeedTest parameters are negotiated in the client HELLO."""
    return [
        "SpeedTestClient/SpeedTestServer node-type pairing",
        "per-test mode, direction, duration, payload and pacing are supplied by the client HELLO",
        "server reporting interval and output settings remain endpoint-local",
    ]


def _check_encryption_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Validate shared WaterWall AEAD settings for normal-line and packet modes."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Encryption settings are not objects; per-node schema validation is required.",
        )
        return ["EncryptionClient/EncryptionServer node-type pairing only"]

    settings_by_side = {
        "client": client_settings,
        "server": server_settings,
    }
    effective: dict[str, dict[str, Any]] = {}

    for side, settings in settings_by_side.items():
        side_values: dict[str, Any] = {}
        packet_mode = settings.get("packet-mode", False)
        if type(packet_mode) is not bool:
            add_error(
                f"{path}.{side}.packet-mode",
                f"Encryption{side.title()} packet-mode must be a JSON boolean.",
            )
            packet_mode = None
        side_values["packet-mode"] = packet_mode

        algorithm_fields = [
            field for field in ("algorithm", "method") if field in settings
        ]
        if len(algorithm_fields) == 2:
            add_error(
                f"{path}.{side}.algorithm",
                f"Encryption{side.title()} must not configure both algorithm and its method compatibility alias.",
            )

        raw_algorithm = settings.get(
            "algorithm",
            settings.get("method"),
        )
        if raw_algorithm is None and not any(
            field in settings for field in ("algorithm", "method")
        ):
            raw_algorithm = (
                "xchacha20-poly1305"
                if packet_mode is True
                else "chacha20-poly1305"
            )

        algorithm: Any = None
        if type(raw_algorithm) is int:
            algorithm = raw_algorithm
            add_warning(
                f"{path}.{side}.algorithm",
                f"Encryption{side.title()} uses a numeric algorithm enum; its meaning must be confirmed against the exact installed WaterWall build.",
            )
        elif isinstance(raw_algorithm, str) and raw_algorithm:
            normalized = raw_algorithm.casefold()
            if packet_mode is True:
                if normalized == "xchacha20-poly1305":
                    algorithm = "xchacha20-poly1305"
                else:
                    add_error(
                        f"{path}.{side}.algorithm",
                        "Encryption packet mode accepts only the documented xchacha20-poly1305 algorithm string.",
                    )
            else:
                algorithm = ALGORITHM_ALIASES.get(normalized)
                if algorithm not in {"chacha20-poly1305", "aes-256-gcm"}:
                    add_error(
                        f"{path}.{side}.algorithm",
                        "Normal-line Encryption accepts ChaCha20-Poly1305 or AES-256-GCM; XChaCha20-Poly1305 is packet-mode only.",
                    )
                    algorithm = None
        else:
            add_error(
                f"{path}.{side}.algorithm",
                f"Encryption{side.title()} algorithm must be a documented string or integer enum.",
            )
        side_values["algorithm"] = algorithm

        password = settings.get("password")
        password_bytes: bytes | None = None
        if not isinstance(password, str) or not password:
            add_error(
                f"{path}.{side}.password",
                f"Encryption{side.title()} password must be a non-empty string.",
            )
        else:
            try:
                password_bytes = password.encode("utf-8")
            except UnicodeEncodeError:
                add_error(
                    f"{path}.{side}.password",
                    f"Encryption{side.title()} password must be valid UTF-8.",
                )
                password_bytes = None

        salt = settings.get("salt", "waterwall-encryption")
        salt_bytes: bytes | None = None
        if not isinstance(salt, str):
            add_error(
                f"{path}.{side}.salt",
                f"Encryption{side.title()} salt must be a string.",
            )
        else:
            try:
                salt_bytes = salt.encode("utf-8")
            except UnicodeEncodeError:
                add_error(
                    f"{path}.{side}.salt",
                    f"Encryption{side.title()} salt must be valid UTF-8.",
                )
                salt_bytes = None
            if salt_bytes is not None and len(salt_bytes) > 32:
                add_error(
                    f"{path}.{side}.salt",
                    f"Encryption{side.title()} salt must not exceed 32 UTF-8 bytes.",
                )

        kdf_iterations = settings.get("kdf-iterations", 12000)
        if (
            type(kdf_iterations) is not int
            or not 1 <= kdf_iterations <= 1_000_000
        ):
            add_error(
                f"{path}.{side}.kdf-iterations",
                f"Encryption{side.title()} kdf-iterations must be a JSON integer from 1 through 1000000.",
            )
            valid_kdf: int | None = None
        else:
            valid_kdf = kdf_iterations

        if (
            packet_mode is not True
            and valid_kdf is not None
            and valid_kdf > 1
            and password_bytes is not None
            and len(password_bytes) > 32
        ):
            add_error(
                f"{path}.{side}.password",
                "Normal-line Encryption passwords must not exceed 32 UTF-8 bytes when kdf-iterations is greater than 1.",
            )

        if packet_mode is True:
            if "max-frame-size" in settings:
                add_error(
                    f"{path}.{side}.max-frame-size",
                    "max-frame-size is a normal-line setting and is rejected in packet mode.",
                )
            frame_size: int | None = None
        else:
            frame_size_value = settings.get("max-frame-size", 16356)
            if (
                type(frame_size_value) is not int
                or not 1 <= frame_size_value <= 16356
            ):
                add_error(
                    f"{path}.{side}.max-frame-size",
                    f"Encryption{side.title()} max-frame-size must be a JSON integer from 1 through 16356.",
                )
                frame_size = None
            else:
                frame_size = frame_size_value

        side_values.update(
            {
                "password": password if isinstance(password, str) else None,
                "salt": salt if isinstance(salt, str) else None,
                "kdf-iterations": valid_kdf,
                "max-frame-size": frame_size,
                "salt-valid": salt_bytes is not None and len(salt_bytes) <= 32,
                "password-valid": password_bytes is not None and bool(password),
            }
        )
        effective[side] = side_values

        if algorithm == "aes-256-gcm":
            add_warning(
                f"{path}.{side}.algorithm",
                "AES-256-GCM startup support depends on the crypto backend in the installed WaterWall build; confirm it with the target binary.",
            )

    client = effective["client"]
    server = effective["server"]

    client_packet = client["packet-mode"]
    server_packet = server["packet-mode"]
    if (
        client_packet is not None
        and server_packet is not None
        and client_packet != server_packet
    ):
        add_error(
            f"{path}.packet-mode",
            "EncryptionClient and EncryptionServer must use the same packet-mode value.",
        )

    if (
        client_packet is not None
        and server_packet is not None
        and client_packet == server_packet
    ):
        client_algorithm = client["algorithm"]
        server_algorithm = server["algorithm"]
        if (
            type(client_algorithm) is int
            or type(server_algorithm) is int
        ):
            if client_algorithm != server_algorithm:
                add_warning(
                    f"{path}.algorithm",
                    "At least one peer uses a numeric WaterWall algorithm enum. This validator cannot map that enum to its textual algorithm without the exact installed binary, so algorithm compatibility requires runtime confirmation.",
                )
        elif (
            client_algorithm is not None
            and server_algorithm is not None
            and client_algorithm != server_algorithm
        ):
            add_error(
                f"{path}.algorithm",
                "The effective encryption algorithms are not compatible.",
            )
        if (
            client["password-valid"]
            and server["password-valid"]
            and client["password"] != server["password"]
        ):
            add_error(
                f"{path}.password",
                "EncryptionClient and EncryptionServer must use the same password.",
            )
        if (
            client["salt-valid"]
            and server["salt-valid"]
            and client["salt"] != server["salt"]
        ):
            add_error(
                f"{path}.salt",
                "EncryptionClient and EncryptionServer must use the same salt.",
            )
        if (
            client["kdf-iterations"] is not None
            and server["kdf-iterations"] is not None
            and client["kdf-iterations"] != server["kdf-iterations"]
        ):
            add_error(
                f"{path}.kdf-iterations",
                "EncryptionClient and EncryptionServer must use the same kdf-iterations.",
            )

        if client_packet is True:
            checks = [
                "shared password, salt and KDF iterations",
                "packet-mode and XChaCha20-Poly1305 compatibility",
                "packet-mode AEAD settings validated",
            ]
            add_warning(
                f"{path}.packet-mode",
                "Packet mode encrypts complete IPv4 TCP/UDP packets; it does not infer packet mode from neighboring adapters, authenticate mutable IP/transport fields or reject replay. Confirm that both nodes receive complete supported IPv4 packets.",
            )
        else:
            client_frame = client["max-frame-size"]
            server_frame = server["max-frame-size"]
            if (
                client_frame is not None
                and server_frame is not None
                and client_frame != server_frame
            ):
                add_warning(
                    f"{path}.max-frame-size",
                    "The values differ. WaterWall recommends matching max-frame-size; a receiver rejects encrypted records larger than its configured limit.",
                )
            checks = [
                "shared password, salt and KDF iterations",
                "packet-mode and effective AEAD algorithm",
                "stream frame-size compatibility",
            ]
    else:
        checks = [
            "encryption settings validated independently; pair values cannot be compared while packet-mode is invalid or mismatched"
        ]

    return checks

def _check_connection_stripe_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Enforce only the documented client count versus server group cap."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict):
        add_warning(
            path,
            "ConnectionStripeClient settings are not an object; per-node schema validation is required.",
        )
        return ["ConnectionStripeClient/ConnectionStripeServer node-type pairing only"]
    if server_settings is None:
        server_settings = {}
    elif not isinstance(server_settings, dict):
        add_warning(
            path,
            "ConnectionStripeServer settings are not an object; per-node schema validation is required.",
        )
        return ["ConnectionStripeClient/ConnectionStripeServer node-type pairing only"]

    connections = client_settings.get("connections")
    max_connections = server_settings.get("max-connections", 32)
    if type(connections) is int and type(max_connections) is int:
        if connections > max_connections:
            add_error(
                f"{path}.connections",
                "ConnectionStripeClient connections must not exceed ConnectionStripeServer max-connections.",
            )
    else:
        add_warning(
            f"{path}.connections",
            "ConnectionStripe connection-count compatibility requires valid integer settings on both peers.",
        )

    return [
        "client connection count does not exceed server max-connections",
        "receive windows and other tuning settings remain endpoint-local",
    ]


def _check_bgp4_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Check BGP-like frame pairing and disclose the inert compatibility password."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Bgp4Client/Bgp4Server settings are not objects; per-node schema validation is required.",
        )
        return ["Bgp4Client/Bgp4Server node-type pairing only"]

    if "password" in client_settings or "password" in server_settings:
        add_warning(
            f"{path}.password",
            "The BGP4 compatibility password is ignored and provides neither encryption nor authentication.",
        )
    return ["Bgp4Client/Bgp4Server BGP-like stream framing pairing"]


def _check_packets_to_stream_pair(
    packet_node: dict[str, Any],
    stream_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Check heartbeat enablement across the packet/stream bridge pair."""
    packet_settings = packet_node.get("settings")
    stream_settings = stream_node.get("settings")
    if not isinstance(packet_settings, dict):
        packet_settings = {}
    if not isinstance(stream_settings, dict):
        stream_settings = {}

    packet_sensitive = packet_settings.get("sensitive-mode", False)
    stream_sensitive = stream_settings.get("sensitive-mode", False)
    if type(packet_sensitive) is bool and type(stream_sensitive) is bool:
        if packet_sensitive != stream_sensitive:
            add_error(
                f"{path}.sensitive-mode",
                "PacketsToStream and StreamToPackets must agree on sensitive-mode heartbeat handling.",
            )
    else:
        add_warning(
            f"{path}.sensitive-mode",
            "Packet bridge heartbeat compatibility requires boolean sensitive-mode settings on both nodes.",
        )

    return ["shared sensitive-mode heartbeat enablement"]


def _check_rtmp_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare the RTMP application and stream names used by both peers."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "RTMP settings are not objects; per-node schema validation is required.",
        )
        return ["RtmpClient/RtmpServer node-type pairing only"]

    for key, default in (("app", "waterwall"), ("stream", "tunnel")):
        client_value = client_settings.get(key, default)
        server_value = server_settings.get(key, default)
        if isinstance(client_value, str) and isinstance(server_value, str):
            if client_value != server_value:
                add_error(
                    f"{path}.{key}",
                    f"RtmpClient and RtmpServer must use the same {key} name.",
                )
        else:
            add_warning(
                f"{path}.{key}",
                f"RTMP {key} compatibility requires valid strings on both peers.",
            )

    return ["shared RTMP application name", "shared RTMP stream name"]


def _check_obfuscator_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare the shared Obfuscator transformation settings."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Obfuscator settings are not objects; per-node schema validation is required.",
        )
        return ["ObfuscatorClient/ObfuscatorServer node-type pairing only"]

    def effective(settings: dict[str, Any], key: str, alias: str | None, default: Any) -> Any:
        if key in settings:
            return settings[key]
        if alias is not None and alias in settings:
            return settings[alias]
        return default

    client_method = client_settings.get("method")
    server_method = server_settings.get("method")
    if client_method != server_method:
        add_error(
            f"{path}.method",
            "ObfuscatorClient and ObfuscatorServer must use the same method.",
        )

    client_key = client_settings.get("xor_key")
    server_key = server_settings.get("xor_key")
    if type(client_key) is int and type(server_key) is int:
        if (client_key & 0xFF) != (server_key & 0xFF):
            add_error(
                f"{path}.xor_key",
                "ObfuscatorClient and ObfuscatorServer must use the same effective 8-bit XOR key.",
            )
    else:
        add_warning(
            f"{path}.xor_key",
            "Obfuscator XOR key compatibility requires valid integer settings on both nodes.",
        )

    client_skip = effective(client_settings, "skip", None, "none")
    server_skip = effective(server_settings, "skip", None, "none")
    if client_skip != server_skip:
        add_error(
            f"{path}.skip",
            "ObfuscatorClient and ObfuscatorServer must use the same skip mode.",
        )

    client_record_header = effective(
        client_settings, "tls_record_header", "tls_header", False
    )
    server_record_header = effective(
        server_settings, "tls_record_header", "tls_header", False
    )
    if client_record_header != server_record_header:
        add_error(
            f"{path}.tls_record_header",
            "ObfuscatorClient and ObfuscatorServer must agree on TLS-like record-header framing.",
        )

    return [
        "shared XOR method",
        "byte-normalized XOR key",
        "shared clear-header skip mode",
        "TLS-like record-header framing",
    ]


def _check_header_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare HeaderClient payload mode with the exact HeaderServer reader mode."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Header settings are not objects; per-node schema validation is required.",
        )
        return ["HeaderClient/HeaderServer node-type pairing only"]

    data = client_settings.get("data")
    override = server_settings.get("override")
    checks: list[str] = []
    expected_mode: str | None = None

    if "mark" in client_settings and data != HEADER_LINE_MARK_DATA:
        add_error(
            f"{path}.client.mark",
            "HeaderClient mark is accepted only when data is exactly line-mark.",
        )

    if type(data) is int:
        if not 1 <= data <= 65535:
            add_error(
                f"{path}.client.data",
                "A numeric HeaderClient data port must be an integer from 1 through 65535.",
            )
        elif data < 10:
            add_error(
                f"{path}.client.data",
                "HeaderServer rejects decoded WaterWall port headers below 10.",
            )
        else:
            expected_mode = "port"
            checks.append("WaterWall two-byte destination-port header")
    elif isinstance(data, str):
        if data in HEADER_PORT_DATA:
            expected_mode = "port"
            checks.append("WaterWall two-byte destination-port header")
            add_warning(
                f"{path}.client.data",
                "HeaderServer rejects decoded port values below 10; the runtime source port must be at least 10.",
            )
        elif data in HEADER_PROTOCOL_DATA:
            expected_mode = "protocol"
            checks.append("WaterWall one-byte TCP/UDP protocol header")
            add_warning(
                f"{path}.client.data",
                "The one-byte protocol header carries TCP/UDP selection only; it does not frame UDP datagrams or carry datagram lengths.",
            )
        elif data == HEADER_LINE_MARK_DATA:
            expected_mode = "line-mark"
            checks.append("WaterWall 16-byte line-mark header")
            mark = client_settings.get("mark")
            if mark is None:
                add_warning(
                    f"{path}.client.mark",
                    "Without an explicit mark, HeaderClient requires the incoming line to already have a mark; a missing inherited mark closes the line.",
                )
            elif not isinstance(mark, str) or re.fullmatch(r"[0-9A-Fa-f]{32}", mark) is None:
                add_error(
                    f"{path}.client.mark",
                    "HeaderClient line-mark must contain exactly 32 hexadecimal characters.",
                )
            else:
                checks.append("HeaderClient static 16-byte line mark format")
        elif data in HEADER_PROXY_DATA:
            expected_mode = "proxy"
            checks.append("HAProxy PROXY protocol v1/v2 header")
            frontend_ipv4 = client_settings.get("frontend-ipv4")
            parsed_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
            if not isinstance(frontend_ipv4, str) or not frontend_ipv4:
                add_error(
                    f"{path}.client.frontend-ipv4",
                    "HeaderClient PROXY protocol mode requires a valid frontend-ipv4 address.",
                )
            else:
                try:
                    parsed_ip = ipaddress.ip_address(frontend_ipv4)
                except ValueError:
                    add_error(
                        f"{path}.client.frontend-ipv4",
                        "HeaderClient PROXY protocol frontend-ipv4 must be an IPv4 address.",
                    )
                else:
                    if not isinstance(parsed_ip, ipaddress.IPv4Address):
                        add_error(
                            f"{path}.client.frontend-ipv4",
                            "HeaderClient PROXY protocol frontend-ipv4 must be an IPv4 address.",
                        )
                    elif parsed_ip.is_unspecified:
                        add_error(
                            f"{path}.client.frontend-ipv4",
                            "HeaderClient PROXY protocol frontend-ipv4 must identify the client-facing IPv4 address, not a wildcard address.",
                        )
                    else:
                        checks.append("HeaderClient frontend IPv4 literal")
            add_warning(
                f"{path}.client.frontend-ipv4",
                "The configured frontend IPv4 cannot be verified against the real public/NAT address from config files alone; it must be the address clients actually reach.",
            )
            add_warning(
                f"{path}.proxy-protocol",
                "HeaderServer accepts only PROXY TCP4 source fields; confirm the HeaderClient source context is IPv4. Non-IPv4 sources produce PROXY UNKNOWN/LOCAL forms that this HeaderServer rejects.",
            )
            add_warning(
                f"{path}.proxy-protocol",
                "PROXY headers are trusted metadata and can be forged by an untrusted sender; use this mode only behind a trusted proxy or private transport boundary.",
            )
        else:
            add_error(
                f"{path}.client.data",
                "HeaderClient data is not an exact WaterWall-supported port, protocol, line-mark or PROXY mode.",
            )
    else:
        add_error(
            f"{path}.client.data",
            "HeaderClient data must be a supported WaterWall mode or an integer port.",
        )

    if expected_mode == "port":
        if not isinstance(override, str) or override not in HEADER_DEST_PORT_OVERRIDE:
            add_error(
                f"{path}.server.override",
                "A WaterWall port header (two-byte) requires HeaderServer override dest_context->port (or its documented alias).",
            )
        else:
            checks.append("HeaderServer consumes the WaterWall destination-port header")
    elif expected_mode == "protocol":
        if not isinstance(override, str) or override not in HEADER_DEST_PROTOCOL_OVERRIDE:
            add_error(
                f"{path}.server.override",
                "A WaterWall one-byte protocol header requires HeaderServer override dest_context->protocol (or its documented alias).",
            )
        else:
            checks.append("HeaderServer consumes the WaterWall TCP/UDP protocol header")
    elif expected_mode == "line-mark":
        if override != HEADER_LINE_MARK_OVERRIDE:
            add_error(
                f"{path}.server.override",
                "A WaterWall 16-byte line-mark header requires HeaderServer override line-mark.",
            )
        else:
            checks.append("HeaderServer consumes and restores the 16-byte line mark")
    elif expected_mode == "proxy":
        if override != HEADER_PROXY_OVERRIDE:
            add_error(
                f"{path}.server.override",
                "A PROXY protocol HeaderClient requires HeaderServer override proxy-protocol->source-fields.",
            )
        else:
            checks.append("HeaderServer consumes PROXY protocol source fields")

    return checks




VMESS_UUID_COMPACT_PATTERN = re.compile(r"^[0-9a-fA-F]{32}$")
VMESS_UUID_DASHED_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
VMESS_CLIENT_ID_FIELDS = ("uuid", "id", "user-id")
VMESS_SERVER_LOCAL_ID_FIELDS = (
    "uuid",
    "id",
    "user-id",
    "uuids",
    "users",
    "clients",
)
VMESS_SECURITY_MODES = {"aes-128-gcm", "chacha20-poly1305", "none", "zero"}


def _normalize_vmess_id(value: Any) -> str | None:
    """Mirror WaterWall vmessNormalizeId; return canonical hex, never the input."""
    if not isinstance(value, str) or "\x00" in value:
        return None
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None
    if not encoded or len(encoded) > 36:
        return None
    if len(encoded) == 32:
        if VMESS_UUID_COMPACT_PATTERN.fullmatch(value) is None:
            return None
        return value.casefold()
    if len(encoded) == 36:
        if VMESS_UUID_DASHED_PATTERN.fullmatch(value) is None:
            return None
        return value.replace("-", "").casefold()
    if len(encoded) > 30:
        return None
    try:
        # WaterWall hashes a 16-byte all-zero namespace followed by the exact
        # UTF-8 bytes, then applies RFC 4122 UUIDv5 version/variant bits.
        return uuidlib.uuid5(uuidlib.UUID(int=0), value).hex
    except (UnicodeEncodeError, ValueError):
        return None


def _check_vmess_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    client_nodes: dict[str, dict[str, Any]],
    client_name: str,
    server_nodes: dict[str, dict[str, Any]],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare VMess identity, command and body-security capabilities."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "VMess settings are not objects; per-node schema validation is required.",
        )
        return ["VMess node-type pairing only"]

    client_id_fields = [
        field for field in VMESS_CLIENT_ID_FIELDS if field in client_settings
    ]
    client_id: str | None = None
    if len(client_id_fields) != 1:
        add_error(
            f"{path}.client.uuid",
            "VmessClient must configure exactly one credential field: uuid, id or user-id.",
        )
    else:
        client_field = client_id_fields[0]
        client_id = _normalize_vmess_id(client_settings.get(client_field))
        if client_id is None:
            add_error(
                f"{path}.client.{client_field}",
                "VmessClient identity must be a strict dashed/compact UUID or an exact UTF-8 short ID of 1..30 bytes.",
            )

    # VmessServer supports one local UUID alias plus uuids and either users or
    # clients; all entries are normalized and duplicate identities are fatal.
    local_fields = [
        field for field in VMESS_SERVER_LOCAL_ID_FIELDS if field in server_settings
    ]
    database_mode = "auth-client-node-name" in server_settings
    local_server_ids: set[str] = set()

    if database_mode:
        if local_fields:
            add_error(
                f"{path}.server.authentication",
                "VmessServer must choose AuthenticationClient database auth or local UUID entries, not both.",
            )
        reference = server_settings.get("auth-client-node-name")
        if not isinstance(reference, str) or reference == "":
            add_error(
                f"{path}.server.auth-client-node-name",
                "Database authentication requires a non-empty AuthenticationClient node name.",
            )
        else:
            auth_node = server_nodes.get(reference)
            if auth_node is None or auth_node.get("type") != "AuthenticationClient":
                add_error(
                    f"{path}.server.auth-client-node-name",
                    "VmessServer auth-client-node-name must reference an existing AuthenticationClient in the server config.",
                )
            else:
                add_warning(
                    f"{path}.server.authentication",
                    "VMess UUID membership is managed by AuthenticationClient and cannot be verified from these two config documents.",
                )
                checks.append("VmessServer AuthenticationClient reference")
    else:
        top_level_ids = [
            field for field in ("uuid", "id", "user-id") if field in server_settings
        ]
        if len(top_level_ids) > 1:
            add_error(
                f"{path}.server.authentication",
                "VmessServer may configure only one top-level UUID field: uuid, id or user-id.",
            )
        for field in top_level_ids[:1]:
            normalized = _normalize_vmess_id(server_settings.get(field))
            if normalized is None:
                add_error(
                    f"{path}.server.{field}",
                    "VmessServer local identity must be a strict UUID or an exact UTF-8 short ID of 1..30 bytes.",
                )
            else:
                local_server_ids.add(normalized)

        if "users" in server_settings and "clients" in server_settings:
            add_error(
                f"{path}.server.authentication",
                "VmessServer must use either users or clients, not both.",
            )

        array_fields = ["uuids"]
        if "users" in server_settings:
            array_fields.append("users")
        elif "clients" in server_settings:
            array_fields.append("clients")

        for field in array_fields:
            if field not in server_settings:
                continue
            entries = server_settings.get(field)
            if not isinstance(entries, list) or not entries:
                add_error(
                    f"{path}.server.{field}",
                    f"VmessServer {field} must be a non-empty array of UUID/short-ID strings or user objects.",
                )
                continue
            for index, entry in enumerate(entries):
                entry_path = f"{path}.server.{field}[{index}]"
                raw_identity: Any = entry
                if isinstance(entry, dict):
                    aliases = [
                        key for key in VMESS_CLIENT_ID_FIELDS if key in entry
                    ]
                    if len(aliases) != 1:
                        add_error(
                            entry_path,
                            "Each VmessServer user object must contain exactly one of uuid, id or user-id.",
                        )
                        continue
                    if "username" in entry and (
                        not isinstance(entry["username"], str)
                        or entry["username"] == ""
                    ):
                        add_error(
                            f"{entry_path}.username",
                            "VmessServer username must be a non-empty string when provided.",
                        )
                        continue
                    raw_identity = entry[aliases[0]]
                elif not isinstance(entry, str):
                    add_error(
                        entry_path,
                        "Each VmessServer local user must be a UUID/short-ID string or an object.",
                    )
                    continue

                normalized = _normalize_vmess_id(raw_identity)
                if normalized is None:
                    add_error(
                        entry_path,
                        "VmessServer local identity must be a strict UUID or an exact UTF-8 short ID of 1..30 bytes.",
                    )
                    continue
                if normalized in local_server_ids:
                    add_error(
                        entry_path,
                        "Duplicate normalized VMess identity in VmessServer local authentication entries.",
                    )
                else:
                    local_server_ids.add(normalized)

        if not local_server_ids:
            add_error(
                f"{path}.server.authentication",
                "VmessServer local authentication requires at least one uuid, uuids, users or clients entry.",
            )
        elif client_id is not None:
            if client_id in local_server_ids:
                checks.append("VMess client UUIDv5/UUID identity is present in local server credentials")
            else:
                add_error(
                    f"{path}.server.authentication",
                    "VmessClient identity is not present in VmessServer local authentication entries.",
                )

    # VMess commands are CONNECT/TCP and UDP. The Client protocol selector is
    # case-insensitive in WaterWall; absent selector defaults to TCP.
    protocol_fields = [
        field for field in ("protocol", "proto") if field in client_settings
    ]
    protocol: str | None = "tcp"
    if len(protocol_fields) > 1:
        add_error(
            f"{path}.client.protocol",
            "VmessClient must use only one of protocol or proto.",
        )
        protocol = None
    elif protocol_fields:
        value = client_settings.get(protocol_fields[0])
        if not isinstance(value, str):
            add_error(
                f"{path}.client.protocol",
                "VmessClient protocol must be a string.",
            )
            protocol = None
        else:
            protocol = value.casefold()

    client_input_commands, client_input_known = _known_input_commands(
        client_name,
        client_nodes,
    )
    if protocol in {"tcp", "connect"}:
        required_commands = ("connect",)
        if client_input_known and "connect" not in client_input_commands:
            add_error(
                f"{path}.client.protocol",
                "VmessClient TCP mode requires an upstream TCP-capable source such as TcpListener or TcpUdpListener.",
            )
        elif not client_input_known:
            add_warning(
                f"{path}.client.protocol",
                "The VmessClient upstream source type is not recognized; verify that it supplies TCP stream lines.",
            )
    elif protocol in {"udp", "udp-associate"}:
        required_commands = ("udp",)
        if client_input_known and "udp" not in client_input_commands:
            add_error(
                f"{path}.client.protocol",
                "VmessClient UDP mode requires an upstream UDP-capable source such as UdpListener or TcpUdpListener.",
            )
        elif not client_input_known:
            add_warning(
                f"{path}.client.protocol",
                "The VmessClient upstream source type is not recognized; verify that it supplies UDP datagram lines.",
            )
    elif protocol in {"dest_context->protocol", "line->dest_ctx->protocol"}:
        if client_input_known:
            required_commands = tuple(sorted(client_input_commands))
            if not required_commands:
                add_error(
                    f"{path}.client.protocol",
                    "The known VmessClient upstream source does not offer a supported TCP or UDP line type.",
                )
        else:
            required_commands = ("connect", "udp")
            add_warning(
                f"{path}.client.protocol",
                "The upstream source type is not recognized; dynamic VMess protocol selection requires both server commands conservatively.",
            )
    elif protocol is not None:
        add_error(
            f"{path}.client.protocol",
            "VmessClient protocol must be tcp/connect, udp/udp-associate or a documented destination-context token.",
        )
        required_commands = ()
    else:
        required_commands = ()

    server_commands: dict[str, bool] = {}
    for command in ("connect", "udp"):
        enabled = server_settings.get(command, True)
        if not isinstance(enabled, bool):
            add_error(
                f"{path}.server.{command}",
                f"VmessServer {command} must be a boolean when explicitly configured.",
            )
        else:
            server_commands[command] = enabled
    if server_commands.get("connect") is False and server_commands.get("udp") is False:
        add_error(
            f"{path}.server.connect",
            "VmessServer must enable at least one of connect or udp.",
        )
    for command in required_commands:
        if server_commands.get(command) is False:
            add_error(
                f"{path}.server.{command}",
                f"VmessClient {protocol} requires VmessServer {command}=true.",
            )
    if required_commands:
        checks.append("VmessClient TCP/UDP command selection versus VmessServer connect/udp flags")

    # VmessClient always sends the VMess wire over a layer-4 stream;
    # reject an immediate UDP-only connector. Other transforms are left to
    # WaterWall's graph/runtime checks unless their complete path is known.
    client_next_name = client_node.get("next")
    client_next_node = (
        client_nodes.get(client_next_name)
        if isinstance(client_next_name, str)
        else None
    )
    client_next_type = (
        client_next_node.get("type")
        if isinstance(client_next_node, dict)
        else None
    )
    if client_next_type == "UdpConnector":
        add_error(
            f"{path}.client.next",
            "VmessClient carries the VMess protocol over a byte stream; a direct UdpConnector cannot carry this stream.",
        )
    elif client_next_type in {"TcpConnector", "TcpUdpConnector"}:
        checks.append("VmessClient byte-stream carrier uses a TCP-capable connector")
    elif client_next_type is not None:
        add_warning(
            f"{path}.client.next",
            "VmessClient next is not a direct TCP-capable connector; verify that the complete carrier path preserves a byte stream to the VMess server.",
        )

    # VmessServer decodes transport types into its next node. Direct connector
    # compatibility is source-confirmed; non-direct graphs are left as warnings.
    server_connect_enabled = server_commands.get("connect") is True
    server_udp_enabled = server_commands.get("udp") is True
    next_name = server_node.get("next")
    next_node = server_nodes.get(next_name) if isinstance(next_name, str) else None
    next_type = next_node.get("type") if isinstance(next_node, dict) else None
    direct_connector_types = {"TcpConnector", "UdpConnector", "TcpUdpConnector"}
    if next_type in direct_connector_types:
        if server_connect_enabled and server_udp_enabled and next_type != "TcpUdpConnector":
            add_error(
                f"{path}.server.next",
                "VmessServer with connect=true and udp=true requires a direct TcpUdpConnector for both outbound protocols.",
            )
        elif server_connect_enabled and not server_udp_enabled and next_type == "UdpConnector":
            add_error(
                f"{path}.server.next",
                "TCP-only VmessServer cannot use a direct UdpConnector; use TcpConnector or TcpUdpConnector.",
            )
        elif server_udp_enabled and not server_connect_enabled and next_type == "TcpConnector":
            add_error(
                f"{path}.server.next",
                "UDP-only VmessServer cannot use a direct TcpConnector; use UdpConnector or TcpUdpConnector.",
            )
        else:
            checks.append("VmessServer enabled TCP/UDP commands match its direct outbound connector")
    elif next_type is not None:
        add_warning(
            f"{path}.server.next",
            "VmessServer next is not a direct TCP/UDP connector; verify that the complete downstream graph preserves every enabled TCP stream and UDP datagram type.",
        )
    else:
        add_warning(
            f"{path}.server.next",
            "VmessServer next target could not be resolved to a direct connector; verify the downstream TCP/UDP transport path.",
        )

    # Body security is VMess's own record protection, separate from optional
    # TlsClient/TlsServer nodes in the surrounding WaterWall transport chain.
    client_security_value = client_settings.get("security", "aes-128-gcm")
    if not isinstance(client_security_value, str):
        add_error(
            f"{path}.client.security",
            "VmessClient security must be a string.",
        )
        client_security: str | None = None
    else:
        client_security = client_security_value.casefold()
        if client_security not in VMESS_SECURITY_MODES | {"auto"}:
            add_error(
                f"{path}.client.security",
                "VmessClient security must be aes-128-gcm, chacha20-poly1305, auto, none or zero.",
            )
            client_security = None

    allowed_value = server_settings.get("allowed-security")
    if "allowed-security" not in server_settings:
        server_allowed = set(VMESS_SECURITY_MODES)
    elif not isinstance(allowed_value, list) or not allowed_value:
        add_error(
            f"{path}.server.allowed-security",
            "VmessServer allowed-security must be a non-empty array of aes-128-gcm, chacha20-poly1305, none or zero.",
        )
        server_allowed = None
    else:
        server_allowed = set()
        for index, item in enumerate(allowed_value):
            # The WaterWall Server parser uses case-sensitive strcmp here.
            if not isinstance(item, str) or item not in VMESS_SECURITY_MODES:
                add_error(
                    f"{path}.server.allowed-security[{index}]",
                    "VmessServer allowed-security entries must be exact lowercase supported mode names.",
                )
                continue
            if item in server_allowed:
                add_error(
                    f"{path}.server.allowed-security[{index}]",
                    "Duplicate VmessServer allowed-security mode.",
                )
            server_allowed.add(item)

    if (
        server_allowed is not None
        and {"aes-128-gcm", "chacha20-poly1305"} & server_allowed
    ):
        add_warning(
            f"{path}.server.allowed-security",
            "WaterWall verifies AES/ChaCha cipher availability through the installed crypto provider; config-only validation cannot prove that the target binary exposes each configured cipher.",
        )

    if (
        server_commands.get("connect") is False
        and server_allowed is not None
        and not ({"aes-128-gcm", "chacha20-poly1305", "none"} & server_allowed)
    ):
        add_error(
            f"{path}.server.allowed-security",
            "VmessServer with connect=false must allow a UDP-framed mode; raw zero cannot represent UDP datagram boundaries.",
        )

    if client_security == "auto" and server_allowed is not None:
        auto_modes = {"aes-128-gcm", "chacha20-poly1305"}
        shared_auto_modes = auto_modes & server_allowed
        if not shared_auto_modes:
            add_error(
                f"{path}.server.allowed-security",
                "VmessClient security=auto requires VmessServer to allow at least one encrypted AES/ChaCha mode.",
            )
        elif shared_auto_modes != auto_modes:
            add_warning(
                f"{path}.server.allowed-security",
                "VmessClient security=auto selects AES-GCM or ChaCha20-Poly1305 from local CPU/OpenSSL capabilities; this server allow-list permits only one, so compatibility depends on the client build and host.",
            )
        else:
            checks.append("VMess auto body-security has both possible encrypted modes allowed by the server")
    elif client_security is not None and client_security != "auto" and server_allowed is not None:
        if client_security not in server_allowed:
            add_error(
                f"{path}.server.allowed-security",
                f"VmessServer allowed-security does not include the VmessClient {client_security} mode.",
            )
        else:
            checks.append("VMess client body-security mode is allowed by the server")

    if client_security == "zero":
        if protocol in {"udp", "udp-associate"}:
            add_error(
                f"{path}.client.security",
                "VmessClient security=zero is unframed and supports TCP only, not UDP.",
            )
        elif protocol in {"dest_context->protocol", "line->dest_ctx->protocol"}:
            add_warning(
                f"{path}.client.security",
                "VmessClient security=zero cannot carry a dynamically selected UDP flow; a UDP offer will be refused.",
            )

    # packetaddr is an optional authenticated VMess UDP envelope. It is not
    # the same as the plain UDP command and is enabled independently at Server.
    packet_encoding = client_settings.get("packet-encoding", "none")
    if not isinstance(packet_encoding, str) or packet_encoding not in {"none", "packetaddr"}:
        add_error(
            f"{path}.client.packet-encoding",
            "VmessClient packet-encoding must be exactly none or packetaddr.",
        )
    elif packet_encoding == "packetaddr":
        if protocol in {"tcp", "connect"}:
            add_error(
                f"{path}.client.packet-encoding",
                "VmessClient packet-encoding=packetaddr is not valid with fixed TCP protocol.",
            )
        else:
            packetaddr_enabled = server_settings.get("packetaddr", True)
            if not isinstance(packetaddr_enabled, bool):
                add_error(
                    f"{path}.server.packetaddr",
                    "VmessServer packetaddr must be a boolean when explicitly configured.",
                )
            elif not packetaddr_enabled:
                add_error(
                    f"{path}.server.packetaddr",
                    "VmessClient packetaddr encoding requires VmessServer packetaddr=true.",
                )
            if server_commands.get("udp") is False:
                add_error(
                    f"{path}.server.udp",
                    "VmessClient packetaddr encoding requires VmessServer udp=true.",
                )
            if protocol in {"dest_context->protocol", "line->dest_ctx->protocol"}:
                add_warning(
                    f"{path}.client.packet-encoding",
                    "Dynamic VMess packetaddr is used only for UDP offers; TCP offers retain ordinary destination encoding.",
                )
        checks.append("VMess packetaddr mode versus VmessServer packetaddr/UDP support")

    add_warning(
        path,
        "VmessClient address/port describe the final proxied destination, not the VMess server endpoint; TLS, WebSocket and the carrier transport are separate WaterWall nodes and are not compared as VMess credentials.",
    )
    return checks


VLESS_UUID_COMPACT_PATTERN = re.compile(r"^[0-9a-fA-F]{32}$")
VLESS_UUID_DASHED_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
VLESS_CLIENT_UUID_FIELDS = ("uuid", "id", "user-id")
VLESS_SERVER_UUID_FIELDS = ("uuid", "id", "uuids", "users", "clients")


def _normalize_vless_uuid(value: Any) -> str | None:
    """Return canonical 32-hex identity without exposing it in diagnostics."""
    if not isinstance(value, str):
        return None
    if VLESS_UUID_COMPACT_PATTERN.fullmatch(value):
        return value.casefold()
    if VLESS_UUID_DASHED_PATTERN.fullmatch(value):
        return value.replace("-", "").casefold()
    return None



def _check_protocol_command_pair(
    client_settings: dict[str, Any],
    server_settings: dict[str, Any],
    path: str,
    client_type: str,
    server_type: str,
    add_error: Any,
    dynamic_commands: tuple[str, ...] = ("connect", "udp"),
) -> list[str]:
    """Match the client's documented TCP/UDP command selection to server flags."""
    protocol_fields = [
        field for field in ("protocol", "proto") if field in client_settings
    ]
    if len(protocol_fields) > 1:
        add_error(
            f"{path}.client.protocol",
            f"{client_type} must use only one of protocol or proto.",
        )
        return []

    protocol = client_settings.get(protocol_fields[0]) if protocol_fields else "tcp"
    if not isinstance(protocol, str):
        add_error(
            f"{path}.client.protocol",
            f"{client_type} protocol must be a string.",
        )
        return []

    if protocol in {"tcp", "connect"}:
        required_commands = ("connect",)
    elif protocol in {"udp", "udp-associate"}:
        required_commands = ("udp",)
    elif protocol in {"dest_context->protocol", "line->dest_ctx->protocol"}:
        required_commands = dynamic_commands
    else:
        add_error(
            f"{path}.client.protocol",
            f"{client_type} protocol must be tcp, connect, udp, udp-associate or a documented destination-context token.",
        )
        return []

    for command in required_commands:
        enabled = server_settings.get(command, True)
        if not isinstance(enabled, bool):
            add_error(
                f"{path}.server.{command}",
                f"{server_type} {command} must be a boolean when explicitly configured.",
            )
        elif not enabled:
            add_error(
                f"{path}.server.{command}",
                f"{client_type} protocol selection requires {server_type} {command}=true.",
            )

    return [f"{client_type} command selection versus {server_type} connect/udp flags"]




def _known_input_commands(
    node_name: str,
    nodes: dict[str, dict[str, Any]],
) -> tuple[set[str], bool]:
    """Infer TCP/UDP line types only from documented upstream source nodes."""
    _, reverse = _config_adjacency(nodes)
    upstream = _reachable_nodes(node_name, reverse)
    upstream_types = {
        nodes[name].get("type")
        for name in upstream
        if name in nodes
    }
    commands: set[str] = set()
    if upstream_types & {"TcpListener", "TcpUdpListener", "PacketsToConnection"}:
        commands.add("connect")
    if upstream_types & {"UdpListener", "TcpUdpListener", "PacketsToConnection"}:
        commands.add("udp")
    known_source = bool(
        upstream_types
        & {
            "TcpListener",
            "UdpListener",
            "TcpUdpListener",
            "PacketsToConnection",
        }
    )
    return commands, known_source

def _config_adjacency(
    nodes: dict[str, dict[str, Any]],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Build the same next/Router target edges used by graph validation."""
    forward = {name: set() for name in nodes}
    reverse = {name: set() for name in nodes}
    for source, node in nodes.items():
        targets: set[str] = set()
        next_name = node.get("next")
        if isinstance(next_name, str) and next_name:
            targets.add(next_name)
        targets.update(target for _, target in _router_targets(node))
        for target in targets:
            if target in nodes:
                forward[source].add(target)
                reverse[target].add(source)
    return forward, reverse


def _reachable_nodes(
    start: str,
    adjacency: dict[str, set[str]],
) -> set[str]:
    reached: set[str] = set()
    pending = list(adjacency.get(start, set()))
    while pending:
        current = pending.pop()
        if current == start or current in reached:
            continue
        reached.add(current)
        pending.extend(adjacency.get(current, set()) - reached)
    return reached


def _validate_socks_credential(
    value: Any,
    path: str,
    label: str,
    add_error: Any,
) -> bool:
    if not isinstance(value, str) or not value:
        add_error(path, f"SOCKS5 {label} must be a non-empty string.")
        return False
    if "\x00" in value:
        add_error(path, f"SOCKS5 {label} must not contain a NUL byte.")
        return False
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        add_error(path, f"SOCKS5 {label} must be valid UTF-8.")
        return False
    if len(encoded) > 255:
        add_error(path, f"SOCKS5 {label} must not exceed 255 UTF-8 bytes.")
        return False
    return True


HTTP1_VERSION_ALIASES = {"1", "1.1", "http1", "http1.1"}
HTTP2_VERSION_ALIASES = {"2", "2.0", "http2", "h2"}
HTTP_BOTH_VERSION_ALIASES = {"both", "any", "auto", "1.1+2"}
HTTP_PLACEMENT_ALIASES = {
    "query-param": "query",
    "http-header": "header",
    "path-template": "path",
}


def _http_version_capabilities(
    settings: dict[str, Any],
    default: Any,
    path: str,
    side: str,
    add_error: Any,
    *,
    websocket: bool = False,
) -> set[str]:
    value = settings.get("http-version", default)
    if type(value) is int:
        normalized = str(value)
    elif type(value) is float and value == 1.1:
        normalized = "1"
    elif isinstance(value, str):
        lowered = value.casefold()
        if lowered in HTTP1_VERSION_ALIASES:
            normalized = "1"
        elif lowered in HTTP2_VERSION_ALIASES:
            normalized = "2"
        elif lowered in HTTP_BOTH_VERSION_ALIASES:
            normalized = "both"
        else:
            normalized = ""
    else:
        normalized = ""

    if normalized == "1":
        return {"1"}
    if normalized == "2":
        return {"2"}
    if normalized == "both":
        # HttpClient keeps WebSocket opening handshakes on HTTP/1.1 in "both" mode.
        return {"1"} if websocket and side == "client" else {"1", "2"}

    add_error(
        f"{path}.{side}.http-version",
        f"Http{side.title()} http-version is not a documented WaterWall value.",
    )
    return set()


def _http1_mode(
    settings: dict[str, Any],
    path: str,
    side: str,
    add_error: Any,
) -> str:
    mode_present = "http1-mode" in settings
    split_alias_present = "http1-split" in settings
    mode = settings.get("http1-mode", "single")
    if not isinstance(mode, str) or mode.casefold() not in {"single", "split"}:
        add_error(
            f"{path}.{side}.http1-mode",
            "HTTP/1.1 mode must be single or split.",
        )
        mode = "single"
    else:
        mode = mode.casefold()

    if split_alias_present:
        legacy = settings.get("http1-split")
        if type(legacy) is not bool:
            add_error(
                f"{path}.{side}.http1-split",
                "Deprecated http1-split alias must be a JSON boolean.",
            )
        else:
            legacy_mode = "split" if legacy else "single"
            if mode_present and mode != legacy_mode:
                add_error(
                    f"{path}.{side}.http1-mode",
                    "http1-mode and deprecated http1-split specify conflicting modes.",
                )
            elif not mode_present:
                mode = legacy_mode
    return mode


def _http_split_scalar(
    settings: dict[str, Any],
    field: str,
    default: Any,
    path: str,
    side: str,
    add_error: Any,
) -> Any:
    split = settings.get("split", {})
    if not isinstance(split, dict):
        add_error(
            f"{path}.{side}.split",
            "Split settings must be an object.",
        )
        return default

    direct_present = field in split
    nested_name = None
    nested_key = None
    if field.startswith("upload-"):
        nested_name = "upload"
        nested_key = field.removeprefix("upload-")
    elif field.startswith("download-"):
        nested_name = "download"
        nested_key = field.removeprefix("download-")

    nested_present = False
    nested_value = None
    if side == "client" and nested_name is not None and nested_name in split:
        nested = split.get(nested_name)
        if not isinstance(nested, dict):
            add_error(
                f"{path}.{side}.split.{nested_name}",
                "Split upload/download settings must be an object.",
            )
        else:
            nested_present = nested_key in nested
            nested_value = nested.get(nested_key)

    if direct_present and nested_present:
        add_error(
            f"{path}.{side}.split.{field}",
            "Use either the direct split field or the nested upload/download field, not both.",
        )
    if nested_present:
        return nested_value
    if direct_present:
        return split[field]
    return default


def _http_effective_split_value(
    settings: dict[str, Any],
    field: str,
    path: str,
    side: str,
    add_error: Any,
) -> Any:
    top_level_defaults = {
        "upload-method": settings.get("method", "POST"),
        "download-method": "GET",
        "upload-path": settings.get("path", "/"),
        "download-path": settings.get("path", "/"),
        "id-placement": "query",
        "id-name": "wwid",
        "direction-placement": "query",
        "direction-name": "wwdir",
        "upload-value": "upload",
        "download-value": "download",
        "token-placement": "header",
        "token-name": "X-Waterwall-Token",
    }
    default = top_level_defaults[field]
    if field in {"upload-method", "download-method", "upload-path", "download-path"}:
        return _http_split_scalar(settings, field, default, path, side, add_error)

    split = settings.get("split", {})
    if not isinstance(split, dict):
        add_error(f"{path}.{side}.split", "Split settings must be an object.")
        return default
    return split.get(field, default)


def _normalize_http_placement(value: Any) -> Any:
    if isinstance(value, str):
        lowered = value.casefold()
        return HTTP_PLACEMENT_ALIASES.get(lowered, lowered)
    return value


def _http_split_name_equal(
    client_value: Any,
    server_value: Any,
    placement: Any,
) -> bool:
    if (
        isinstance(client_value, str)
        and isinstance(server_value, str)
        and placement == "header"
    ):
        return client_value.casefold() == server_value.casefold()
    return client_value == server_value


def _check_http_split_pair(
    client_settings: dict[str, Any],
    server_settings: dict[str, Any],
    path: str,
    add_error: Any,
) -> list[str]:
    checks: list[str] = []
    for side, settings in (
        ("client", client_settings),
        ("server", server_settings),
    ):
        split = settings.get("split", {})
        if not isinstance(split, dict):
            continue
        for direction in ("upload", "download"):
            if direction not in split:
                continue
            if side == "server":
                add_error(
                    f"{path}.server.split.{direction}",
                    "HttpServer split settings use the documented direct upload-*/download-* fields; nested Client-style objects are not accepted here.",
                )
                continue
            direct_fields = (
                f"{direction}-method",
                f"{direction}-path",
                f"{direction}-headers",
            )
            if any(field in split for field in direct_fields):
                add_error(
                    f"{path}.client.split.{direction}",
                    "Use either direct split fields or the nested upload/download object consistently for each direction.",
                )

    fields = (
        "upload-method",
        "download-method",
        "upload-path",
        "download-path",
        "id-placement",
        "id-name",
        "direction-placement",
        "direction-name",
        "upload-value",
        "download-value",
    )
    client_values: dict[str, Any] = {}
    server_values: dict[str, Any] = {}
    for field in fields:
        client_values[field] = _http_effective_split_value(
            client_settings, field, path, "client", add_error
        )
        server_values[field] = _http_effective_split_value(
            server_settings, field, path, "server", add_error
        )

    for field in ("id-placement", "direction-placement"):
        client_values[field] = _normalize_http_placement(client_values[field])
        server_values[field] = _normalize_http_placement(server_values[field])

    for field in fields:
        placement = None
        if field == "id-name":
            placement = client_values["id-placement"]
        elif field == "direction-name":
            placement = client_values["direction-placement"]
        if not _http_split_name_equal(
            client_values[field], server_values[field], placement
        ):
            add_error(
                f"{path}.split.{field}",
                f"HttpClient and HttpServer split {field} values must match.",
            )

    client_split = client_settings.get("split", {})
    server_split = server_settings.get("split", {})
    if not isinstance(client_split, dict):
        client_split = {}
    if not isinstance(server_split, dict):
        server_split = {}

    client_token = client_split.get("token")
    server_token = server_split.get("token")
    if bool(client_token) != bool(server_token):
        add_error(
            f"{path}.split.token",
            "If a split shared token is configured, it must be configured on both HttpClient and HttpServer.",
        )
    elif client_token and server_token:
        if client_token != server_token:
            add_error(
                f"{path}.split.token",
                "HttpClient and HttpServer split tokens must match.",
            )
        for field in ("token-placement", "token-name"):
            client_value = client_split.get(
                field,
                "header" if field == "token-placement" else "X-Waterwall-Token",
            )
            server_value = server_split.get(
                field,
                "header" if field == "token-placement" else "X-Waterwall-Token",
            )
            client_value = (
                _normalize_http_placement(client_value)
                if field == "token-placement"
                else client_value
            )
            server_value = (
                _normalize_http_placement(server_value)
                if field == "token-placement"
                else server_value
            )
            token_placement = _normalize_http_placement(
                client_split.get("token-placement", "header")
            )
            if not _http_split_name_equal(
                client_value,
                server_value,
                token_placement,
            ):
                add_error(
                    f"{path}.split.{field}",
                    f"HttpClient and HttpServer split {field} values must match.",
                )

    checks.append("HTTP/1.1 split request methods, paths, and pairing metadata")
    if client_token and server_token and client_token == server_token:
        checks.append("HTTP/1.1 split shared token")
    return checks



TLS_VERSION_ORDER = {
    "tlsv1": 10,
    "tls1.0": 10,
    "1.0": 10,
    "tlsv1.1": 11,
    "tls1.1": 11,
    "1.1": 11,
    "tlsv1.2": 12,
    "tls1.2": 12,
    "1.2": 12,
    "tlsv1.3": 13,
    "tls1.3": 13,
    "1.3": 13,
}


def _tls_sni_value(
    value: Any,
    path: str,
    side: str,
    add_error: Any,
    *,
    required: bool,
) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value:
        add_error(
            f"{path}.{side}.sni",
            f"Tls{side.title()} SNI must be a non-empty string.",
        )
        return None
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        add_error(
            f"{path}.{side}.sni",
            f"Tls{side.title()} SNI must be valid UTF-8.",
        )
        return None
    if len(encoded) > 255:
        add_error(
            f"{path}.{side}.sni",
            f"Tls{side.title()} SNI must not exceed 255 UTF-8 bytes.",
        )
        return None
    return value


def _tls_client_alpns(
    settings: dict[str, Any],
    path: str,
    add_error: Any,
) -> list[str] | None:
    value = settings.get("alpns", ["h2", "http/1.1"])
    if not isinstance(value, list):
        add_error(
            f"{path}.client.alpns",
            "TlsClient alpns must be an array of protocol-name strings.",
        )
        return None

    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            add_error(
                f"{path}.client.alpns[{index}]",
                "TlsClient ALPN entries must be non-empty strings.",
            )
            continue
        try:
            size = len(item.encode("utf-8"))
        except UnicodeEncodeError:
            size = 256
        if size > 255:
            add_error(
                f"{path}.client.alpns[{index}]",
                "TlsClient ALPN entries must not exceed 255 UTF-8 bytes.",
            )
            continue
        if item in seen:
            add_error(
                f"{path}.client.alpns[{index}]",
                "TlsClient ALPN entries must be unique.",
            )
            continue
        seen.add(item)
        result.append(item)
    return result


def _tls_server_alpns(
    settings: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str] | None:
    select_present = "select-alpns" in settings
    legacy_present = "alpns" in settings
    select_value = settings.get("select-alpns")
    legacy_value = settings.get("alpns")

    select_list: list[str] | None = None
    if select_present:
        if not isinstance(select_value, list):
            add_error(
                f"{path}.server.select-alpns",
                "TlsServer select-alpns must be an array of protocol-name strings.",
            )
        else:
            select_list = []
            seen_select: set[str] = set()
            for index, item in enumerate(select_value):
                if not isinstance(item, str) or not item:
                    add_error(
                        f"{path}.server.select-alpns[{index}]",
                        "TlsServer select-alpns entries must be non-empty strings.",
                    )
                    continue
                try:
                    size = len(item.encode("utf-8"))
                except UnicodeEncodeError:
                    size = 256
                if size > 255:
                    add_error(
                        f"{path}.server.select-alpns[{index}]",
                        "TlsServer ALPN entries must not exceed 255 UTF-8 bytes.",
                    )
                    continue
                if item in seen_select:
                    add_error(
                        f"{path}.server.select-alpns[{index}]",
                        "TlsServer select-alpns entries must be unique.",
                    )
                    continue
                seen_select.add(item)
                select_list.append(item)

    legacy_list: list[str] | None = None
    if legacy_present:
        if not isinstance(legacy_value, list):
            add_error(
                f"{path}.server.alpns",
                "Deprecated TlsServer alpns must be an array of strings or objects with a value field.",
            )
        else:
            legacy_list = []
            seen_legacy: set[str] = set()
            for index, item in enumerate(legacy_value):
                if isinstance(item, str):
                    protocol = item
                elif isinstance(item, dict):
                    protocol = item.get("value")
                else:
                    protocol = None
                if not isinstance(protocol, str) or not protocol:
                    add_error(
                        f"{path}.server.alpns[{index}]",
                        "Deprecated TlsServer alpns entries must be non-empty strings or objects with a non-empty value.",
                    )
                    continue
                try:
                    size = len(protocol.encode("utf-8"))
                except UnicodeEncodeError:
                    size = 256
                if size > 255:
                    add_error(
                        f"{path}.server.alpns[{index}]",
                        "TlsServer ALPN entries must not exceed 255 UTF-8 bytes.",
                    )
                    continue
                if protocol in seen_legacy:
                    add_error(
                        f"{path}.server.alpns[{index}]",
                        "Deprecated TlsServer alpns entries must be unique.",
                    )
                    continue
                seen_legacy.add(protocol)
                legacy_list.append(protocol)

    if select_present and legacy_present:
        if select_list and legacy_list:
            add_error(
                f"{path}.server.alpns",
                "TlsServer must not configure non-empty select-alpns and deprecated alpns together; use select-alpns.",
            )
        elif select_list is not None:
            if not select_list and legacy_list:
                add_warning(
                    f"{path}.server.select-alpns",
                    "An empty select-alpns list disables server ALPN selection; the deprecated alpns list is not used.",
                )
            return select_list
        elif legacy_list is not None:
            return legacy_list

    if select_present:
        return select_list
    if legacy_present:
        return legacy_list
    return ["http/1.1"]


def _tls_version_number(
    value: Any,
    path: str,
    field: str,
    add_error: Any,
) -> int | None:
    if not isinstance(value, str):
        add_error(
            f"{path}.server.{field}",
            f"TlsServer {field} must be a documented TLS version string.",
        )
        return None
    normalized = TLS_VERSION_ORDER.get(value.casefold())
    if normalized is None:
        add_error(
            f"{path}.server.{field}",
            f"TlsServer {field} must be one of TLSv1/TLS1.0 through TLSv1.3.",
        )
    return normalized


def _check_tls_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare documented WaterWall TLS SNI, ALPN and server-version settings."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if (
        not isinstance(client_settings, dict)
        or not isinstance(server_settings, dict)
    ):
        add_warning(
            path,
            "TLS settings are not objects; per-node schema validation is required.",
        )
        return ["TLS node-type pairing only"]

    client_sni = _tls_sni_value(
        client_settings.get("sni"),
        path,
        "client",
        add_error,
        required=True,
    )
    server_sni = _tls_sni_value(
        server_settings.get("sni"),
        path,
        "server",
        add_error,
        required=False,
    )
    if server_sni is None:
        if "sni" not in server_settings:
            checks.append("TlsServer accepts any Client SNI")
    elif client_sni is not None:
        if client_sni.casefold() != server_sni.casefold():
            add_error(
                f"{path}.sni",
                "TlsClient SNI does not match the TlsServer SNI filter; the server routes this handshake to its configured fallback or rejects it.",
            )
        else:
            checks.append("TlsClient SNI matches TlsServer SNI filter")

    client_alpns = _tls_client_alpns(client_settings, path, add_error)
    server_alpns = _tls_server_alpns(
        server_settings,
        path,
        add_error,
        add_warning,
    )
    if client_alpns is not None and server_alpns is not None:
        if not server_alpns:
            add_warning(
                f"{path}.alpn",
                "TlsServer ALPN selection is disabled; the TLS handshake can continue without a negotiated ALPN.",
            )
        else:
            negotiated = next(
                (protocol for protocol in server_alpns if protocol in client_alpns),
                None,
            )
            if negotiated is None:
                add_warning(
                    f"{path}.alpn",
                    "TlsClient and TlsServer have no common ALPN; WaterWall TlsServer can continue the TLS handshake without selecting ALPN, so this is not itself a TLS handshake failure.",
                )
            else:
                checks.append(f"TLS ALPN intersection includes {negotiated}")

    verify = client_settings.get("verify", True)
    if type(verify) is not bool:
        add_error(
            f"{path}.client.verify",
            "TlsClient verify must be a JSON boolean.",
        )
    elif verify:
        add_warning(
            f"{path}.client.verify",
            "TlsClient verifies the certificate using the CA bundle embedded in the WaterWall build; these config files cannot prove the server certificate chain or SAN matches the configured SNI. Validate the real certificate with the exact installed client binary.",
        )
    else:
        add_warning(
            f"{path}.client.verify",
            "TlsClient verify=false skips server certificate verification; the TLS handshake remains encrypted but is vulnerable to active man-in-the-middle attacks.",
        )

    for field in ("cert-file", "key-file"):
        value = server_settings.get(field)
        if not isinstance(value, str) or not value:
            add_error(
                f"{path}.server.{field}",
                f"TlsServer {field} must be a non-empty file path.",
            )
    add_warning(
        f"{path}.server.certificate",
        "TlsServer certificate/key file existence, readability, matching public key, validity period and SAN coverage cannot be checked from the config document.",
    )

    minimum = _tls_version_number(
        server_settings.get("min-version", "TLSv1.2"),
        path,
        "min-version",
        add_error,
    )
    maximum = _tls_version_number(
        server_settings.get("max-version", "TLSv1.3"),
        path,
        "max-version",
        add_error,
    )
    if minimum is not None and maximum is not None:
        if minimum > maximum:
            add_error(
                f"{path}.server.tls-version",
                "TlsServer min-version must not be greater than max-version.",
            )
        else:
            checks.append("TlsServer minimum/maximum TLS version range is ordered")
            add_warning(
                f"{path}.server.tls-version",
                "TlsClient does not expose a min/max TLS version setting; common TLS-version support depends on the installed WaterWall/BoringSSL build and requires runtime validation.",
            )

    return checks


REALITY_ALGORITHM_ALIASES = {
    "chacha20poly1305": "chacha20-poly1305",
    "chacha20-poly1305": "chacha20-poly1305",
    "aes256gcm": "aes-256-gcm",
    "aes-256-gcm": "aes-256-gcm",
    "aes-gcm": "aes-256-gcm",
}


def _reality_effective_algorithm(settings: dict[str, Any]) -> str | None:
    if "algorithm" in settings:
        value = settings.get("algorithm")
    elif "method" in settings:
        value = settings.get("method")
    else:
        value = "chacha20-poly1305"
    if not isinstance(value, str):
        return None
    return REALITY_ALGORITHM_ALIASES.get(value.casefold())


def _check_reality_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    server_nodes: dict[str, dict[str, Any]],
    path: str,
    add_error: Any,
) -> list[str]:
    """Compare shared Reality settings and validate its separate visitor branch."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        return ["Reality node-type pairing only"]

    client_password = client_settings.get("password")
    server_password = server_settings.get("password")
    for side, password in (("client", client_password), ("server", server_password)):
        if isinstance(password, str) and not 1 <= len(password.encode("utf-8")) <= 32:
            add_error(
                f"{path}.{side}.password",
                "Reality password must contain 1..32 UTF-8 bytes.",
            )
    if isinstance(client_password, str) and isinstance(server_password, str):
        if client_password != server_password:
            add_error(
                f"{path}.password",
                "RealityClient and RealityServer must use the same shared password.",
            )
        elif 1 <= len(client_password.encode("utf-8")) <= 32:
            checks.append("shared Reality password matches")

    client_algorithm = _reality_effective_algorithm(client_settings)
    server_algorithm = _reality_effective_algorithm(server_settings)
    if client_algorithm is not None and server_algorithm is not None:
        if client_algorithm != server_algorithm:
            add_error(
                f"{path}.algorithm",
                "RealityClient and RealityServer effective algorithms do not match.",
            )
        else:
            checks.append("shared Reality algorithm matches")

    client_salt = client_settings.get("salt", "waterwall-reality")
    server_salt = server_settings.get("salt", "waterwall-reality")
    for side, salt in (("client", client_salt), ("server", server_salt)):
        if isinstance(salt, str) and not 1 <= len(salt.encode("utf-8")) <= 32:
            add_error(
                f"{path}.{side}.salt",
                "Reality salt must contain 1..32 UTF-8 bytes.",
            )
    if isinstance(client_salt, str) and isinstance(server_salt, str):
        if client_salt != server_salt:
            add_error(
                f"{path}.salt",
                "RealityClient and RealityServer effective salts do not match.",
            )
        elif 1 <= len(client_salt.encode("utf-8")) <= 32:
            checks.append("shared Reality salt matches")

    client_iterations = client_settings.get("kdf-iterations", 12000)
    server_iterations = server_settings.get("kdf-iterations", 12000)
    if (
        type(client_iterations) is int
        and type(server_iterations) is int
        and 1 <= client_iterations <= 1000000
        and 1 <= server_iterations <= 1000000
    ):
        if client_iterations != server_iterations:
            add_error(
                f"{path}.kdf-iterations",
                "RealityClient and RealityServer kdf-iterations must match.",
            )
        else:
            checks.append("shared Reality KDF iteration count matches")

    destination = server_settings.get("destination")
    if isinstance(destination, str) and destination:
        if destination not in server_nodes:
            add_error(
                f"{path}.server.destination",
                "RealityServer destination must reference an existing visitor-target node in the server config.",
            )
        elif destination in {server_node.get("name"), server_node.get("next")}:
            add_error(
                f"{path}.server.destination",
                "RealityServer destination must be separate from the RealityServer node and its authorized next branch.",
            )
        else:
            checks.append("RealityServer visitor destination reference exists")
            visitor_node = server_nodes[destination]
            visitor_settings = visitor_node.get("settings")
            client_sni = client_settings.get("sni")
            if (
                visitor_node.get("type") == "TcpConnector"
                and isinstance(visitor_settings, dict)
                and isinstance(visitor_settings.get("address"), str)
                and isinstance(client_sni, str)
                and client_sni
            ):
                visitor_host = visitor_settings["address"].rstrip(".").casefold()
                client_host = client_sni.rstrip(".").casefold()
                if visitor_host != client_host:
                    add_error(
                        f"{path}.server.destination.address",
                        "RealityServer visitor TcpConnector host must match RealityClient SNI.",
                    )
                else:
                    checks.append("Reality visitor TCP target host matches Client SNI")

    return checks

def _check_quic_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
) -> list[str]:
    """Compare the one exact shared QUIC setting: the ALPN protocol identifier."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        return ["QUIC node-type pairing only"]

    client_protocol = client_settings.get("protocol", "h3")
    server_protocol = server_settings.get("protocol", "h3")
    if isinstance(client_protocol, str) and isinstance(server_protocol, str):
        if client_protocol != server_protocol:
            add_error(
                f"{path}.protocol",
                "QuicClient and QuicServer must use the exact same ALPN protocol identifier.",
            )
            return []
        return [f"shared QUIC ALPN protocol matches ({client_protocol})"]
    return []




def _check_kcp_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
) -> list[str]:
    """Compare only KCP settings exchanged by the WaterWall session handshake."""
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if client_settings is None:
        client_settings = {}
    if server_settings is None:
        server_settings = {}
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        return ["KCP node-type pairing only"]

    checks: list[str] = []
    client_fec = client_settings.get("fec", False)
    server_fec = server_settings.get("fec", False)
    if type(client_fec) is bool and type(server_fec) is bool:
        if client_fec != server_fec:
            add_error(
                f"{path}.fec",
                "KcpClient and KcpServer must use the same FEC enabled/disabled mode.",
            )
        elif not client_fec:
            checks.append("KCP FEC is disabled on both peers")
        else:
            client_data = client_settings.get("fec-data-shards", 10)
            server_data = server_settings.get("fec-data-shards", 10)
            client_parity = client_settings.get("fec-parity-shards", 3)
            server_parity = server_settings.get("fec-parity-shards", 3)
            if all(type(value) is int for value in (client_data, server_data, client_parity, server_parity)):
                if client_data != server_data or client_parity != server_parity:
                    add_error(
                        f"{path}.fec-shards",
                        "KcpClient and KcpServer must use identical FEC data/parity shard counts.",
                    )
                else:
                    checks.append("shared KCP FEC data/parity shard counts match")

    client_close = client_settings.get("close-drain-timeout-ms", 30000)
    server_close = server_settings.get("close-drain-timeout-ms", 30000)
    if (
        type(client_close) is int
        and type(server_close) is int
        and 1 <= client_close <= 2147483647
        and 1 <= server_close <= 2147483647
    ):
        effective_close = min(client_close, server_close)
        checks.append(
            f"KCP peers negotiate the smaller close-drain interval ({effective_close} ms)"
        )

    return checks



def _check_udp_over_tcp_pair() -> list[str]:
    """The implementation has one fixed datagram framing format and no peer settings."""
    return ["fixed 2-byte big-endian UDP datagram length framing"]



def _check_http_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    client_nodes: dict[str, dict[str, Any]],
    server_nodes: dict[str, dict[str, Any]],
    client_name: str,
    server_name: str,
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare documented HttpClient/HttpServer request and transport compatibility."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if (
        not isinstance(client_settings, dict)
        or not isinstance(server_settings, dict)
        or not client_settings
        or not server_settings
    ):
        add_warning(
            path,
            "HTTP settings are missing or not objects; node schema validation is required.",
        )
        return ["HTTP node-type pairing only"]

    client_websocket = client_settings.get("websocket", False)
    server_websocket = server_settings.get("websocket", False)
    if type(client_websocket) is not bool:
        add_error(
            f"{path}.client.websocket",
            "HttpClient websocket must be a JSON boolean.",
        )
        client_websocket = False
    if type(server_websocket) is not bool:
        add_error(
            f"{path}.server.websocket",
            "HttpServer websocket must be a JSON boolean.",
        )
        server_websocket = False
    if client_websocket != server_websocket:
        add_error(
            f"{path}.websocket",
            "HttpClient and HttpServer must agree on whether WebSocket mode is enabled.",
        )

    client_modes = _http_version_capabilities(
        client_settings, 2, path, "client", add_error,
        websocket=client_websocket,
    )
    server_modes = _http_version_capabilities(
        server_settings, "both", path, "server",
        add_error,
        websocket=server_websocket,
    )
    if not client_modes.intersection(server_modes):
        add_error(
            f"{path}.http-version",
            "HttpClient and HttpServer have no common HTTP wire protocol (HTTP/1.1 or HTTP/2).",
        )
    else:
        checks.append("HTTP wire-version capability intersection")

    client_version_value = client_settings.get("http-version", 2)
    client_starts_with_http1 = (
        isinstance(client_version_value, str)
        and client_version_value.casefold() in HTTP_BOTH_VERSION_ALIASES
    )
    if (
        client_starts_with_http1
        and not client_websocket
        and "1" not in server_modes
    ):
        add_error(
            f"{path}.http-version",
            "HttpClient both/auto mode starts with HTTP/1.1 and cannot reach an HttpServer configured for direct HTTP/2 only; use client http-version=2 or enable HTTP/1.1 on the server.",
        )

    client_http1_mode = _http1_mode(client_settings, path, "client", add_error)
    server_http1_mode = _http1_mode(server_settings, path, "server", add_error)
    if client_http1_mode != server_http1_mode:
        add_error(
            f"{path}.http1-mode",
            "HttpClient and HttpServer must use the same HTTP/1.1 single/split mode.",
        )

    split_mode = client_http1_mode == "split" or server_http1_mode == "split"
    if split_mode:
        for side, settings in (
            ("client", client_settings),
            ("server", server_settings),
        ):
            configured_version = settings.get("http-version")
            if configured_version not in (1, 1.1, "1", "1.1", "http1", "http1.1"):
                add_error(
                    f"{path}.{side}.http-version",
                    "HTTP/1.1 split mode requires http-version=1 explicitly on both nodes.",
                )
        if client_websocket or server_websocket:
            add_error(
                f"{path}.websocket",
                "HTTP/1.1 split mode cannot be combined with WebSocket.",
            )
        checks.extend(
            _check_http_split_pair(
                client_settings, server_settings, path, add_error
            )
        )

    client_host = client_settings.get("host")
    server_host = server_settings.get("host")
    if isinstance(server_host, str) and isinstance(client_host, str):
        if server_host.casefold() != client_host.casefold():
            add_error(
                f"{path}.host",
                "HttpClient host must match the expected HttpServer host.",
            )
        else:
            checks.append("HTTP Host/authority match")
    elif isinstance(server_host, str) and not isinstance(client_host, str):
        add_error(
            f"{path}.client.host",
            "HttpClient host must be configured when HttpServer validates an expected host.",
        )

    if not split_mode:
        client_path = client_settings.get("path", "/")
        server_path = server_settings.get("path", "/")
        if client_path != server_path:
            add_error(
                f"{path}.path",
                "HttpClient request path must match the expected HttpServer path.",
            )
        else:
            checks.append("HTTP request path match")

        if not client_websocket and not server_websocket:
            client_method = client_settings.get("method", "POST")
            server_method = server_settings.get("method", "POST")
            if client_method != server_method:
                add_error(
                    f"{path}.method",
                    "HttpClient request method must match the expected HttpServer method.",
                )
            else:
                checks.append("HTTP request method match")

    client_scheme = client_settings.get("scheme", "https")
    if client_scheme == "https":
        client_next = client_node.get("next")
        client_next_node = (
            client_nodes.get(client_next)
            if isinstance(client_next, str)
            else None
        )
        client_has_tls = (
            isinstance(client_next_node, dict)
            and client_next_node.get("type") == "TlsClient"
        )
        _, server_reverse = _config_adjacency(server_nodes)
        server_upstream = _reachable_nodes(server_name, server_reverse)
        server_has_tls = any(
            server_nodes[name].get("type") == "TlsServer"
            for name in server_upstream
            if name in server_nodes
        )
        if client_has_tls and server_has_tls:
            checks.append("HTTPS wire transport has TlsClient/TlsServer nodes")
        elif client_has_tls != server_has_tls:
            add_warning(
                f"{path}.tls",
                "The HTTP Client and Server graphs do not both contain the corresponding TLS node for scheme=https.",
            )
        else:
            add_warning(
                f"{path}.tls",
                "scheme=https is HTTP metadata only; HttpClient/HttpServer do not create or terminate TLS without TlsClient/TlsServer nodes.",
            )

    if client_websocket and server_websocket:
        for field, label in (
            ("websocket-origin", "WebSocket Origin"),
            ("websocket-subprotocol", "WebSocket subprotocol"),
        ):
            expected = server_settings.get(field)
            sent = client_settings.get(field)
            if expected is not None and sent != expected:
                add_error(
                    f"{path}.{field}",
                    f"HttpClient {label} must match the expected HttpServer value.",
                )
            elif expected is None and sent is not None:
                add_warning(
                    f"{path}.{field}",
                    f"HttpClient sends a {label}, but HttpServer does not validate or require that value.",
                )
        if client_settings.get("websocket-extensions") is not None:
            add_warning(
                f"{path}.client.websocket-extensions",
                "WaterWall does not implement negotiated WebSocket extensions; ensure the peer does not negotiate the offered extension.",
            )
        checks.append("WebSocket mode and handshake expectations")

    if not split_mode and not (client_websocket or server_websocket):
        client_upgrade_default = client_settings.get("http-version", 2) in (
            "both", "any", "auto", "1.1+2"
        )
        server_upgrade_default = server_settings.get("http-version", "both") in (
            "both", "any", "auto", "1.1+2"
        )
        client_upgrade = client_settings.get("upgrade", client_upgrade_default)
        server_upgrade = server_settings.get("upgrade", server_upgrade_default)
        if type(client_upgrade) is not bool:
            add_error(
                f"{path}.client.upgrade",
                "HttpClient upgrade must be a JSON boolean.",
            )
            client_upgrade = False
        if type(server_upgrade) is not bool:
            add_error(
                f"{path}.server.upgrade",
                "HttpServer upgrade must be a JSON boolean.",
            )
            server_upgrade = False
        if client_upgrade and server_upgrade:
            client_token = client_settings.get("upgrade-protocol", "h2c")
            server_token = server_settings.get("upgrade-protocol", "h2c")
            if client_token != server_token:
                add_error(
                    f"{path}.upgrade-protocol",
                    "HttpClient and HttpServer must use the same HTTP/1.1 upgrade token.",
                )
            else:
                checks.append("HTTP/1.1 upgrade token match")
        elif client_upgrade and not server_upgrade:
            add_warning(
                f"{path}.upgrade",
                "HttpClient may request an HTTP/1.1 upgrade that HttpServer will not accept; confirm the normal HTTP/1.1 fallback is suitable.",
            )

    checks.append("HTTP request/response transport pairing")
    return checks

def _check_socks5_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    client_nodes: dict[str, dict[str, Any]],
    server_nodes: dict[str, dict[str, Any]],
    client_name: str,
    server_name: str,
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Check SOCKS5 authentication, command and documented UDP carrier requirements."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "SOCKS5 settings are not objects; per-node schema validation is required.",
        )
        return ["SOCKS5 node-type pairing only"]

    username_fields = [
        field for field in ("user", "username") if field in client_settings
    ]
    password_fields = [
        field for field in ("pass", "password") if field in client_settings
    ]
    if len(username_fields) > 1:
        add_error(
            f"{path}.client.user",
            "Socks5Client must use only one username alias: user or username.",
        )
    if len(password_fields) > 1:
        add_error(
            f"{path}.client.pass",
            "Socks5Client must use only one password alias: pass or password.",
        )
    if (
        len(username_fields) == 1
        and len(password_fields) == 1
        and (username_fields[0], password_fields[0]) not in {
            ("user", "pass"),
            ("username", "password"),
        }
    ):
        add_error(
            f"{path}.client.credentials",
            "Socks5Client must use matching aliases: user/pass or username/password.",
        )
    if bool(username_fields) != bool(password_fields):
        add_error(
            f"{path}.client.credentials",
            "Socks5Client must configure username and password together.",
        )

    client_credentials_valid = False
    if len(username_fields) == 1 and len(password_fields) == 1:
        username_valid = _validate_socks_credential(
            client_settings.get(username_fields[0]),
            f"{path}.client.{username_fields[0]}",
            "username",
            add_error,
        )
        password_valid = _validate_socks_credential(
            client_settings.get(password_fields[0]),
            f"{path}.client.{password_fields[0]}",
            "password",
            add_error,
        )
        client_credentials_valid = username_valid and password_valid
        if client_credentials_valid:
            checks.append("Socks5Client username/password pair shape and byte limits")

    auth_reference_present = "auth-client-node-name" in server_settings
    no_auth_present = "no-auth" in server_settings
    no_auth_value = server_settings.get("no-auth")
    if no_auth_present and type(no_auth_value) is not bool:
        add_error(
            f"{path}.server.no-auth",
            "Socks5Server no-auth must be a JSON boolean.",
        )

    if auth_reference_present and no_auth_value is True:
        add_error(
            f"{path}.server.authentication",
            "Socks5Server must choose authenticated mode or no-auth=true, not both.",
        )
    elif auth_reference_present:
        reference = server_settings.get("auth-client-node-name")
        if not isinstance(reference, str) or not reference.strip():
            add_error(
                f"{path}.server.auth-client-node-name",
                "Authenticated SOCKS5 mode requires a non-empty AuthenticationClient node name.",
            )
        else:
            auth_node = server_nodes.get(reference)
            if auth_node is None or auth_node.get("type") != "AuthenticationClient":
                add_error(
                    f"{path}.server.auth-client-node-name",
                    "Socks5Server auth-client-node-name must reference an existing AuthenticationClient in the server config.",
                )
            else:
                checks.append("Socks5Server AuthenticationClient reference")
                if not client_credentials_valid:
                    add_error(
                        f"{path}.client.credentials",
                        "An authenticated Socks5Server requires Socks5Client username and password credentials.",
                    )
                else:
                    add_warning(
                        f"{path}.server.authentication",
                        "The SOCKS username:password lookup is handled by AuthenticationClient and cannot be verified from these two config documents.",
                    )
    elif no_auth_value is True:
        checks.append("Socks5Server explicit no-auth mode")
        add_warning(
            f"{path}.server.authentication",
            "no-auth mode creates no authenticated user identity for per-user policy; restrict who can reach this SOCKS5 listener.",
        )
        if client_credentials_valid:
            add_warning(
                f"{path}.client.credentials",
                "The client has credentials configured while the server selects no-auth mode; the credentials are not used to authenticate this server.",
            )
    else:
        add_error(
            f"{path}.server.authentication",
            "Socks5Server must select exactly one authentication mode: auth-client-node-name or no-auth=true.",
        )

    for field, default in (("connect", True), ("udp", False)):
        value = server_settings.get(field, default)
        if type(value) is not bool:
            add_error(
                f"{path}.server.{field}",
                f"Socks5Server {field} must be a JSON boolean.",
            )
    connect_enabled = server_settings.get("connect", True) is True
    udp_enabled = server_settings.get("udp", False) is True
    if not connect_enabled and not udp_enabled:
        add_error(
            f"{path}.server.commands",
            "Socks5Server must enable at least one of connect or udp.",
        )

    client_input_commands, client_input_known = _known_input_commands(
        client_name,
        client_nodes,
    )
    protocol_fields = [
        field for field in ("protocol", "proto") if field in client_settings
    ]
    protocol = client_settings.get(protocol_fields[0]) if len(protocol_fields) == 1 else "tcp"
    protocol_is_string = isinstance(protocol, str)
    dynamic_protocol = protocol_is_string and protocol in {
        "dest_context->protocol",
        "line->dest_ctx->protocol",
    }
    static_udp_protocol = protocol_is_string and protocol in {
        "udp",
        "udp-associate",
    }
    if dynamic_protocol and not client_input_known:
        add_warning(
            f"{path}.client.protocol",
            "The upstream source does not identify a documented TCP/UDP line type; both server commands are required conservatively for dynamic protocol selection.",
        )
    dynamic_commands = (
        tuple(sorted(client_input_commands))
        if dynamic_protocol and client_input_known
        else ("connect", "udp")
    )
    checks.extend(
        _check_protocol_command_pair(
            client_settings,
            server_settings,
            path,
            "Socks5Client",
            "Socks5Server",
            add_error,
            dynamic_commands,
        )
    )

    if udp_enabled:
        advertised_fields = [
            field for field in ("ipv4", "udp-ipv4") if field in server_settings
        ]
        if len(advertised_fields) != 1:
            add_error(
                f"{path}.server.udp-address",
                "Socks5Server with udp=true must configure exactly one advertised IPv4 address: ipv4 or udp-ipv4.",
            )
        elif isinstance(server_settings.get(advertised_fields[0]), str):
            try:
                advertised_address = ipaddress.ip_address(
                    server_settings[advertised_fields[0]]
                )
            except ValueError:
                advertised_address = None
            if advertised_address is not None and advertised_address.is_unspecified:
                add_error(
                    f"{path}.server.{advertised_fields[0]}",
                    "Socks5Server UDP relay address must be a concrete address reachable by clients, not an unspecified wildcard bind address.",
                )

        _, reverse = _config_adjacency(server_nodes)
        upstream = _reachable_nodes(server_name, reverse)
        upstream_types = {
            server_nodes[name].get("type")
            for name in upstream
            if name in server_nodes
        }
        has_tcp_control = bool(upstream_types & {"TcpListener", "TcpUdpListener"})
        has_udp_provider = bool(upstream_types & {"UdpListener", "TcpUdpListener"})
        if not has_tcp_control:
            add_error(
                f"{path}.server.udp-carrier",
                "Socks5Server UDP ASSOCIATE requires an upstream TCP control listener; use TcpUdpListener for the normal topology.",
            )
        if not has_udp_provider:
            add_error(
                f"{path}.server.udp-carrier",
                "Socks5Server udp=true requires an upstream dynamic UDP provider, normally TcpUdpListener; TcpListener alone is insufficient.",
            )
        if (
            has_tcp_control
            and has_udp_provider
            and "TcpUdpListener" not in upstream_types
        ):
            add_warning(
                f"{path}.server.udp-carrier",
                "Separate TCP and UDP listener ancestors were found. Confirm they converge on the same finalized callback path into Socks5Server.",
            )
        if has_tcp_control and has_udp_provider:
            checks.append("Socks5Server upstream TCP control and dynamic UDP provider")

        server_next = server_node.get("next")
        server_next_node = (
            server_nodes.get(server_next)
            if isinstance(server_next, str)
            else None
        )
        server_next_type = (
            server_next_node.get("type")
            if isinstance(server_next_node, dict)
            else None
        )
        if server_next_type == "TcpConnector":
            add_error(
                f"{path}.server.next",
                "Socks5Server udp=true cannot send UDP relay datagrams through a direct TcpConnector-only next node; use TcpUdpConnector or a UDP-capable custom path.",
            )
        elif server_next_type == "UdpConnector" and connect_enabled:
            add_error(
                f"{path}.server.next",
                "Socks5Server with connect=true and udp=true needs a next path for both TCP and UDP; a direct UdpConnector is UDP-only.",
            )
        elif server_next_type == "TcpUdpConnector":
            checks.append("Socks5Server UDP output uses TcpUdpConnector")
        elif server_next_type == "UdpConnector":
            add_warning(
                f"{path}.server.next",
                "A direct UdpConnector is selected for UDP-only output. Confirm that connect is disabled and this UDP-only downstream is supported by the installed WaterWall build.",
            )
        else:
            add_warning(
                f"{path}.server.next",
                "The Socks5Server next path is not a direct TcpUdpConnector. Confirm that it carries UDP datagrams and any enabled TCP CONNECT streams.",
            )

    client_uses_udp = static_udp_protocol or (
        dynamic_protocol and "udp" in dynamic_commands
    )
    if (
        static_udp_protocol
        and client_input_known
        and "udp" not in client_input_commands
    ):
        add_error(
            f"{path}.client.protocol",
            "Static SOCKS5 UDP mode requires an upstream UDP-capable source such as UdpListener, TcpUdpListener or PacketsToConnection.",
        )
    elif static_udp_protocol and not client_input_known:
        add_warning(
            f"{path}.client.protocol",
            "The upstream source type is not recognized; verify that it supplies UDP application lines to Socks5Client.",
        )
    if client_uses_udp:
        next_name = client_node.get("next")
        next_node = client_nodes.get(next_name) if isinstance(next_name, str) else None
        next_type = next_node.get("type") if isinstance(next_node, dict) else None
        if next_type in {"TcpConnector", "UdpConnector"}:
            add_error(
                f"{path}.client.next",
                "Socks5Client UDP ASSOCIATE needs both a TCP control line and UDP relay line; a direct single-protocol connector cannot carry both. Use TcpUdpConnector or a documented custom carrier.",
            )
        elif next_type != "TcpUdpConnector":
            add_warning(
                f"{path}.client.next",
                "The Socks5Client next path is not a direct TcpUdpConnector. Confirm that the complete carrier path supports both TCP control and UDP relay lines.",
            )
        else:
            checks.append("Socks5Client UDP control/relay carrier uses TcpUdpConnector")

    return checks

def _trojan_raw_password_hash(value: Any) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return hashlib.sha224(value.encode("utf-8")).hexdigest()


def _trojan_client_password_hash(
    settings: dict[str, Any],
    path: str,
    add_error: Any,
) -> str | None:
    raw_fields = ("password", "pass")
    digest_fields = ("sha224", "password-sha224", "password_sha224")
    configured = [
        field for field in (*raw_fields, *digest_fields) if field in settings
    ]
    if len(configured) != 1:
        add_error(
            f"{path}.client.password",
            "TrojanClient must configure exactly one raw password or SHA224 digest field.",
        )
        return None

    field = configured[0]
    value = settings.get(field)
    if field in raw_fields:
        digest = _trojan_raw_password_hash(value)
        if digest is None:
            add_error(
                f"{path}.client.{field}",
                "TrojanClient raw password must be a non-empty string.",
            )
        return digest

    if not isinstance(value, str) or re.fullmatch(r"[0-9a-fA-F]{56}", value) is None:
        add_error(
            f"{path}.client.{field}",
            "TrojanClient SHA224 digest must contain exactly 56 hexadecimal characters.",
        )
        return None
    return value.casefold()


def _check_trojan_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    server_nodes: dict[str, dict[str, Any]],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare Trojan SHA224 credentials and documented TCP/UDP command flags."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "Trojan settings are not objects; per-node schema validation is required.",
        )
        return ["Trojan node-type pairing only"]

    client_digest = _trojan_client_password_hash(
        client_settings,
        path,
        add_error,
    )

    database_mode = "auth-client-node-name" in server_settings
    local_fields = [
        field
        for field in ("password", "pass", "passwords", "users", "clients")
        if field in server_settings
    ]
    local_server_digests: set[str] = set()

    if database_mode:
        if local_fields:
            add_error(
                f"{path}.server.authentication",
                "TrojanServer must choose either AuthenticationClient database auth or local passwords, not both.",
            )
        reference = server_settings.get("auth-client-node-name")
        if not isinstance(reference, str) or not reference.strip():
            add_error(
                f"{path}.server.auth-client-node-name",
                "Database authentication requires an AuthenticationClient node name.",
            )
        else:
            auth_node = server_nodes.get(reference)
            if auth_node is None or auth_node.get("type") != "AuthenticationClient":
                add_error(
                    f"{path}.server.auth-client-node-name",
                    "TrojanServer auth-client-node-name must reference an existing AuthenticationClient in the server config.",
                )
            else:
                add_warning(
                    f"{path}.server.authentication",
                    "Password membership is managed by AuthenticationClient and cannot be verified from these two config documents.",
                )
        checks.append("TrojanServer AuthenticationClient reference")
    else:
        scalar_fields = [field for field in ("password", "pass") if field in server_settings]
        array_fields = [
            field for field in ("passwords", "users", "clients") if field in server_settings
        ]
        if len(scalar_fields) > 1 or len(array_fields) > 1 or len(scalar_fields) + len(array_fields) != 1:
            add_error(
                f"{path}.server.authentication",
                "TrojanServer must configure exactly one local password mode: password/pass, passwords, users or clients.",
            )
        else:
            field = (scalar_fields + array_fields)[0]
            raw_entries = server_settings.get(field)
            if field in scalar_fields:
                entries = [raw_entries]
            elif isinstance(raw_entries, list) and raw_entries:
                entries = raw_entries
            else:
                entries = []
                add_error(
                    f"{path}.server.{field}",
                    "TrojanServer local password entries must be a non-empty list.",
                )

            for index, entry in enumerate(entries):
                password_value = entry
                password_path = f"{path}.server.{field}"
                if field in {"users", "clients"}:
                    password_path += f"[{index}]"
                    if isinstance(entry, dict):
                        aliases = [
                            key for key in ("password", "pass") if key in entry
                        ]
                        if len(aliases) != 1:
                            add_error(
                                password_path,
                                "Each TrojanServer user object must contain exactly one password field.",
                            )
                            continue
                        password_value = entry.get(aliases[0])
                        password_path += f".{aliases[0]}"

                digest = _trojan_raw_password_hash(password_value)
                if digest is None:
                    add_error(
                        password_path,
                        "TrojanServer local password entries must be non-empty strings.",
                    )
                    continue
                if digest in local_server_digests:
                    add_error(
                        password_path,
                        "TrojanServer local authentication entries must not contain duplicate passwords.",
                    )
                    continue
                local_server_digests.add(digest)

            checks.append("TrojanClient SHA224 password membership in TrojanServer local password entries")
            if client_digest is not None and local_server_digests and client_digest not in local_server_digests:
                add_error(
                    f"{path}.password",
                    "The TrojanClient password does not match any TrojanServer local authentication entry.",
                )

    checks.extend(
        _check_protocol_command_pair(
            client_settings,
            server_settings,
            path,
            "TrojanClient",
            "TrojanServer",
            add_error,
        )
    )
    return checks


def _check_mux_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Check WaterWall MUX keepalive and per-parent child admission semantics."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "MUX settings are not objects; per-node schema validation is required.",
        )
        return ["MuxClient/MuxServer node-type pairing only"]

    client_keepalive = client_settings.get("keepalive", True)
    server_keepalive = server_settings.get("keepalive", True)
    if type(client_keepalive) is not bool:
        add_error(
            f"{path}.client.keepalive",
            "MuxClient keepalive must be a JSON boolean.",
        )
    if type(server_keepalive) is not bool:
        add_error(
            f"{path}.server.keepalive",
            "MuxServer keepalive must be a JSON boolean.",
        )
    if client_keepalive is True and server_keepalive is False:
        add_warning(
            f"{path}.keepalive",
            "MuxClient sends Ping probes but MuxServer keepalive=false consumes them without Pong; MuxClient will not enforce keepalive timeouts or health-based parent replacement for this peer.",
        )
    elif client_keepalive is True and server_keepalive is True:
        checks.append("MuxClient Ping probes have a MuxServer Pong responder")
    elif client_keepalive is False:
        checks.append("MuxClient keepalive probes are disabled")

    client_max_children = client_settings.get("max-children", 10000)
    server_max_children = server_settings.get("max-children", 10000)
    if type(client_max_children) is not int or client_max_children < 1:
        add_error(
            f"{path}.client.max-children",
            "MuxClient max-children must be a positive JSON integer.",
        )
    if type(server_max_children) is not int or server_max_children < 1:
        add_error(
            f"{path}.server.max-children",
            "MuxServer max-children must be a positive JSON integer.",
        )
    if (
        type(client_max_children) is int
        and client_max_children > 0
        and type(server_max_children) is int
        and server_max_children > 0
    ):
        if client_max_children > server_max_children:
            add_warning(
                f"{path}.max-children",
                "MuxClient may attach more children to one parent than MuxServer accepts; once the server per-parent cap is reached, additional Open frames can be rejected. Align the limits when full configured capacity is required.",
            )
        else:
            checks.append("MuxClient per-parent child cap does not exceed MuxServer cap")

    server_max_live_children = server_settings.get("max-live-children", 0)
    if type(server_max_live_children) is not int or server_max_live_children < 0:
        add_error(
            f"{path}.server.max-live-children",
            "MuxServer max-live-children must be a non-negative JSON integer.",
        )
    elif server_max_live_children > 0:
        if (
            type(server_max_children) is int
            and server_max_children > server_max_live_children
        ):
            add_error(
                f"{path}.server.max-children",
                "MuxServer max-children must not exceed non-zero max-live-children.",
            )
        elif type(server_max_children) is int and server_max_children > 0:
            checks.append(
                "MuxServer per-parent max-children does not exceed aggregate max-live-children"
            )
        add_warning(
            f"{path}.server.max-live-children",
            "MuxServer max-live-children is an aggregate admission ceiling across parents and workers; there is no corresponding MuxClient setting, so new Opens may be rejected under aggregate load.",
        )

    if "memory-fallback-max-live-children" in server_settings:
        memory_fallback = server_settings.get("memory-fallback-max-live-children")
        if type(memory_fallback) is not int or memory_fallback <= 0:
            add_error(
                f"{path}.server.memory-fallback-max-live-children",
                "MuxServer memory-fallback-max-live-children must be a positive JSON integer.",
            )
        elif (
            type(server_max_live_children) is int
            and server_max_live_children > 0
            and memory_fallback > server_max_live_children
        ):
            add_error(
                f"{path}.server.memory-fallback-max-live-children",
                "MuxServer memory-fallback-max-live-children must not exceed non-zero max-live-children.",
            )
        else:
            checks.append(
                "MuxServer memory fallback live-child ceiling is positive and within aggregate max-live-children"
            )
    elif (
        type(server_max_live_children) is int
        and server_max_live_children > 0
    ):
        add_warning(
            f"{path}.server.memory-fallback-max-live-children",
            "The default memory-fallback-max-live-children is derived from the WaterWall RAM profile. This config-only validator cannot confirm the effective profile default is no greater than the configured max-live-children; set it explicitly when configuring a non-zero aggregate cap.",
        )

    client_mode = client_settings.get("mode")
    if isinstance(client_mode, str) and client_mode in {
        "timer",
        "counter",
        "fixed-connections-count",
    }:
        checks.append(
            "MuxClient parent-rotation mode is client-only; MuxServer does not require a matching mode"
        )

    add_warning(
        path,
        "Mux settings are not required to be identical: MuxClient buffer limits and mode-specific rotation settings are directional/local controls. Confirm that the complete parent transport path is a reliable stream transport with ordered byte delivery; QUIC is supported when the WaterWall QUIC pair provides its reliable stream.",
    )
    return checks

def _check_keepalive_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Validate documented KeepAliveClient local settings and peer pairing."""
    client_settings = client_node.get("settings", {})
    server_settings = server_node.get("settings", {})
    if not isinstance(client_settings, dict):
        add_warning(
            f"{path}.client.settings",
            "KeepAliveClient settings are not an object; per-node schema validation is required.",
        )
        client_settings = {}
    if not isinstance(server_settings, dict):
        add_warning(
            f"{path}.server.settings",
            "KeepAliveServer settings are not an object; per-node schema validation is required.",
        )
        server_settings = {}

    ping_interval = client_settings.get("ping-interval", 30000)
    if type(ping_interval) is not int or ping_interval < 1:
        add_error(
            f"{path}.client.ping-interval",
            "KeepAliveClient ping-interval must be a JSON integer of at least 1 millisecond.",
        )

    sensitive_mode = client_settings.get("sensitive-mode", False)
    if type(sensitive_mode) is not bool:
        add_error(
            f"{path}.client.sensitive-mode",
            "KeepAliveClient sensitive-mode must be a JSON boolean.",
        )

    tolerance = client_settings.get("tolerance-ms", 90000)
    if type(tolerance) is not int or not 1 <= tolerance <= 2147483647:
        add_error(
            f"{path}.client.tolerance-ms",
            "KeepAliveClient tolerance-ms must be a JSON integer from 1 through 2147483647.",
        )

    if server_settings:
        add_warning(
            f"{path}.server.settings",
            "The current KeepAliveServer documentation defines no server-specific settings; verify any supplied keys against the exact installed WaterWall version.",
        )

    add_warning(
        path,
        "KeepAlive framing requires a TCP-capable path that preserves the five-byte frame headers and payload bytes exactly between peers. This config-pair check cannot prove every intermediate node or transport preserves that byte stream.",
    )
    return [
        "KeepAliveClient/KeepAliveServer node-type pairing",
        "KeepAliveClient ping interval and watchdog settings validated locally",
        "KeepAliveServer has no documented peer-equality settings",
    ]



def _check_connection_fisher_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Validate ConnectionFisherClient's local candidate count and peer semantics."""
    client_settings = client_node.get("settings", {})
    server_settings = server_node.get("settings", {})
    if not isinstance(client_settings, dict):
        add_warning(
            f"{path}.client.settings",
            "ConnectionFisherClient settings are not an object; per-node schema validation is required.",
        )
        client_settings = {}
    if not isinstance(server_settings, dict):
        add_warning(
            f"{path}.server.settings",
            "ConnectionFisherServer settings are not an object; per-node schema validation is required.",
        )
        server_settings = {}

    simultaneous_tries = client_settings.get("simultaneous-tries-perline", 2)
    if type(simultaneous_tries) is not int or simultaneous_tries < 1:
        add_error(
            f"{path}.client.simultaneous-tries-perline",
            "ConnectionFisherClient simultaneous-tries-perline must be a JSON integer of at least 1.",
        )

    if server_settings:
        add_warning(
            f"{path}.server.settings",
            "The current ConnectionFisherServer implementation defines no server-specific settings; verify any supplied keys against the exact installed WaterWall version.",
        )

    add_warning(
        path,
        "ConnectionFisher uses fixed public FISH? and FISH! probe markers. They identify a matching peer but do not authenticate, encrypt, or integrity-protect traffic; the pair check also cannot prove that every intermediate node preserves a TCP-capable stream path.",
    )
    return [
        "ConnectionFisherClient/ConnectionFisherServer node-type pairing",
        "ConnectionFisherClient simultaneous-tries-perline default and minimum validated locally",
        "ConnectionFisherServer has no documented peer settings",
    ]


def _check_vless_pair(
    client_node: dict[str, Any],
    server_node: dict[str, Any],
    server_nodes: dict[str, dict[str, Any]],
    path: str,
    add_error: Any,
    add_warning: Any,
) -> list[str]:
    """Compare documented VLESS identity and command capabilities across peers."""
    checks: list[str] = []
    client_settings = client_node.get("settings")
    server_settings = server_node.get("settings")
    if not isinstance(client_settings, dict) or not isinstance(server_settings, dict):
        add_warning(
            path,
            "VLESS settings are not objects; per-node schema validation is required.",
        )
        return ["VLESS node-type pairing only"]

    client_uuid_fields = [
        field for field in VLESS_CLIENT_UUID_FIELDS if field in client_settings
    ]
    client_uuid: str | None = None
    if len(client_uuid_fields) != 1:
        add_error(
            f"{path}.client.uuid",
            "VlessClient must configure exactly one UUID field: uuid, id or user-id.",
        )
    else:
        client_uuid = _normalize_vless_uuid(
            client_settings.get(client_uuid_fields[0])
        )
        if client_uuid is None:
            add_error(
                f"{path}.client.{client_uuid_fields[0]}",
                "VlessClient UUID must be a dashed RFC4122 UUID or 32-character hexadecimal UUID.",
            )

    database_mode = "auth-client-node-name" in server_settings
    local_fields = [
        field for field in VLESS_SERVER_UUID_FIELDS if field in server_settings
    ]
    local_server_uuids: set[str] = set()

    if database_mode:
        if local_fields:
            add_error(
                f"{path}.server.authentication",
                "VlessServer must choose either AuthenticationClient database auth or local UUID entries, not both.",
            )
        reference = server_settings.get("auth-client-node-name")
        if not isinstance(reference, str) or not reference.strip():
            add_error(
                f"{path}.server.auth-client-node-name",
                "Database authentication requires an AuthenticationClient node name.",
            )
        else:
            auth_node = server_nodes.get(reference)
            if auth_node is None or auth_node.get("type") != "AuthenticationClient":
                add_error(
                    f"{path}.server.auth-client-node-name",
                    "VlessServer auth-client-node-name must reference an existing AuthenticationClient in the server config.",
                )
            else:
                add_warning(
                    f"{path}.server.authentication",
                    "UUID membership is managed by AuthenticationClient and cannot be verified from these two config documents.",
                )
        checks.append("VlessServer AuthenticationClient reference")
    else:
        scalar_fields = [field for field in ("uuid", "id") if field in server_settings]
        array_fields = [
            field for field in ("uuids", "users", "clients") if field in server_settings
        ]
        if len(scalar_fields) > 1 or len(array_fields) > 1 or len(scalar_fields) + len(array_fields) != 1:
            add_error(
                f"{path}.server.authentication",
                "VlessServer must configure exactly one local UUID mode: uuid/id, uuids, users or clients.",
            )
        else:
            field = (scalar_fields + array_fields)[0]
            raw_entries = server_settings.get(field)
            if field in {"uuid", "id"}:
                entries = [raw_entries]
            elif isinstance(raw_entries, list) and raw_entries:
                entries = raw_entries
            else:
                entries = []
                add_error(
                    f"{path}.server.{field}",
                    "VlessServer local UUID entries must be a non-empty list.",
                )

            for index, entry in enumerate(entries):
                identity_value = entry
                identity_path = f"{path}.server.{field}"
                if field in {"users", "clients"}:
                    identity_path += f"[{index}]"
                    if isinstance(entry, dict):
                        aliases = [
                            key for key in ("uuid", "id", "user-id") if key in entry
                        ]
                        if len(aliases) != 1:
                            add_error(
                                identity_path,
                                "Each VlessServer user object must contain exactly one UUID field.",
                            )
                            continue
                        identity_value = entry.get(aliases[0])
                        identity_path += f".{aliases[0]}"
                normalized = _normalize_vless_uuid(identity_value)
                if normalized is None:
                    add_error(
                        identity_path,
                        "VlessServer local authentication entries must contain valid UUID values.",
                    )
                    continue
                if normalized in local_server_uuids:
                    add_error(
                        identity_path,
                        "VlessServer local authentication entries must not contain duplicate UUIDs.",
                    )
                    continue
                local_server_uuids.add(normalized)

            checks.append("VlessClient UUID membership in VlessServer local authentication entries")
            if client_uuid is not None and local_server_uuids and client_uuid not in local_server_uuids:
                add_error(
                    f"{path}.uuid",
                    "The VlessClient UUID is not present in the VlessServer local authentication entries.",
                )

    checks.extend(
        _check_protocol_command_pair(
            client_settings,
            server_settings,
            path,
            "VlessClient",
            "VlessServer",
            add_error,
        )
    )
    return checks



def _check_reverse_mux_placement(
    client_nodes: dict[str, dict[str, Any]],
    server_nodes: dict[str, dict[str, Any]],
    client_positions: dict[str, int],
    server_positions: dict[str, int],
    declared_pairs: Any,
    add_error: Any,
) -> tuple[str | None, str | None, list[str], bool]:
    """Validate the guided Reverse/Mux boundary and known TCP/TLS/Reality parent paths."""
    if not isinstance(declared_pairs, list):
        return None, None, [], False

    pair_map: dict[str, str] = {}
    for pair in declared_pairs:
        if not isinstance(pair, dict):
            continue
        client_name = pair.get("client_node")
        server_name = pair.get("server_node")
        if isinstance(client_name, str) and isinstance(server_name, str):
            pair_map[client_name] = server_name

    reverse_clients = [
        (name, node) for name, node in client_nodes.items()
        if node.get("type") == "ReverseClient"
    ]
    mux_clients = [
        (name, node) for name, node in client_nodes.items()
        if node.get("type") == "MuxClient"
    ]
    reverse_servers = [
        (name, node) for name, node in server_nodes.items()
        if node.get("type") == "ReverseServer"
    ]
    mux_servers = [
        (name, node) for name, node in server_nodes.items()
        if node.get("type") == "MuxServer"
    ]

    # Ordinary Mux topologies and multi-path Advanced graphs remain under the
    # generic Mux rules. This strict helper is for the single guided Reverse pair.
    if not (len(reverse_clients) == len(reverse_servers) == len(mux_clients) == len(mux_servers) == 1):
        return None, None, [], False

    reverse_client_name, reverse_client = reverse_clients[0]
    reverse_server_name, _reverse_server = reverse_servers[0]
    mux_client_name, mux_client = mux_clients[0]
    mux_server_name, mux_server = mux_servers[0]
    error_count = 0

    def error(path: str, message: str) -> None:
        nonlocal error_count
        error_count += 1
        add_error(path, message)

    reverse_path = f"client_config.nodes[{client_positions.get(reverse_client_name, -1)}]"
    mux_path = f"client_config.nodes[{client_positions.get(mux_client_name, -1)}]"

    if pair_map.get(reverse_client_name) != reverse_server_name:
        error(
            reverse_path,
            "The guided ReverseClient must be explicitly paired with the ReverseServer receiving its Mux child streams.",
        )
    if reverse_client.get("next") != mux_client_name:
        error(
            f"{reverse_path}.next",
            "When Mux is enabled, ReverseClient.next must point directly to the paired MuxClient.",
        )
    if pair_map.get(mux_client_name) != mux_server_name:
        error(
            mux_path,
            "The guided MuxClient must be explicitly paired with the MuxServer on its peer transport.",
        )
    if mux_server.get("next") != reverse_server_name:
        error(
            f"server_config.nodes[{server_positions.get(mux_server_name, -1)}].next",
            "The guided MuxServer.next must point directly to the paired ReverseServer.",
        )

    carrier_name = mux_client.get("next")
    carrier_node = client_nodes.get(carrier_name) if isinstance(carrier_name, str) else None
    secure_client_name: str | None = None
    secure_server_name: str | None = None
    connector_name: str | None = None
    fully_verified = False

    if carrier_node is not None and carrier_node.get("type") == "TcpConnector":
        connector_name = carrier_name
        fully_verified = True
    elif carrier_node is not None and carrier_node.get("type") in {"TlsClient", "RealityClient"}:
        secure_client_name = carrier_name
        secure_client_type = carrier_node.get("type")
        secure_server_type = "TlsServer" if secure_client_type == "TlsClient" else "RealityServer"
        secure_server_name = pair_map.get(secure_client_name)
        secure_server_node = (
            server_nodes.get(secure_server_name)
            if isinstance(secure_server_name, str)
            else None
        )
        if secure_server_node is None or secure_server_node.get("type") != secure_server_type:
            error(
                f"{mux_path}.next",
                f"The guided {secure_client_type} after MuxClient must be explicitly paired with {secure_server_type}.",
            )
        next_name = carrier_node.get("next")
        next_node = client_nodes.get(next_name) if isinstance(next_name, str) else None
        if next_node is None or next_node.get("type") != "TcpConnector":
            error(
                f"client_config.nodes[{client_positions.get(secure_client_name, -1)}].next",
                f"The guided {secure_client_type} parent transport must continue directly to TcpConnector.",
            )
        else:
            connector_name = next_name
        fully_verified = True
    else:
        # Other reliable stream stacks remain available to Advanced Graph. Their
        # exact transport chain is intentionally not inferred by this template checker.
        carrier_type = carrier_node.get("type") if carrier_node is not None else None
        if not isinstance(carrier_type, str):
            error(
                f"{mux_path}.next",
                "MuxClient.next must reference a parent transport node.",
            )

    if connector_name is not None:
        connector_node = client_nodes.get(connector_name)
        if connector_node is None or connector_node.get("type") != "TcpConnector":
            error(
                f"{mux_path}.next",
                "The guided Mux parent path must terminate at its paired TcpConnector.",
            )
        listener_name = pair_map.get(connector_name)
        listener_node = (
            server_nodes.get(listener_name)
            if isinstance(listener_name, str)
            else None
        )
        if listener_node is None or listener_node.get("type") != "TcpListener":
            error(
                f"client_config.nodes[{client_positions.get(connector_name, -1)}]",
                "The guided Mux parent TcpConnector must be explicitly paired with its Server TcpListener.",
            )
        elif secure_server_name is None:
            if listener_node.get("next") != mux_server_name:
                error(
                    f"server_config.nodes[{server_positions.get(listener_name, -1)}].next",
                    "For plain TCP Mux, the paired peer TcpListener must feed MuxServer directly.",
                )
        else:
            if listener_node.get("next") != secure_server_name:
                error(
                    f"server_config.nodes[{server_positions.get(listener_name, -1)}].next",
                    "The paired peer TcpListener must feed the paired TLS/Reality Server node.",
                )
            if (
                isinstance(secure_server_name, str)
                and isinstance(server_nodes.get(secure_server_name), dict)
                and server_nodes[secure_server_name].get("next") != mux_server_name
            ):
                error(
                    f"server_config.nodes[{server_positions.get(secure_server_name, -1)}].next",
                    "The paired TLS/Reality Server node must feed MuxServer directly.",
                )

    checks: list[str] = []
    if error_count == 0:
        checks.extend([
            "ReverseClient feeds MuxClient directly",
            "MuxServer feeds ReverseServer directly and ReverseServer retains direct Bridge adjacency",
        ])
        if fully_verified:
            checks.append("Mux parent transport is a paired ordered TCP/TLS/Reality byte stream")
        else:
            checks.append("Mux reverse placement is checked; the complete custom parent stream stack needs separate review")
    return mux_client_name, mux_server_name, checks, fully_verified


def validate_config_pair(request: dict[str, Any]) -> dict[str, Any]:
    """Validate client/server config graphs and explicitly declared node pairs.

    Request shape:
      {
        "client_config": { ... WaterWall config ... },
        "server_config": { ... WaterWall config ... },
        "pairs": [
          {"client_node": "enc-out", "server_node": "enc-in"}
        ]
      }
    """
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []
    pair_checks: list[dict[str, Any]] = []

    def add_error(path: str, message: str) -> None:
        errors.append(_issue(path, message))

    def add_warning(path: str, message: str) -> None:
        warnings.append(_issue(path, message))

    for key in sorted(set(request) - {"client_config", "server_config", "pairs", "client_endpoint", "server_endpoint"}):
        add_warning(
            key,
            "Unknown pair-request field is ignored; the submitted data is not modified.",
        )

    client_document = request.get("client_config")
    server_document = request.get("server_config")
    if not isinstance(client_document, dict):
        add_error("client_config", "A client_config WaterWall document is required.")
        client_graph = None
        client_nodes: dict[str, dict[str, Any]] = {}
        client_positions: dict[str, int] = {}
    else:
        try:
            client_graph = validate_config_graph(client_document)
        except GraphValidationError as exc:
            raise PairValidationError("Client graph validation is unavailable") from exc
        client_nodes, client_positions = _named_nodes(client_document)
        for item in client_graph["errors"]:
            mark_path = re.fullmatch(r"nodes\[(\d+)\]\.settings\.mark", item["path"])
            raw_nodes = client_document.get("nodes")
            if mark_path and isinstance(raw_nodes, list):
                mark_index = int(mark_path.group(1))
                if (
                    mark_index < len(raw_nodes)
                    and isinstance(raw_nodes[mark_index], dict)
                    and raw_nodes[mark_index].get("type") == "HeaderClient"
                ):
                    # JSON Schema pattern errors include the rejected value. Keep
                    # the path and rule while preventing the configured mark from
                    # being echoed in either nested or top-level pair diagnostics.
                    item["message"] = (
                        "HeaderClient mark must contain exactly 32 hexadecimal characters."
                    )
            add_error(f"client_config.{item['path']}", item["message"])
        for item in client_graph["warnings"]:
            add_warning(f"client_config.{item['path']}", item["message"])

    if not isinstance(server_document, dict):
        add_error("server_config", "A server_config WaterWall document is required.")
        server_graph = None
        server_nodes: dict[str, dict[str, Any]] = {}
        server_positions: dict[str, int] = {}
    else:
        try:
            server_graph = validate_config_graph(server_document)
        except GraphValidationError as exc:
            raise PairValidationError("Server graph validation is unavailable") from exc
        server_nodes, server_positions = _named_nodes(server_document)
        for item in server_graph["errors"]:
            add_error(f"server_config.{item['path']}", item["message"])
        for item in server_graph["warnings"]:
            add_warning(f"server_config.{item['path']}", item["message"])

    declared_pairs = request.get("pairs", [])
    if not isinstance(declared_pairs, list):
        add_error("pairs", "pairs must be an array of client_node/server_node objects.")
        declared_pairs = []

    used_clients: set[str] = set()
    used_servers: set[str] = set()

    for index, pair in enumerate(declared_pairs):
        path = f"pairs[{index}]"
        if not isinstance(pair, dict):
            add_error(path, "Every pair entry must be an object.")
            continue

        client_name = pair.get("client_node")
        server_name = pair.get("server_node")
        if not isinstance(client_name, str) or not client_name:
            add_error(f"{path}.client_node", "A non-empty client_node name is required.")
            continue
        if not isinstance(server_name, str) or not server_name:
            add_error(f"{path}.server_node", "A non-empty server_node name is required.")
            continue
        if client_name in used_clients:
            add_error(f"{path}.client_node", "A client node can be mapped only once.")
            continue

        client_node = client_nodes.get(client_name)
        server_node = server_nodes.get(server_name)
        if client_node is None:
            add_error(
                f"{path}.client_node",
                f"Client node '{client_name}' does not exist in client_config.",
            )
            continue
        if server_node is None:
            add_error(
                f"{path}.server_node",
                f"Server node '{server_name}' does not exist in server_config.",
            )
            continue

        client_type = client_node.get("type")
        server_type = server_node.get("type")
        if server_name in used_servers and not (
            client_type == "AuthenticationClient"
            and server_type == "AuthenticationServer"
        ):
            add_error(f"{path}.server_node", "A server node can be mapped only once.")
            continue

        expected_server_type = (
            CLIENT_SERVER_PAIRS.get(client_type)
            if isinstance(client_type, str)
            else None
        )
        if expected_server_type is None:
            add_error(
                f"{path}.client_node",
                f"{client_type!r} is not a supported client-side pair type.",
            )
            continue
        if server_type != expected_server_type:
            add_error(
                f"{path}.server_node",
                f"{client_type} must pair with {expected_server_type}, not {server_type!r}.",
            )
            continue

        used_clients.add(client_name)
        used_servers.add(server_name)
        client_index = client_positions.get(client_name, -1)
        server_index = server_positions.get(server_name, -1)
        pair_path = (
            f"client_config.nodes[{client_index}]"
            f"<->{server_name}@server_config.nodes[{server_index}]"
        )

        checks: list[str]
        if client_type == "AuthenticationClient":
            checks = _check_authentication_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "ReverseClient":
            checks = _check_reverse_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "Ping6Client":
            checks = _check_ping6_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "TesterClient":
            checks = _check_tester_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "HalfDuplexClient":
            checks = _check_half_duplex_pair(
                client_node,
                server_node,
                pair_path,
                add_warning,
            )
        elif client_type == "SpeedTestClient":
            checks = _check_speedtest_pair(
                client_node,
                server_node,
            )
        elif client_type == "EncryptionClient":
            checks = _check_encryption_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "ConnectionStripeClient":
            checks = _check_connection_stripe_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "Bgp4Client":
            checks = _check_bgp4_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "PacketsToStream":
            checks = _check_packets_to_stream_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "RtmpClient":
            checks = _check_rtmp_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "ObfuscatorClient":
            checks = _check_obfuscator_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "HeaderClient":
            checks = _check_header_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "MuxClient":
            checks = _check_mux_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "VmessClient":
            checks = _check_vmess_pair(
                client_node,
                server_node,
                client_nodes,
                client_name,
                server_nodes,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "VlessClient":
            checks = _check_vless_pair(
                client_node,
                server_node,
                server_nodes,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "TrojanClient":
            checks = _check_trojan_pair(
                client_node,
                server_node,
                server_nodes,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "Socks5Client":
            checks = _check_socks5_pair(
                client_node,
                server_node,
                client_nodes,
                server_nodes,
                client_name,
                server_name,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "HttpClient":
            checks = _check_http_pair(
                client_node,
                server_node,
                client_nodes,
                server_nodes,
                client_name,
                server_name,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "UdpOverTcpClient":
            checks = _check_udp_over_tcp_pair()
        elif client_type == "KeepAliveClient":
            checks = _check_keepalive_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "ConnectionFisherClient":
            checks = _check_connection_fisher_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "KcpClient":
            checks = _check_kcp_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
            )
        elif client_type == "QuicClient":
            checks = _check_quic_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
            )
        elif client_type == "RealityClient":
            checks = _check_reality_pair(
                client_node,
                server_node,
                server_nodes,
                pair_path,
                add_error,
            )
        elif client_type == "TlsClient":
            checks = _check_tls_pair(
                client_node,
                server_node,
                pair_path,
                add_error,
                add_warning,
            )
        elif client_type == "PingClient":
            checks = _check_ping_pair(client_node, server_node)
        elif client_type == "EnetClient":
            checks = _check_enet_pair(client_node, server_node)
        elif client_type == "GnsClient":
            checks = _check_gns_pair(client_node, server_node)
        elif client_type == "WireGuardClient":
            checks = _check_wireguard_pair(
                client_node,
                server_node,
                server_nodes,
                pair_path,
                add_error,
                add_warning,
            )
        else:
            checks = ["client/server node type pairing"]
            add_warning(
                pair_path,
                f"Only the documented {client_type}/{server_type} type pairing is checked; "
                "protocol-specific cross-side settings are not yet compared.",
            )

        pair_checks.append(
            {
                "client_node": client_name,
                "server_node": server_name,
                "client_type": client_type,
                "server_type": server_type,
                "checks": checks,
            }
        )

    mux_client_name, mux_server_name, mux_reverse_checks, mux_transport_verified = (
        _check_reverse_mux_placement(
            client_nodes,
            server_nodes,
            client_positions,
            server_positions,
            declared_pairs,
            add_error,
        )
    )
    if mux_client_name and mux_server_name and mux_reverse_checks:
        for item in pair_checks:
            if item.get("client_node") == mux_client_name and item.get("server_node") == mux_server_name:
                item["checks"].extend(mux_reverse_checks)
                break
        if mux_transport_verified:
            mux_pair_path = (
                f"client_config.nodes[{client_positions.get(mux_client_name, -1)}]"
                f"<->{mux_server_name}@server_config.nodes[{server_positions.get(mux_server_name, -1)}]"
            )
            warnings[:] = [
                item for item in warnings
                if not (
                    item.get("path") == mux_pair_path
                    and "Confirm that the complete parent transport path is a reliable stream transport" in item.get("message", "")
                )
            ]

    if isinstance(client_document, dict):
        for name, node in client_nodes.items():
            node_type = node.get("type")
            if (
                isinstance(node_type, str)
                and node_type in CLIENT_SERVER_PAIRS
                and node_type not in OPTIONAL_TRANSPORT_CLIENT_TYPES
                and name not in used_clients
            ):
                index = client_positions[name]
                add_error(
                    f"client_config.nodes[{index}]",
                    f"{node_type} requires an explicit pair mapping in pairs[].",
                )

    if isinstance(server_document, dict):
        expected_server_types = {
            server_type
            for client_type, server_type in CLIENT_SERVER_PAIRS.items()
            if client_type not in OPTIONAL_TRANSPORT_CLIENT_TYPES
        }
        for name, node in server_nodes.items():
            node_type = node.get("type")
            if (
                isinstance(node_type, str)
                and node_type in expected_server_types
                and name not in used_servers
            ):
                index = server_positions[name]
                add_error(
                    f"server_config.nodes[{index}]",
                    f"{node_type} requires an explicit pair mapping in pairs[].",
                )

    errors.sort(key=lambda item: (item["path"], item["message"]))
    warnings.sort(key=lambda item: (item["path"], item["message"]))
    graph_valid = bool(client_graph and client_graph["valid"] and server_graph and server_graph["valid"])
    valid = graph_valid and not errors

    return {
        "valid": valid,
        "pair_count": len(pair_checks),
        "pair_checks": pair_checks,
        "client_graph": client_graph,
        "server_graph": server_graph,
        "errors": errors,
        "warnings": warnings,
        "runtime_validation_required": True,
        "message": (
            "Both config graphs and the implemented node-pair checks passed. Validate both "
            "documents with the exact installed WaterWall builds before deployment."
            if valid
            else "The two-endpoint configuration contains graph or pair-validation errors."
        ),
    }
