"""Portable, copy/paste client bundles for the two-panel tunnel wizard.

The WWM1 envelope is URL-safe Base64, not encryption. It deliberately contains
only the generated Client graph (including its shared encryption secret), never
the Server graph or the Server's final local-service destination.
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import hmac
import ipaddress
import json
import re
import time
from typing import Any

BUNDLE_PREFIX = "WWM1:"
BUNDLE_FORMAT = "waterwall-manager-tunnel"
BUNDLE_VERSION = 1
MAX_BUNDLE_BYTES = 1024 * 1024
MAX_BUNDLE_CHARS = 2 * 1024 * 1024
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")


class TunnelBundleError(ValueError):
    """A portable tunnel bundle is malformed, unsafe, or unsupported."""


def _canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        raise TunnelBundleError("The tunnel bundle contains unsupported JSON values.") from None


def _decode_json_without_duplicate_keys(raw: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
        raise TunnelBundleError("The tunnel code is not valid UTF-8 JSON.") from None
    if not isinstance(value, dict):
        raise TunnelBundleError("The tunnel code must contain a JSON object.")
    return value


def _validate_address(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 255
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "/" in value
    ):
        raise TunnelBundleError(f"The {field} in the tunnel code is invalid.")
    return value


def _validate_connector_address(value: object, field: str) -> str:
    address = _validate_address(value, field)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    if parsed.is_unspecified:
        raise TunnelBundleError(f"The {field} must be a reachable address, not a wildcard listener address.")
    return address


def _validate_port(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise TunnelBundleError(f"The {field} in the tunnel code must be a port from 1 to 65535.")
    return value


def validate_client_endpoint_config(config: object) -> dict[str, Any]:
    """Accept only the small graph shape produced by the high-level tunnel builder."""
    if not isinstance(config, dict):
        raise TunnelBundleError("The tunnel code does not contain a Client config object.")
    size = len(_canonical_json(config))
    if size > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The Client config in the tunnel code is too large.")

    nodes = config.get("nodes")
    if not isinstance(nodes, list) or len(nodes) not in {2, 3}:
        raise TunnelBundleError("The tunnel code does not contain a supported Client graph.")
    if any(not isinstance(node, dict) for node in nodes):
        raise TunnelBundleError("The Client graph contains an invalid node.")

    names = [node.get("name") for node in nodes]
    if (
        any(not isinstance(name, str) or not name for name in names)
        or len(set(names)) != len(names)
    ):
        raise TunnelBundleError("The Client graph node names are invalid.")

    by_type: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        node_type = node.get("type")
        if node_type not in {"TcpListener", "EncryptionClient", "TcpConnector"}:
            raise TunnelBundleError("Only a generated TCP Client graph can be imported from this code.")
        by_type.setdefault(node_type, []).append(node)

    encrypted = "EncryptionClient" in by_type
    expected_types = {"TcpListener", "TcpConnector"}
    if encrypted:
        expected_types.add("EncryptionClient")
    if set(by_type) != expected_types or any(len(items) != 1 for items in by_type.values()):
        raise TunnelBundleError("The Client graph must contain one listener, one connector and at most one EncryptionClient.")
    if len(nodes) != (3 if encrypted else 2):
        raise TunnelBundleError("The Client graph has an unsupported number of nodes.")

    listener = by_type["TcpListener"][0]
    connector = by_type["TcpConnector"][0]
    listener_settings = listener.get("settings")
    connector_settings = connector.get("settings")
    if not isinstance(listener_settings, dict) or not isinstance(connector_settings, dict):
        raise TunnelBundleError("The Client listener or connector settings are invalid.")

    _validate_address(listener_settings.get("address"), "Client listen address")
    _validate_port(listener_settings.get("port"), "Client listen port")
    server_address = _validate_connector_address(connector_settings.get("address"), "Server address")
    server_port = _validate_port(connector_settings.get("port"), "Server port")

    if encrypted:
        encryption = by_type["EncryptionClient"][0]
        encryption_settings = encryption.get("settings")
        if not isinstance(encryption_settings, dict):
            raise TunnelBundleError("The Client encryption settings are invalid.")
        password = encryption_settings.get("password")
        salt = encryption_settings.get("salt")
        iterations = encryption_settings.get("kdf-iterations")
        if (
            not isinstance(password, str)
            or not password
            or len(password.encode("utf-8")) > 32
            or not isinstance(salt, str)
            or len(salt.encode("utf-8")) > 32
            or isinstance(iterations, bool)
            or not isinstance(iterations, int)
            or not 1 <= iterations <= 1_000_000
            or encryption_settings.get("algorithm") != "chacha20-poly1305"
            or encryption_settings.get("packet-mode", False) is not False
        ):
            raise TunnelBundleError("The generated AEAD Client settings are invalid.")
        if listener.get("next") != encryption.get("name") or encryption.get("next") != connector.get("name"):
            raise TunnelBundleError("The Client graph links do not match the supported encrypted tunnel layout.")
    elif listener.get("next") != connector.get("name"):
        raise TunnelBundleError("The Client graph links do not match the supported TCP forwarding layout.")

    if "next" in connector:
        raise TunnelBundleError("The Client connector must be the final node.")

    return {
        "config": config,
        "server": {"address": server_address, "port": server_port},
        "encrypted": encrypted,
    }


_REMOTE_EXIT_CLIENT_CHAINS: dict[str, tuple[str, ...]] = {
    "vless-tls": ("TcpUdpListener", "Socks5Server", "VlessClient", "TlsClient", "TcpConnector"),
    "vmess-tls": ("TcpUdpListener", "Socks5Server", "VmessClient", "TlsClient", "TcpConnector"),
    "trojan-tls": ("TcpUdpListener", "Socks5Server", "TrojanClient", "TlsClient", "TcpConnector"),
    "vmess-websocket-tls": (
        "TcpUdpListener", "Socks5Server", "VmessClient", "HttpClient", "TlsClient", "TcpConnector"
    ),
}




_DATAGRAM_CLIENT_LAYOUTS: dict[str, tuple[tuple[str, ...], tuple[str, ...], str, str]] = {
    "quic-udp": (
        ("TcpListener", "QuicClient", "UdpConnector"),
        ("application", "quic", "carrier"),
        "TcpListener",
        "UdpConnector",
    ),
    "kcp-udp": (
        ("TcpListener", "KcpClient", "UdpConnector"),
        ("application", "kcp", "carrier"),
        "TcpListener",
        "UdpConnector",
    ),
    "udp-over-tcp": (
        ("UdpListener", "UdpOverTcpClient", "TcpConnector"),
        ("udp-application", "udp-over-tcp", "tcp-carrier"),
        "UdpListener",
        "TcpConnector",
    ),
    "enet-udp": (
        ("TcpListener", "EnetClient", "UdpConnector"),
        ("application", "enet", "carrier"),
        "TcpListener",
        "UdpConnector",
    ),
    "gns-udp": (
        ("TcpListener", "GnsClient", "UdpConnector"),
        ("application", "gns", "carrier"),
        "TcpListener",
        "UdpConnector",
    ),
}


def _validate_datagram_client_endpoint_config(
    config: dict[str, Any],
    template: str,
) -> dict[str, Any]:
    """Validate one exact Client graph produced by the five UDP/datagram builders."""
    node_types, expected_names, listener_type, connector_type = _DATAGRAM_CLIENT_LAYOUTS[template]
    if set(config) - {"name", "author", "config-version", "core-minimum-version", "nodes"}:
        raise TunnelBundleError("The datagram Client config contains unsupported top-level fields.")
    config_name = config.get("name")
    if (
        not isinstance(config_name, str)
        or not config_name
        or config_name != config_name.strip()
        or len(config_name) > 128
        or any(ord(character) < 32 or ord(character) == 127 for character in config_name)
    ):
        raise TunnelBundleError("The datagram Client config name is invalid.")
    if "author" in config and config["author"] != "waterwall-manager":
        raise TunnelBundleError("The datagram Client config author is unsupported.")
    if template != "quic-udp" and "config-version" not in config:
        raise TunnelBundleError("The generated datagram Client config version is required.")
    if "config-version" in config and (
        type(config["config-version"]) is not int or config["config-version"] != 1
    ):
        raise TunnelBundleError("The datagram Client config version is unsupported.")
    if "core-minimum-version" in config and (
        isinstance(config["core-minimum-version"], bool)
        or not isinstance(config["core-minimum-version"], int)
        or config["core-minimum-version"] < 0
    ):
        raise TunnelBundleError("The datagram Client Core minimum version is invalid.")

    nodes = config.get("nodes")
    if not isinstance(nodes, list) or len(nodes) != 3 or any(not isinstance(node, dict) for node in nodes):
        raise TunnelBundleError("The datagram Client graph must contain exactly three generated nodes.")
    names = tuple(node.get("name") for node in nodes)
    if names != expected_names or tuple(node.get("type") for node in nodes) != node_types:
        raise TunnelBundleError("The datagram Client graph does not match a supported generated topology.")

    for index, node in enumerate(nodes):
        expected_keys = {"name", "type"}
        if index < 2:
            expected_keys.add("next")
        # UdpOverTcpClient has no settings in the generated builder; the schema
        # explicitly allows settings to be omitted or empty for that node.
        if index == 1 and template == "udp-over-tcp":
            if set(node) not in (expected_keys, expected_keys | {"settings"}):
                raise TunnelBundleError("The UDP-over-TCP Client node contains unsupported fields.")
            if "settings" in node and node["settings"] != {}:
                raise TunnelBundleError("The UDP-over-TCP Client node settings must be empty.")
        else:
            expected_keys.add("settings")
            if set(node) != expected_keys or not isinstance(node.get("settings"), dict):
                raise TunnelBundleError("The datagram Client graph contains unsupported node fields.")
        if index < 2 and node.get("next") != names[index + 1]:
            raise TunnelBundleError("The datagram Client graph must be one correctly linked linear chain.")
        if index == 2 and "next" in node:
            raise TunnelBundleError("The datagram Client connector must be the final node.")

    listener = nodes[0]
    listener_settings = listener["settings"]
    if set(listener_settings) != {"address", "port"}:
        raise TunnelBundleError("The datagram Client listener has unsupported settings.")
    address_text = _validate_address(listener_settings.get("address"), "Client listen address")
    try:
        listener_address = ipaddress.ip_address(address_text)
    except ValueError:
        raise TunnelBundleError("The datagram Client listener must use a loopback IP literal.") from None
    if not listener_address.is_loopback or listener_address.compressed != address_text:
        raise TunnelBundleError("The datagram Client listener must use a canonical loopback IP literal.")
    listen_port = _validate_port(listener_settings.get("port"), "Client listen port")

    transport = nodes[1]
    settings = transport.get("settings", {})
    if not isinstance(settings, dict):
        raise TunnelBundleError("The datagram Client transport settings are invalid.")
    if template == "quic-udp":
        sni = settings.get("sni")
        labels = sni.split(".") if isinstance(sni, str) else []
        if (
            set(settings) != {"sni", "verify", "ca-file", "protocol"}
            or not labels
            or len(sni) > 253
            or any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or re.fullmatch(r"[A-Za-z0-9-]+", label) is None
                for label in labels
            )
            or settings.get("verify") is not True
            or settings.get("protocol") != "h3"
            or not isinstance(settings.get("ca-file"), str)
            or not settings["ca-file"]
            or settings["ca-file"] != settings["ca-file"].strip()
            or len(settings["ca-file"].encode("utf-8")) > 4096
            or any(ord(character) < 32 or ord(character) == 127 for character in settings["ca-file"])
        ):
            raise TunnelBundleError("The QUIC Client must use the generated h3 TLS configuration with verification enabled.")
    elif template == "kcp-udp":
        fec_disabled = (
            set(settings) == {"fec"}
            and type(settings.get("fec")) is bool
            and settings["fec"] is False
        )
        fec_enabled = (
            set(settings) == {"fec", "fec-data-shards", "fec-parity-shards"}
            and settings.get("fec") is True
            and type(settings.get("fec-data-shards")) is int
            and type(settings.get("fec-parity-shards")) is int
            and 1 <= settings["fec-data-shards"] <= 255
            and 1 <= settings["fec-parity-shards"] <= 255
            and settings["fec-data-shards"] + settings["fec-parity-shards"] <= 255
        )
        if not (fec_disabled or fec_enabled):
            raise TunnelBundleError("The KCP Client FEC settings are invalid or outside the generated template.")
    elif template == "enet-udp":
        if settings:
            raise TunnelBundleError("The ENet Client template must use its generated default settings.")
    elif template == "gns-udp" and (
        set(settings) != {"send-mtu", "send-rate"}
        or type(settings.get("send-mtu")) is not int
        or not 228 <= settings["send-mtu"] <= 65535
        or type(settings.get("send-rate")) is not int
        or not 1024 <= settings["send-rate"] <= 104857600
    ):
        raise TunnelBundleError("The GNS Client MTU or send-rate is outside the generated template limits.")

    connector = nodes[2]
    connector_settings = connector["settings"]
    if set(connector_settings) != {"address", "port"}:
        raise TunnelBundleError("The datagram Client carrier connector has unsupported settings.")
    server_address = _validate_connector_address(connector_settings.get("address"), "Server address")
    server_port = _validate_port(connector_settings.get("port"), "Server port")

    return {
        "config": config,
        "server": {"address": server_address, "port": server_port},
        "encrypted": template == "quic-udp",
        "template": template,
        "listen_port": listen_port,
        "listener_type": listener_type,
        "connector_type": connector_type,
    }

def validate_transferable_client_endpoint_config(config: object) -> dict[str, Any]:
    """Accept only the generated TCP, remote-exit and datagram Client templates."""
    if not isinstance(config, dict):
        raise TunnelBundleError("The transferred Client config must be an object.")
    nodes = config.get("nodes")
    if not isinstance(nodes, list):
        raise TunnelBundleError("The transferred Client graph must contain a nodes array.")

    node_types = tuple(
        node.get("type") if isinstance(node, dict) else None
        for node in nodes
    )
    if node_types in {
        ("TcpListener", "TcpConnector"),
        ("TcpListener", "EncryptionClient", "TcpConnector"),
    }:
        validated = validate_client_endpoint_config(config)
        return {**validated, "template": "tcp-forward"}

    template = next(
        (name for name, chain in _REMOTE_EXIT_CLIENT_CHAINS.items() if node_types == chain),
        None,
    )
    datagram_template = next(
        (name for name, layout in _DATAGRAM_CLIENT_LAYOUTS.items() if node_types == layout[0]),
        None,
    )
    if datagram_template is not None:
        return _validate_datagram_client_endpoint_config(config, datagram_template)

    if template is None:
        raise TunnelBundleError(
            "Secure paired transfer supports only the generated TCP-forward, remote-exit proxy and five UDP/datagram Client layouts."
        )
    if set(config) - {"name", "author", "config-version", "core-minimum-version", "nodes"}:
        raise TunnelBundleError("The transferred Client config contains unsupported top-level fields.")
    if not isinstance(config.get("name"), str) or not config["name"] or config["name"] != config["name"].strip():
        raise TunnelBundleError("The transferred Client config name is invalid.")
    if isinstance(config.get("config-version"), bool) or config.get("config-version") != 1:
        raise TunnelBundleError("The transferred Client config version is unsupported.")
    if "core-minimum-version" in config and (
        isinstance(config["core-minimum-version"], bool)
        or not isinstance(config["core-minimum-version"], int)
        or config["core-minimum-version"] < 0
    ):
        raise TunnelBundleError("The transferred Client Core minimum version is invalid.")

    if len(nodes) != len(node_types) or any(not isinstance(node, dict) for node in nodes):
        raise TunnelBundleError("The remote-exit Client graph contains an invalid node.")
    names = [node.get("name") for node in nodes]
    if (
        any(not isinstance(name, str) or not name or name != name.strip() for name in names)
        or len(set(names)) != len(names)
    ):
        raise TunnelBundleError("The remote-exit Client graph node names are invalid.")

    by_type = {node["type"]: node for node in nodes}
    for index, node in enumerate(nodes):
        expected_keys = {"name", "type", "settings"}
        if index < len(nodes) - 1:
            expected_keys.add("next")
        if set(node) != expected_keys or not isinstance(node.get("settings"), dict):
            raise TunnelBundleError("The remote-exit Client graph contains unsupported node fields.")
        if index < len(nodes) - 1 and node.get("next") != names[index + 1]:
            raise TunnelBundleError("The remote-exit Client graph must be one correctly linked linear chain.")

    listener = by_type["TcpUdpListener"]
    listener_settings = listener["settings"]
    if set(listener_settings) != {"address", "port"}:
        raise TunnelBundleError("The remote-exit Client listener has unsupported settings.")
    try:
        listener_address = ipaddress.ip_address(
            _validate_address(listener_settings.get("address"), "Client listen address")
        )
    except ValueError:
        raise TunnelBundleError("The remote-exit Client listener must use a loopback IP address.") from None
    if not listener_address.is_loopback:
        raise TunnelBundleError("The remote-exit Client listener must be loopback-only.")
    listen_port = _validate_port(listener_settings.get("port"), "Client listen port")

    socks = by_type["Socks5Server"]
    socks_settings = socks["settings"]
    if (
        set(socks_settings) != {"no-auth", "connect", "udp", "ipv4"}
        or socks_settings.get("no-auth") is not True
        or socks_settings.get("connect") is not True
        or socks_settings.get("udp") is not True
        or socks_settings.get("ipv4") != "127.0.0.1"
    ):
        raise TunnelBundleError("The remote-exit SOCKS5 node must be the generated loopback-only TCP/UDP template.")

    proxy_type = node_types[2]
    proxy = by_type[proxy_type]
    proxy_settings = proxy["settings"]
    required_proxy_fields = {
        "VlessClient": {"uuid", "address", "port", "protocol", "dns-behaviour"},
        "VmessClient": {"uuid", "address", "port", "protocol", "security", "dns-behaviour"},
        "TrojanClient": {"password", "address", "port", "protocol", "dns-behaviour"},
    }[proxy_type]
    if set(proxy_settings) != required_proxy_fields:
        raise TunnelBundleError("The remote-exit proxy node contains unsupported settings.")
    if (
        proxy_settings.get("address") != "dest_context->address"
        or proxy_settings.get("port") != "dest_context->port"
        or proxy_settings.get("protocol") != "dest_context->protocol"
        or proxy_settings.get("dns-behaviour") != {"resolve": False}
    ):
        raise TunnelBundleError("The remote-exit proxy must forward destination context without local DNS resolution.")
    if proxy_type in {"VlessClient", "VmessClient"}:
        credential = proxy_settings.get("uuid")
        if not isinstance(credential, str) or not re.fullmatch(
            r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
            credential,
        ):
            raise TunnelBundleError("The remote-exit proxy UUID is invalid.")
    else:
        credential = proxy_settings.get("password")
        if (
            not isinstance(credential, str)
            or not credential
            or len(credential.encode("utf-8")) > 256
            or any(ord(character) < 32 or ord(character) == 127 for character in credential)
        ):
            raise TunnelBundleError("The remote-exit Trojan password is invalid.")
    if proxy_type == "VmessClient" and proxy_settings.get("security") != "aes-128-gcm":
        raise TunnelBundleError("The remote-exit VMess Client must use the generated AES-128-GCM mode.")

    if template == "vmess-websocket-tls":
        websocket = by_type["HttpClient"]
        websocket_settings = websocket["settings"]
        if (
            set(websocket_settings) != {"http-version", "websocket", "host", "path"}
            or type(websocket_settings.get("http-version")) is not int
            or websocket_settings.get("http-version") != 1
            or websocket_settings.get("websocket") is not True
        ):
            raise TunnelBundleError("The remote-exit WebSocket node settings are unsupported.")
        websocket_host = _validate_address(websocket_settings.get("host"), "WebSocket Host")
        websocket_path = websocket_settings.get("path")
        if (
            not isinstance(websocket_path, str)
            or not websocket_path.startswith("/")
            or len(websocket_path.encode("utf-8")) > 1024
            or any(
                character.isspace() or character in "?#\\"
                or ord(character) < 32 or ord(character) == 127
                for character in websocket_path
            )
        ):
            raise TunnelBundleError("The remote-exit WebSocket path is invalid.")
        tls = by_type["TlsClient"]
        tls_settings = tls["settings"]
        if (
            set(tls_settings) != {"sni", "verify", "alpns"}
            or tls_settings.get("sni") != websocket_host
            or tls_settings.get("verify") is not True
            or tls_settings.get("alpns") != ["http/1.1"]
        ):
            raise TunnelBundleError("The remote-exit WebSocket TLS settings are unsupported.")
    else:
        tls = by_type["TlsClient"]
        tls_settings = tls["settings"]
        if (
            set(tls_settings) != {"sni", "verify"}
            or not isinstance(tls_settings.get("sni"), str)
            or not tls_settings["sni"]
            or tls_settings.get("verify") is not True
        ):
            raise TunnelBundleError("The remote-exit TLS Client must enable certificate verification.")

    connector = by_type["TcpConnector"]
    connector_settings = connector["settings"]
    if set(connector_settings) not in ({"address", "port"}, {"address", "port", "nodelay"}):
        raise TunnelBundleError("The remote-exit Server connector contains unsupported settings.")
    server_address = _validate_connector_address(connector_settings.get("address"), "Server address")
    server_port = _validate_port(connector_settings.get("port"), "Server port")
    if "nodelay" in connector_settings and not isinstance(connector_settings["nodelay"], bool):
        raise TunnelBundleError("The remote-exit Server TCP_NODELAY setting is invalid.")

    return {
        "config": config,
        "server": {"address": server_address, "port": server_port},
        "encrypted": True,
        "template": template,
        "listen_port": listen_port,
    }


def set_transferable_client_listener(
    config: dict[str, Any],
    address: object,
    port: object,
) -> dict[str, Any]:
    """Change only the receiver's loopback listener on a supported Client template."""
    validated = validate_transferable_client_endpoint_config(config)
    listen_address = _validate_address(address, "Client listen address")
    try:
        parsed_address = ipaddress.ip_address(listen_address)
    except ValueError:
        raise TunnelBundleError("The receiving Client listener must be a loopback IP address.") from None
    if not parsed_address.is_loopback:
        raise TunnelBundleError("The receiving Client listener must be loopback-only.")
    listen_port = _validate_port(port, "Client listen port")

    updated = copy.deepcopy(validated["config"])
    # The root-owned multi-tunnel registry requires canonical Manager metadata
    # and a settings object on every node. The guided QUIC builder intentionally
    # omits config-version and the UDP-over-TCP node intentionally omits settings;
    # normalize only these documented defaults in the receiver's local copy.
    updated.setdefault("author", "waterwall-manager")
    updated.setdefault("config-version", 1)
    updated.setdefault("core-minimum-version", 0)
    for node in updated["nodes"]:
        node.setdefault("settings", {})
    listener = next(
        node for node in updated["nodes"]
        if node.get("type") in {"TcpListener", "TcpUdpListener", "UdpListener"}
    )
    listener["settings"]["address"] = parsed_address.compressed
    listener["settings"]["port"] = listen_port
    return updated


def create_client_tunnel_bundle(client_config: object, *, created_at: int | None = None) -> dict[str, Any]:
    """Create a WWM1 bundle that exports only the generated Client endpoint."""
    validated = validate_client_endpoint_config(client_config)
    timestamp = int(time.time()) if created_at is None else created_at
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp <= 0:
        raise TunnelBundleError("The tunnel bundle timestamp is invalid.")

    envelope: dict[str, Any] = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "role": "client",
        "created_at": timestamp,
        "server": validated["server"],
        "client_config": validated["config"],
    }
    digest = hashlib.sha256(_canonical_json(envelope)).hexdigest()
    encoded_object = {**envelope, "sha256": digest}
    raw = _canonical_json(encoded_object)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The generated tunnel code exceeds the 1 MiB size limit.")
    code = BUNDLE_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return {
        "code": code,
        "format": BUNDLE_PREFIX[:-1],
        "version": BUNDLE_VERSION,
        "server": validated["server"],
        "encrypted": validated["encrypted"],
        "created_at": timestamp,
        "sha256": digest,
    }


def parse_client_tunnel_bundle(code: object, *, now: int | None = None) -> dict[str, Any]:
    """Decode and integrity-check a WWM1 code without trusting any of its fields."""
    if not isinstance(code, str):
        raise TunnelBundleError("Paste a WWM1 tunnel code.")
    compact = "".join(code.split())
    if not compact.startswith(BUNDLE_PREFIX):
        raise TunnelBundleError("The code does not start with the supported WWM1: prefix.")
    encoded = compact[len(BUNDLE_PREFIX):]
    if (
        len(compact) > MAX_BUNDLE_CHARS
        or not encoded
        or any(character not in _BASE64URL_ALPHABET for character in encoded)
    ):
        raise TunnelBundleError("The WWM1 code contains invalid Base64URL text or is too large.")
    try:
        raw = base64.b64decode(
            encoded + "=" * ((4 - len(encoded) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise TunnelBundleError("The WWM1 code is not valid Base64URL.") from None
    if not raw or len(raw) > MAX_BUNDLE_BYTES:
        raise TunnelBundleError("The decoded tunnel bundle is empty or too large.")

    envelope = _decode_json_without_duplicate_keys(raw)
    expected_fields = {
        "format", "version", "role", "created_at", "server", "client_config", "sha256"
    }
    if set(envelope) != expected_fields:
        raise TunnelBundleError("The WWM1 bundle has missing or unsupported fields.")
    if (
        envelope.get("format") != BUNDLE_FORMAT
        or isinstance(envelope.get("version"), bool)
        or envelope.get("version") != BUNDLE_VERSION
        or envelope.get("role") != "client"
    ):
        raise TunnelBundleError("This tunnel code version or endpoint role is not supported.")

    timestamp = envelope.get("created_at")
    current_time = int(time.time()) if now is None else now
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > current_time + 300
    ):
        raise TunnelBundleError("The tunnel code timestamp is invalid.")

    supplied_digest = envelope.get("sha256")
    if not isinstance(supplied_digest, str) or not _HEX_SHA256.fullmatch(supplied_digest):
        raise TunnelBundleError("The WWM1 integrity field is invalid.")
    unsigned_envelope = {key: value for key, value in envelope.items() if key != "sha256"}
    actual_digest = hashlib.sha256(_canonical_json(unsigned_envelope)).hexdigest()
    if not hmac.compare_digest(supplied_digest, actual_digest):
        raise TunnelBundleError("The tunnel code was changed or corrupted.")

    validated = validate_client_endpoint_config(envelope.get("client_config"))
    server = envelope.get("server")
    if not isinstance(server, dict) or set(server) != {"address", "port"}:
        raise TunnelBundleError("The Server endpoint metadata is invalid.")
    normalized_server = {
        "address": _validate_connector_address(server.get("address"), "Server address"),
        "port": _validate_port(server.get("port"), "Server port"),
    }
    if normalized_server != validated["server"]:
        raise TunnelBundleError("The Server details do not match the Client connector in this code.")

    return {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "role": "client",
        "created_at": timestamp,
        "server": normalized_server,
        "client_config": copy.deepcopy(validated["config"]),
        "encrypted": validated["encrypted"],
        "sha256": actual_digest,
    }


def set_client_listener(config: dict[str, Any], address: object, port: object) -> dict[str, Any]:
    """Return a copy with only its single generated Client listener changed."""
    validated = validate_client_endpoint_config(config)
    listen_address = _validate_address(address, "Client listen address")
    listen_port = _validate_port(port, "Client listen port")
    updated = copy.deepcopy(validated["config"])
    listener = next(node for node in updated["nodes"] if node.get("type") == "TcpListener")
    listener["settings"]["address"] = listen_address
    listener["settings"]["port"] = listen_port
    return updated
