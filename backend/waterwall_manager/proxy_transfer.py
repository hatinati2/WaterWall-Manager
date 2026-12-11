"""Short-lived, one-use bearer-code transfer for paired proxy endpoints.

The copy/paste code contains only a random token and an HTTPS retrieval URL.
The selected endpoint graph remains in the issuer Manager's private tunnel
store until the token expires or is redeemed. The source consumes the token
atomically, so a second Manager cannot redeem the same transfer.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

PROXY_TRANSFER_PREFIX = "WWM-PROXY1:"
PROXY_TRANSFER_FORMAT = "waterwall-manager-proxy-endpoint-transfer"
PROXY_TRANSFER_VERSION = 1
PROXY_TRANSFER_TTL_SECONDS = 600
MAX_PROXY_TRANSFER_BYTES = 1024 * 1024
MAX_PROXY_TRANSFER_CHARS = 4096
MAX_SOURCE_RESPONSE_BYTES = MAX_PROXY_TRANSFER_BYTES + 8192
_BASE64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_HEX_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_MANAGER_PATH = re.compile(r"^/[A-Za-z0-9_-]{32,100}/api/proxy-transfer/consume$")
_TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_PROTOCOL_PAIRS = {
    "VlessClient": ("VlessServer", "vless"),
    "VmessClient": ("VmessServer", "vmess"),
    "TrojanClient": ("TrojanServer", "trojan"),
}
_PRIVATE_KEY_MARKER = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


class ProxyTransferError(ValueError):
    """A proxy endpoint transfer code or payload is invalid or unavailable."""


def _canonical_json(value: Any) -> bytes:
    try:
        raw = json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError):
        raise ProxyTransferError("The proxy transfer contains unsupported JSON values.") from None
    if len(raw) > MAX_PROXY_TRANSFER_BYTES:
        raise ProxyTransferError("The proxy endpoint config exceeds the transfer size limit.")
    return raw


def _decode_json(raw: bytes) -> dict[str, Any]:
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
        raise ProxyTransferError("The proxy transfer response is not valid JSON.") from None
    if not isinstance(value, dict):
        raise ProxyTransferError("The proxy transfer response must be a JSON object.")
    return value


def _valid_port(value: object, field: str, *, client: bool = False) -> int:
    minimum = 1024 if client else 1
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= 65535:
        raise ProxyTransferError(f"The {field} must be a port from {minimum} to 65535.")
    return value


def _validate_node_names(nodes: list[dict[str, Any]]) -> None:
    names: set[str] = set()
    for node in nodes:
        name = node.get("name")
        if not isinstance(name, str) or not name or len(name) > 255 or name in names:
            raise ProxyTransferError("The proxy endpoint graph has invalid or duplicate node names.")
        names.add(name)
        if not isinstance(node.get("settings"), dict):
            raise ProxyTransferError("Every proxy endpoint node must contain a settings object.")
    for index, node in enumerate(nodes[:-1]):
        if node.get("next") != nodes[index + 1]["name"]:
            raise ProxyTransferError("The proxy endpoint graph does not match a supported linear template.")
    if "next" in nodes[-1]:
        raise ProxyTransferError("The final proxy endpoint node must not have a next link.")


def _contains_private_key_material(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_PRIVATE_KEY_MARKER.search(value))
    if isinstance(value, dict):
        return any(_contains_private_key_material(item) for item in value.values())
    if isinstance(value, list):
        return any(_contains_private_key_material(item) for item in value)
    return False


def _valid_host(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or len(value) > 255
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "/" in value
        or "://" in value
    ):
        raise ProxyTransferError(f"The {field} in the proxy endpoint is invalid.")
    if value.startswith("[") and value.endswith("]"):
        candidate = value[1:-1]
    else:
        candidate = value
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        if ":" in value or not re.fullmatch(r"[A-Za-z0-9.-]+", value):
            raise ProxyTransferError(f"The {field} in the proxy endpoint is invalid.")
        if value.startswith(".") or value.endswith(".") or ".." in value:
            raise ProxyTransferError(f"The {field} in the proxy endpoint is invalid.")
        return value
    if parsed.is_unspecified or parsed.is_multicast:
        raise ProxyTransferError(f"The {field} must not be a wildcard or multicast address.")
    return value


def validate_proxy_endpoint_config(config: object, role: object) -> dict[str, Any]:
    """Accept only the four currently supported guided remote-exit endpoint layouts."""
    if role not in {"client", "server"}:
        raise ProxyTransferError("The transfer must contain one Client or Server endpoint.")
    if not isinstance(config, dict):
        raise ProxyTransferError("The transfer does not contain an endpoint config object.")
    if set(config) != {"name", "config-version", "nodes"}:
        raise ProxyTransferError("Only the generated endpoint config name, version and nodes are allowed.")
    if not isinstance(config.get("name"), str) or not config["name"]:
        raise ProxyTransferError("The endpoint config name is invalid.")
    version = config.get("config-version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise ProxyTransferError("The endpoint config version is unsupported.")
    nodes = config.get("nodes")
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= 8 or any(not isinstance(node, dict) for node in nodes):
        raise ProxyTransferError("The proxy endpoint graph has an invalid node list.")
    if any(set(node) - {"name", "type", "settings", "next"} for node in nodes):
        raise ProxyTransferError("The proxy endpoint graph contains unsupported node fields.")
    _validate_node_names(nodes)
    if _contains_private_key_material(config):
        raise ProxyTransferError("A transfer code must never contain private-key material.")

    types = [node.get("type") for node in nodes]
    if role == "client":
        allowed_settings = {
            "TcpUdpListener": {"address", "port"},
            "Socks5Server": {"no-auth", "connect", "udp", "ipv4"},
            "VlessClient": {"uuid", "id", "user-id", "address", "port", "protocol", "dns-behaviour"},
            "VmessClient": {"uuid", "id", "user-id", "address", "port", "protocol", "security", "dns-behaviour"},
            "TrojanClient": {"password", "address", "port", "protocol", "dns-behaviour"},
            "HttpClient": {"http-version", "websocket", "host", "path"},
            "TlsClient": {"sni", "verify", "alpns"},
            "TcpConnector": {"address", "port", "nodelay"},
        }
    else:
        allowed_settings = {
            "TcpListener": {"address", "port", "nodelay"},
            "TlsServer": {"cert-file", "key-file", "select-alpns"},
            "HttpServer": {"http-version", "websocket", "host", "path"},
            "VlessServer": {"uuid", "id", "user-id", "connect", "udp"},
            "VmessServer": {"uuid", "id", "user-id", "connect", "udp"},
            "TrojanServer": {"password", "connect", "udp"},
            "TcpUdpConnector": {"address", "port", "nodelay"},
        }
    for node in nodes:
        permitted = allowed_settings.get(node["type"])
        if permitted is None or set(node["settings"]) - permitted:
            raise ProxyTransferError("The proxy endpoint node contains unsupported settings.")
    if role == "client":
        is_websocket = len(types) == 6 and types[3] == "HttpClient"
        app_index = 2
        expected_base = ["TcpUdpListener", "Socks5Server"]
        app_type = types[app_index] if len(types) > app_index else None
        if app_type not in _PROTOCOL_PAIRS:
            raise ProxyTransferError("Only guided VLESS, VMess and Trojan Client endpoints can be transferred.")
        protocol = _PROTOCOL_PAIRS[app_type][1]
        expected = expected_base + [app_type]
        if is_websocket:
            if app_type != "VmessClient":
                raise ProxyTransferError("Only the guided VMess WebSocket Client endpoint is supported.")
            expected += ["HttpClient", "TlsClient", "TcpConnector"]
            protocol = "vmess-websocket"
        else:
            expected += ["TlsClient", "TcpConnector"]
        if types != expected:
            raise ProxyTransferError("The Client graph is not one of the supported remote-exit templates.")

        listener = nodes[0].get("settings", {})
        listen_address = listener.get("address")
        if listen_address != "127.0.0.1":
            raise ProxyTransferError("The Client proxy listener must remain bound to 127.0.0.1.")
        listen_port = _valid_port(listener.get("port"), "Client SOCKS5 listen port", client=True)
        socks = nodes[1].get("settings", {})
        if any(socks.get(key) != expected_value for key, expected_value in {
            "no-auth": True, "connect": True, "udp": True, "ipv4": "127.0.0.1"
        }.items()):
            raise ProxyTransferError("The Client SOCKS5 node must use the guided loopback TCP/UDP settings.")
        app_settings = nodes[2].get("settings", {})
        if app_type == "TrojanClient":
            credential = app_settings.get("password")
        else:
            credential = next((app_settings.get(key) for key in ("uuid", "id", "user-id") if key in app_settings), None)
        if not isinstance(credential, str) or not credential:
            raise ProxyTransferError("The Client proxy credential is missing.")
        if (
            app_settings.get("address") != "dest_context->address"
            or app_settings.get("port") != "dest_context->port"
            or app_settings.get("protocol") != "dest_context->protocol"
            or app_settings.get("dns-behaviour") != {"resolve": False}
        ):
            raise ProxyTransferError("The Client proxy node must preserve the guided SOCKS5 destination context.")
        if app_type == "VmessClient" and app_settings.get("security") != "aes-128-gcm":
            raise ProxyTransferError("The guided VMess Client must use AES-128-GCM.")
        tls_index = 4 if is_websocket else 3
        tls = nodes[tls_index].get("settings", {})
        if tls.get("verify") is not True or not isinstance(tls.get("sni"), str) or not tls["sni"]:
            raise ProxyTransferError("The Client TLS node must verify the Server certificate and set SNI.")
        if is_websocket:
            http = nodes[3].get("settings", {})
            path = http.get("path")
            host = http.get("host")
            if (
                http.get("websocket") is not True
                or http.get("http-version") != 1
                or not isinstance(host, str)
                or not host
                or not isinstance(path, str)
                or not path.startswith("/")
                or "?" in path
                or "#" in path
            ):
                raise ProxyTransferError("The Client HTTP/WebSocket settings are invalid.")
            if tls.get("alpns") != ["http/1.1"] or tls.get("sni") != host:
                raise ProxyTransferError("The Client WebSocket Host, TLS SNI and ALPN must match the guided template.")
        connector = nodes[-1].get("settings", {})
        remote_address = _valid_host(connector.get("address"), "remote Server address")
        remote_port = _valid_port(connector.get("port"), "remote Server port")
        if remote_address in {"0.0.0.0", "::", "dest_context->address"}:
            raise ProxyTransferError("The Client connector must identify the remote Server, not a local destination.")
        forbidden_fields = {"key-file", "private-key", "private_key"}
        if any(forbidden_fields.intersection(node.get("settings", {})) for node in nodes):
            raise ProxyTransferError("The Client transfer must not include Server private-key file fields.")
    else:
        is_websocket = len(types) == 5 and types[2] == "HttpServer"
        app_index = 3 if is_websocket else 2
        app_type = types[app_index] if len(types) > app_index else None
        expected_server = {client: server for client, (server, _label) in _PROTOCOL_PAIRS.items()}
        if app_type not in set(expected_server.values()):
            raise ProxyTransferError("Only guided VLESS, VMess and Trojan Server endpoints can be transferred.")
        protocol = next(label for client, (server, label) in _PROTOCOL_PAIRS.items() if server == app_type)
        expected = ["TcpListener", "TlsServer"]
        if is_websocket:
            if app_type != "VmessServer":
                raise ProxyTransferError("Only the guided VMess WebSocket Server endpoint is supported.")
            expected += ["HttpServer"]
            protocol = "vmess-websocket"
        expected += [app_type, "TcpUdpConnector"]
        if types != expected:
            raise ProxyTransferError("The Server graph is not one of the supported remote-exit templates.")

        listener = nodes[0].get("settings", {})
        listen_address = listener.get("address")
        if listen_address not in {"0.0.0.0", "::", "127.0.0.1"}:
            raise ProxyTransferError("The Server TCP listener address is not supported by this guided template.")
        listen_port = _valid_port(listener.get("port"), "Server TCP listen port")
        tls = nodes[1].get("settings", {})
        certificate_path = tls.get("cert-file")
        private_key_path = tls.get("key-file")
        if (
            not isinstance(certificate_path, str) or not certificate_path
            or not isinstance(private_key_path, str) or not private_key_path
            or _PRIVATE_KEY_MARKER.search(private_key_path)
        ):
            raise ProxyTransferError("The Server TLS certificate and private-key file paths are required.")
        if is_websocket:
            http = nodes[2].get("settings", {})
            path = http.get("path")
            if (
                http.get("websocket") is not True
                or http.get("http-version") != 1
                or not isinstance(http.get("host"), str)
                or not http["host"]
                or not isinstance(path, str)
                or not path.startswith("/")
                or "?" in path
                or "#" in path
            ):
                raise ProxyTransferError("The Server HTTP/WebSocket settings are invalid.")
            if tls.get("select-alpns") != ["http/1.1"]:
                raise ProxyTransferError("The Server WebSocket TLS ALPN must select http/1.1.")
        app_settings = nodes[app_index].get("settings", {})
        if app_type == "TrojanServer":
            credential = app_settings.get("password")
        else:
            credential = next((app_settings.get(key) for key in ("uuid", "id", "user-id") if key in app_settings), None)
        if not isinstance(credential, str) or not credential:
            raise ProxyTransferError("The Server proxy credential is missing.")
        if app_settings.get("connect") is not True or app_settings.get("udp") is not True:
            raise ProxyTransferError("The guided Server must enable both TCP CONNECT and UDP ASSOCIATE.")
        outbound = nodes[-1].get("settings", {})
        if outbound.get("address") != "dest_context->address" or outbound.get("port") != "dest_context->port":
            raise ProxyTransferError("The Server outbound must preserve the selected local destination context.")

    return {
        "config": json.loads(_canonical_json(config).decode("utf-8")),
        "role": role,
        "protocol": protocol,
        "listen_address": listen_address,
        "listen_port": listen_port,
    }


def set_proxy_endpoint_listener(config: dict[str, Any], role: str, port: object) -> dict[str, Any]:
    """Copy the selected endpoint and change only its local WaterWall listener port."""
    validated = validate_proxy_endpoint_config(config, role)
    listen_port = _valid_port(port, f"{role.title()} listen port", client=role == "client")
    updated = json.loads(_canonical_json(validated["config"]).decode("utf-8"))
    listener_type = "TcpUdpListener" if role == "client" else "TcpListener"
    listener = next(node for node in updated["nodes"] if node.get("type") == listener_type)
    listener["settings"]["port"] = listen_port
    return updated


def _validate_source_url(value: object) -> dict[str, Any]:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ProxyTransferError("The source Manager URL in this transfer code is invalid.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port or 443
    except ValueError:
        raise ProxyTransferError("The source Manager URL in this transfer code is invalid.") from None
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not _MANAGER_PATH.fullmatch(parsed.path)
        or not 1 <= port <= 65535
    ):
        raise ProxyTransferError("The transfer code must point to an HTTPS Manager endpoint.")
    try:
        normalized_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ProxyTransferError("The source Manager hostname is invalid.") from None
    if (
        not normalized_host
        or normalized_host.endswith(".local")
        or normalized_host in {"localhost", "localhost.localdomain"}
        or any(character.isspace() for character in normalized_host)
    ):
        raise ProxyTransferError("The source Manager hostname is not a public HTTPS address.")
    display_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    authority = display_host if port == 443 else f"{display_host}:{port}"
    canonical_url = f"https://{authority}{parsed.path}"
    if canonical_url != value:
        raise ProxyTransferError("The source Manager URL must use canonical HTTPS form.")
    return {
        "url": canonical_url,
        "host": normalized_host,
        "port": port,
        "path": parsed.path,
    }


def create_proxy_transfer(
    config: object,
    *,
    role: str,
    source_url: str,
    created_at: int | None = None,
    ttl_seconds: int = PROXY_TRANSFER_TTL_SECONDS,
    transfer_id: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Create one short-lived opaque code and the selected endpoint record for private storage."""
    validated = validate_proxy_endpoint_config(config, role)
    source = _validate_source_url(source_url)
    now = int(time.time()) if created_at is None else created_at
    if isinstance(now, bool) or not isinstance(now, int) or now <= 0:
        raise ProxyTransferError("The proxy transfer creation time is invalid.")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 30 <= ttl_seconds <= PROXY_TRANSFER_TTL_SECONDS:
        raise ProxyTransferError("Proxy transfer lifetime must be between 30 and 600 seconds.")
    identifier = str(uuid.uuid4()) if transfer_id is None else transfer_id
    try:
        if str(uuid.UUID(identifier)) != identifier:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ProxyTransferError("The proxy transfer identifier is invalid.") from None
    bearer = secrets.token_urlsafe(32) if token is None else token
    if not isinstance(bearer, str) or not _TOKEN.fullmatch(bearer):
        raise ProxyTransferError("The proxy transfer token is invalid.")
    expires_at = now + ttl_seconds
    payload = {
        "format": PROXY_TRANSFER_FORMAT,
        "version": PROXY_TRANSFER_VERSION,
        "transfer_id": identifier,
        "role": role,
        "protocol": validated["protocol"],
        "config": validated["config"],
        "created_at": now,
        "expires_at": expires_at,
        "listen_address": validated["listen_address"],
        "listen_port": validated["listen_port"],
    }
    digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
    code_document = {
        "format": PROXY_TRANSFER_FORMAT,
        "version": PROXY_TRANSFER_VERSION,
        "source_url": source["url"],
        "transfer_id": identifier,
        "token": bearer,
        "role": role,
        "protocol": validated["protocol"],
        "created_at": now,
        "expires_at": expires_at,
        "listen_address": validated["listen_address"],
        "listen_port": validated["listen_port"],
        "payload_sha256": digest,
    }
    raw = _canonical_json(code_document)
    code = PROXY_TRANSFER_PREFIX + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return {
        "code": code,
        "transfer_id": identifier,
        "token_hash": hashlib.sha256(bearer.encode("ascii")).hexdigest(),
        "payload": payload,
        "payload_sha256": digest,
        "role": role,
        "protocol": validated["protocol"],
        "listen_address": validated["listen_address"],
        "listen_port": validated["listen_port"],
        "created_at": now,
        "expires_at": expires_at,
    }


def decode_proxy_transfer_code(code: object, *, now_epoch: int | None = None) -> dict[str, Any]:
    """Decode and validate an opaque one-time proxy transfer bearer code."""
    if (
        not isinstance(code, str)
        or len(code) > MAX_PROXY_TRANSFER_CHARS
        or not code.startswith(PROXY_TRANSFER_PREFIX)
    ):
        raise ProxyTransferError("Paste a valid WWM-PROXY1 transfer code.")
    encoded = code[len(PROXY_TRANSFER_PREFIX):]
    if not encoded or any(character not in _BASE64URL_ALPHABET for character in encoded):
        raise ProxyTransferError("The proxy transfer code contains invalid characters.")
    try:
        raw = base64.b64decode(
            encoded + "=" * ((4 - len(encoded) % 4) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error):
        raise ProxyTransferError("The proxy transfer code cannot be decoded.") from None
    if not raw or len(raw) > 3072:
        raise ProxyTransferError("The proxy transfer code is too large.")
    document = _decode_json(raw)
    expected = {
        "format", "version", "source_url", "transfer_id", "token", "role", "protocol",
        "created_at", "expires_at", "listen_address", "listen_port", "payload_sha256",
    }
    if set(document) != expected:
        raise ProxyTransferError("The proxy transfer code has missing or unsupported fields.")
    if (
        document.get("format") != PROXY_TRANSFER_FORMAT
        or type(document.get("version")) is not int
        or document.get("version") != PROXY_TRANSFER_VERSION
    ):
        raise ProxyTransferError("This proxy transfer code version is not supported.")
    _validate_source_url(document.get("source_url"))
    try:
        transfer_id = document.get("transfer_id")
        if not isinstance(transfer_id, str) or str(uuid.UUID(transfer_id)) != transfer_id:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ProxyTransferError("The proxy transfer identifier is invalid.") from None
    token = document.get("token")
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ProxyTransferError("The proxy transfer token is invalid.")
    try:
        token_bytes = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except (ValueError, binascii.Error):
        raise ProxyTransferError("The proxy transfer token is invalid.") from None
    if len(token_bytes) != 32:
        raise ProxyTransferError("The proxy transfer token is invalid.")
    created_at = document.get("created_at")
    expires_at = document.get("expires_at")
    now = int(time.time()) if now_epoch is None else now_epoch
    if (
        isinstance(created_at, bool) or not isinstance(created_at, int) or created_at <= 0
        or isinstance(expires_at, bool) or not isinstance(expires_at, int)
        or expires_at <= created_at
        or expires_at - created_at > PROXY_TRANSFER_TTL_SECONDS
        or created_at > now + 30
    ):
        raise ProxyTransferError("The proxy transfer time metadata is invalid.")
    if expires_at <= now:
        raise ProxyTransferError("This proxy transfer code has expired. Create a new code on the source Manager.")
    if document.get("role") not in {"client", "server"}:
        raise ProxyTransferError("The proxy transfer endpoint role is invalid.")
    allowed_protocols = {"vless", "vmess", "trojan", "vmess-websocket"}
    if document.get("protocol") not in allowed_protocols:
        raise ProxyTransferError("The proxy transfer protocol is not supported.")
    if not isinstance(document.get("payload_sha256"), str) or not _HEX_SHA256.fullmatch(document["payload_sha256"]):
        raise ProxyTransferError("The proxy transfer integrity metadata is invalid.")
    address = document.get("listen_address")
    if not isinstance(address, str) or not address:
        raise ProxyTransferError("The proxy transfer listener address is invalid.")
    _valid_port(document.get("listen_port"), "endpoint listen port", client=document["role"] == "client")
    return document


def hash_proxy_transfer_token(value: object) -> str:
    """Return the persisted SHA-256 token fingerprint without storing the bearer value."""
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ProxyTransferError("The proxy transfer token is invalid.")
    try:
        token_bytes = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error):
        raise ProxyTransferError("The proxy transfer token is invalid.") from None
    if len(token_bytes) != 32:
        raise ProxyTransferError("The proxy transfer token is invalid.")
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def _source_addresses(host: str, port: int) -> list[str]:
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            addresses = [ipaddress.ip_address(item[4][0].split("%", 1)[0]) for item in records]
        except (OSError, ValueError):
            raise ProxyTransferError("The source Manager hostname could not be resolved safely.") from None
    unique = list(dict.fromkeys(addresses))
    if not unique or any(not item.is_global or item.is_multicast or item.is_unspecified for item in unique):
        raise ProxyTransferError("The transfer source must resolve only to public IP addresses.")
    return [str(item) for item in unique]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, pinned_ip: str, *, timeout: float):
        super().__init__(host=host, port=port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _post_source(code_document: dict[str, Any], *, consume: bool) -> dict[str, Any]:
    source = _validate_source_url(code_document["source_url"])
    addresses = _source_addresses(source["host"], source["port"])
    path = source["path"].removesuffix("/consume") + ("/consume" if consume else "/inspect")
    body = json.dumps(
        {"transfer_id": code_document["transfer_id"], "token": code_document["token"]},
        separators=(",", ":"),
    ).encode("utf-8")
    connection = _PinnedHTTPSConnection(
        source["host"], source["port"], addresses[0], timeout=5.0
    )
    try:
        connection.request(
            "POST",
            path,
            body=body,
            headers={
                "Host": source["url"].split("://", 1)[1].split("/", 1)[0],
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        raw = response.read(MAX_SOURCE_RESPONSE_BYTES + 1)
        if response.status != 200 or len(raw) > MAX_SOURCE_RESPONSE_BYTES:
            raise ProxyTransferError(
                "The source Manager rejected or could not serve this one-time transfer. Check expiry and create a new code."
            )
    except ProxyTransferError:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError):
        raise ProxyTransferError("The source Manager could not be reached securely over HTTPS.") from None
    finally:
        connection.close()
    document = _decode_json(raw)
    if set(document) != {"status", "transfer", "payload_sha256"} or document.get("status") != "ready":
        raise ProxyTransferError("The source Manager returned an invalid transfer response.")
    payload = document.get("transfer")
    supplied_digest = document.get("payload_sha256")
    if not isinstance(payload, dict) or not isinstance(supplied_digest, str) or not _HEX_SHA256.fullmatch(supplied_digest):
        raise ProxyTransferError("The source Manager returned an invalid transfer payload.")
    actual_digest = hashlib.sha256(_canonical_json(payload)).hexdigest()
    if (
        not hmac.compare_digest(actual_digest, supplied_digest)
        or not hmac.compare_digest(actual_digest, code_document["payload_sha256"])
    ):
        raise ProxyTransferError("The proxy endpoint transfer payload does not match its one-time code.")
    expected_fields = {
        "format", "version", "transfer_id", "role", "protocol", "config",
        "created_at", "expires_at", "listen_address", "listen_port",
    }
    if set(payload) != expected_fields:
        raise ProxyTransferError("The source Manager returned an unsupported endpoint payload.")
    for field in ("format", "version", "transfer_id", "role", "protocol", "created_at", "expires_at", "listen_address", "listen_port"):
        if payload.get(field) != (
            PROXY_TRANSFER_FORMAT if field == "format"
            else PROXY_TRANSFER_VERSION if field == "version"
            else code_document[field]
        ):
            raise ProxyTransferError("The source Manager transfer metadata does not match the pasted code.")
    validated = validate_proxy_endpoint_config(payload.get("config"), payload.get("role"))
    if (
        validated["protocol"] != payload["protocol"]
        or validated["listen_address"] != payload["listen_address"]
        or validated["listen_port"] != payload["listen_port"]
    ):
        raise ProxyTransferError("The selected endpoint config does not match its transfer metadata.")
    return payload


def fetch_proxy_transfer_payload(code: object, *, consume: bool = False, now_epoch: int | None = None) -> dict[str, Any]:
    """Fetch one selected endpoint from its issuer; consume=True makes the token single-use."""
    code_document = decode_proxy_transfer_code(code, now_epoch=now_epoch)
    payload = _post_source(code_document, consume=consume)
    return payload


def proxy_transfer_metadata(payload: dict[str, Any]) -> dict[str, Any]:
    """Return safe endpoint metadata without exposing node settings or credentials."""
    return {
        "role": payload["role"],
        "protocol": payload["protocol"],
        "listen_address": payload["listen_address"],
        "listen_port": payload["listen_port"],
        "created_at": payload["created_at"],
        "expires_at": payload["expires_at"],
        "node_count": len(payload["config"]["nodes"]),
    }


def create_transfer_source_url(scheme: str, host_header: str, base_path: str) -> str:
    """Build the source URL from the already-validated HTTPS panel request."""
    if scheme != "https" or not isinstance(host_header, str) or not base_path.startswith("/"):
        raise ProxyTransferError("One-time endpoint transfer codes require this Manager's HTTPS panel address.")
    try:
        parsed = urlsplit(f"https://{host_header}")
        hostname = parsed.hostname
        port = parsed.port or 443
    except ValueError:
        raise ProxyTransferError("This Manager's HTTPS panel host is invalid.") from None
    if (
        not hostname or parsed.path or parsed.query or parsed.fragment
        or parsed.username is not None or parsed.password is not None
        or not 1 <= port <= 65535
    ):
        raise ProxyTransferError("This Manager's HTTPS panel host is invalid.")
    try:
        normalized_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ProxyTransferError("This Manager's HTTPS panel hostname is invalid.") from None
    if (
        not normalized_host
        or normalized_host.endswith(".local")
        or normalized_host in {"localhost", "localhost.localdomain"}
    ):
        raise ProxyTransferError("This Manager must be reached through its public HTTPS hostname or address.")
    display_host = f"[{normalized_host}]" if ":" in normalized_host else normalized_host
    authority = display_host if port == 443 else f"{display_host}:{port}"
    source_url = f"https://{authority}{base_path}/api/proxy-transfer/consume"
    _validate_source_url(source_url)
    return source_url
