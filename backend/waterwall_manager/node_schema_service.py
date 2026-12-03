"""Versioned JSON Schemas and validation for WaterWall node configurations.

Schemas are extracted from the official per-node documentation. Passing this
validator does not prove that the local WaterWall binary includes that node or
supports the requested feature; the runtime capability probe is a separate gate.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import math
import re
import socket
import uuid as uuidlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from waterwall_manager.catalog_service import CatalogError, get_node_catalog

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
NODE_SCHEMA_DIR = REPOSITORY_ROOT / "catalog" / "schemas" / "nodes"
NODE_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
SUPPORTED_SCHEMA_TYPES = {
    "Bgp4Client",
    "Bgp4Server",
    "BlackHole",
    "Bridge",
    "ConnectionFisherClient",
    "ConnectionFisherServer",
    "ConnectionStripeClient",
    "ConnectionStripeServer",
    "ConnectionToPackets",
    "Disturber",
    "DomainResolver",
    "EncryptionClient",
    "EncryptionServer",
    "EnetClient",
    "EnetServer",
    "GnsClient",
    "GnsServer",
    "HalfDuplexClient",
    "HalfDuplexServer",
    "HeaderClient",
    "HeaderServer",
    "HintConnectionIN",
    "HintPacketIN",
    "HttpClient",
    "HttpProxyClient",
    "HttpProxyServer",
    "HttpServer",
    "IpOverrider",
    "JunkDatagramSender",
    "KcpClient",
    "KcpServer",
    "KeepAliveClient",
    "KeepAliveServer",
    "LoggerTunnel",
    "MuxClient",
    "MuxServer",
    "ObfuscatorClient",
    "ObfuscatorServer",
    "PacketCounter",
    "PacketGenerator",
    "PacketSplitStream",
    "PacketsToConnection",
    "PacketsToStream",
    "Ping6Client",
    "Ping6Server",
    "PingClient",
    "PingServer",
    "QuicClient",
    "QuicServer",
    "RawSocket",
    "RealityClient",
    "RealityServer",
    "ReverseClient",
    "ReverseServer",
    "Router",
    "RtmpClient",
    "RtmpServer",
    "SniffRouter",
    "Socks5Client",
    "Socks5Server",
    "SoftIpLimiter",
    "SpeedLimit",
    "SpeedTestClient",
    "SpeedTestServer",
    "StreamFragmenter",
    "StreamToPackets",
    "SynReply",
    "TcpConnector",
    "TcpListener",
    "TesterClient",
    "TesterServer",
    "TlsClient",
    "TlsServer",
    "TrojanClient",
    "TrojanServer",
    "TunDevice",
    "UdpConnector",
    "UdpListener",
    "UdpOverTcpClient",
    "UdpOverTcpServer",
    "VlessClient",
    "VlessServer",
    "VmessClient",
    "VmessServer",
    "WireGuardClient",
    "WireGuardServer",
    "TcpUdpConnector",
    "TcpUdpListener",
    "APIServer",
    "AuthenticationClient",
    "AuthenticationServer",
    "FakeTcpHeaderClient",
    "FakeTcpHeaderServer",
    "IpManipulator",
    "UdpStatelessSocket",
    "UserController",
}


class NodeSchemaError(RuntimeError):
    """Raised when a checked-in node schema cannot be loaded or validated."""


def _safe_schema_path(node_type: str) -> Path:
    if not NODE_TYPE_PATTERN.fullmatch(node_type):
        raise NodeSchemaError("Invalid WaterWall node type identifier")
    return NODE_SCHEMA_DIR / f"{node_type}.schema.json"


@lru_cache(maxsize=64)
def get_node_schema(node_type: str) -> dict[str, Any] | None:
    path = _safe_schema_path(node_type)
    if not path.is_file():
        return None
    try:
        schema = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise NodeSchemaError(f"Unable to load schema for {node_type}") from exc
    if not isinstance(schema, dict) or schema.get("x-waterwall", {}).get("node_type") != node_type:
        raise NodeSchemaError(f"Schema identity mismatch for {node_type}")
    try:
        Draft202012Validator.check_schema(schema)
    except Exception as exc:  # jsonschema.SchemaError; keep the boundary defensive.
        raise NodeSchemaError(f"Invalid JSON Schema for {node_type}") from exc
    return schema


def list_node_schemas() -> dict[str, Any]:
    try:
        nodes = get_node_catalog()["nodes"]
    except CatalogError as exc:
        raise NodeSchemaError("WaterWall node catalog is unavailable") from exc

    items: list[dict[str, Any]] = []
    for node in nodes:
        node_type = node["type"]
        schema = get_node_schema(node_type)
        if schema is None:
            continue
        metadata = schema.get("x-waterwall", {})
        items.append(
            {
                "type": node_type,
                "family": node["family"],
                "paired_node": metadata.get("paired_node", node.get("paired_node")),
                "documentation_version": metadata.get("documentation_version"),
                "schema_status": metadata.get("schema_status", "unknown"),
                "runtime_support": metadata.get("runtime_support", "must-probe-installed-build"),
                "schema_url": f"/api/catalog/schemas/{node_type}",
            }
        )
    return {
        "items": items,
        "schema_count": len(items),
        "catalog_node_count": len(nodes),
        "runtime_probe_required": True,
    }


def _issue(path: list[Any], message: str) -> dict[str, str]:
    location = ".".join(str(part) for part in path) or "$"
    return {"path": location, "message": message}




def _validate_tls_record_shaping(
    shaping: dict[str, Any],
    path: str,
    add: Any,
) -> None:
    outcomes = shaping.get("outcomes")
    if not isinstance(outcomes, list):
        return
    probability_total = 0
    for index, outcome in enumerate(outcomes):
        if not isinstance(outcome, dict):
            continue
        probability = outcome.get("probability")
        if type(probability) is int:
            probability_total += probability
        padding = outcome.get("padding-bytes")
        if (
            isinstance(padding, list)
            and len(padding) == 2
            and all(type(value) is int for value in padding)
            and padding[0] > padding[1]
        ):
            add(f"{path}.outcomes[{index}].padding-bytes", "The minimum padding must not exceed the maximum padding.")
        delay = outcome.get("delay")
        if isinstance(delay, dict):
            milliseconds = delay.get("ms")
            if (
                isinstance(milliseconds, list)
                and len(milliseconds) == 2
                and all(type(value) is int for value in milliseconds)
                and milliseconds[0] > milliseconds[1]
            ):
                add(f"{path}.outcomes[{index}].delay.ms", "The minimum delay must not exceed the maximum delay.")
    if probability_total > 100:
        add(f"{path}.outcomes", "The sum of outcome probabilities must not exceed 100.")



VMESS_UUID_COMPACT_PATTERN = re.compile(r"^[0-9a-fA-F]{32}$")
VMESS_UUID_DASHED_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _normalize_vmess_identity(value: Any) -> str | None:
    """Mirror WaterWall vmessNormalizeId and return canonical UUID hex."""
    if not isinstance(value, str) or "\x00" in value:
        return None
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None
    if not encoded or len(encoded) > 36:
        return None
    if len(encoded) == 32:
        return value.casefold() if VMESS_UUID_COMPACT_PATTERN.fullmatch(value) else None
    if len(encoded) == 36:
        if VMESS_UUID_DASHED_PATTERN.fullmatch(value) is None:
            return None
        return value.replace("-", "").casefold()
    if len(encoded) > 30:
        return None
    return uuidlib.uuid5(uuidlib.UUID(int=0), value).hex


def _semantic_checks(node_type: str, config: dict[str, Any]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    settings = config.get("settings")
    if not isinstance(settings, dict):
        return errors

    def add(path: str, message: str) -> None:
        errors.append({"path": path, "message": message})


    if node_type in {"PingClient", "PingServer"}:
        icmp_type_names = {
            "echo-reply": 0,
            "destination-unreachable": 3,
            "source-quench": 4,
            "redirect": 5,
            "alternate-host-address": 6,
            "echo-request": 8,
            "echo": 8,
            "router-advertisement": 9,
            "router-solicitation": 10,
            "time-exceeded": 11,
            "parameter-problem": 12,
            "timestamp": 13,
            "timestamp-reply": 14,
            "information-request": 15,
            "information-reply": 16,
            "address-mask-request": 17,
            "address-mask-reply": 18,
            "traceroute": 30,
            "datagram-conversion-error": 31,
            "mobile-host-redirect": 32,
            "ipv6-where-are-you": 33,
            "ipv6-i-am-here": 34,
            "mobile-registration-request": 35,
            "mobile-registration-reply": 36,
            "domain-name-request": 37,
            "domain-name-reply": 38,
            "skip": 39,
            "photuris": 40,
            "seamoby": 41,
            "extended-echo-request": 42,
            "extended-echo-reply": 43,
            "experiment-1": 253,
            "experiment-2": 254,
        }
        icmp_code_names = {
            (0, "no-code"), (3, "net-unreachable"), (3, "host-unreachable"),
            (3, "protocol-unreachable"), (3, "port-unreachable"),
            (3, "fragmentation-needed-and-dont-fragment-was-set"), (3, "source-route-failed"),
            (3, "destination-network-unknown"), (3, "destination-host-unknown"),
            (3, "source-host-isolated"),
            (3, "communication-with-destination-network-is-administratively-prohibited"),
            (3, "communication-with-destination-host-is-administratively-prohibited"),
            (3, "destination-network-unreachable-for-type-of-service"),
            (3, "destination-host-unreachable-for-type-of-service"),
            (3, "communication-administratively-prohibited"), (3, "host-precedence-violation"),
            (3, "precedence-cutoff-in-effect"), (4, "no-code"),
            (5, "redirect-datagram-for-the-network-or-subnet"),
            (5, "redirect-datagram-for-the-host"),
            (5, "redirect-datagram-for-the-type-of-service-and-network"),
            (5, "redirect-datagram-for-the-type-of-service-and-host"),
            (6, "alternate-address-for-host"), (8, "no-code"),
            (9, "normal-router-advertisement"), (9, "does-not-route-common-traffic"),
            (10, "no-code"), (11, "time-to-live-exceeded-in-transit"),
            (11, "fragment-reassembly-time-exceeded"), (12, "pointer-indicates-the-error"),
            (12, "missing-a-required-option"), (12, "bad-length"),
            (13, "no-code"), (14, "no-code"), (15, "no-code"), (16, "no-code"),
            (17, "no-code"), (18, "no-code"), (40, "bad-spi"),
            (40, "authentication-failed"), (40, "decompression-failed"),
            (40, "decryption-failed"), (40, "need-authentication"),
            (40, "need-authorization"), (42, "no-error"), (43, "no-error"),
            (43, "malformed-query"), (43, "no-such-interface"),
            (43, "no-such-table-entry"), (43, "multiple-interfaces-satisfy-query"),
        }
        raw_type = settings.get("icmp-type", "echo-request")
        if type(raw_type) is int:
            effective_type = raw_type
        elif isinstance(raw_type, str):
            effective_type = icmp_type_names.get(raw_type)
        else:
            effective_type = None
        raw_code = settings.get("icmp-code", 0)
        if (
            isinstance(raw_code, str)
            and effective_type is not None
            and (effective_type, raw_code) not in icmp_code_names
        ):
            add(
                "settings.icmp-code",
                "Ping icmp-code symbolic names must be defined for the selected icmp-type, matching PingCommon's source parser.",
            )

    if node_type in {"TesterClient", "TesterServer"}:
        packet_ipv4 = settings.get("packet-ipv4")
        max_payload = settings.get("max-payload-size", 0)
        if isinstance(packet_ipv4, dict) and type(max_payload) is int and max_payload > 0:
            transport = packet_ipv4.get("transport", "none")
            minimum_packet_size = 21
            if transport == "tcp":
                minimum_packet_size += 20
            elif isinstance(transport, str) and transport in {"udp", "icmp"}:
                minimum_packet_size += 8
            if max_payload < minimum_packet_size:
                add(
                    "settings.max-payload-size",
                    f"Tester max-payload-size must leave room for the configured packet-ipv4 headers (minimum {minimum_packet_size} bytes).",
                )
        if node_type == "TesterClient":
            dest_context = settings.get("dest-context")
            if isinstance(dest_context, dict):
                address = dest_context.get("address")
                if isinstance(address, str) and address:
                    try:
                        ipaddress.ip_address(address)
                    except ValueError:
                        try:
                            address_length = len(address.encode("utf-8", errors="strict"))
                        except UnicodeEncodeError:
                            add("settings.dest-context.address", "Tester dest-context address must be valid UTF-8.")
                        else:
                            if address_length > 255:
                                add(
                                    "settings.dest-context.address",
                                    "Tester dest-context domain address must be at most 255 UTF-8 bytes.",
                                )

    if node_type == "SpeedTestClient":
        duration_ms = settings.get("duration-ms", 10000)
        warmup_ms = settings.get("warmup-ms", 0)
        if type(duration_ms) is int and type(warmup_ms) is int:
            total_duration_ms = duration_ms + warmup_ms
            effective_timeout_ms = settings.get("timeout-ms", total_duration_ms + 30000)
            if type(effective_timeout_ms) is int and effective_timeout_ms <= total_duration_ms:
                add(
                    "settings.timeout-ms",
                    "SpeedTestClient timeout-ms must be greater than warmup-ms + duration-ms.",
                )
            if "timeout-ms" not in settings and total_duration_ms + 30000 > 2147483647:
                add(
                    "settings.timeout-ms",
                    "SpeedTestClient default timeout exceeds signed INT_MAX; set a valid timeout-ms or shorten the test.",
                )
        mode = settings.get("mode", "tcp")
        udp_mode = isinstance(mode, str) and mode in {"udp", "UDP"}
        payload_size = settings.get("payload-size", 3800 if udp_mode else 131072)
        if udp_mode and type(payload_size) is int and payload_size > 64952:
            add(
                "settings.payload-size",
                "SpeedTestClient UDP payload-size must not exceed 64952 bytes.",
            )
        bandwidth_fields = (
            "target-bits-per-sec",
            "udp-target-bits-per-sec",
            "target-megabits-per-sec",
        )
        selected_bandwidths = [key for key in bandwidth_fields if key in settings]
        if len(selected_bandwidths) > 1:
            add(
                "settings",
                "SpeedTestClient accepts at most one target bandwidth field.",
            )
        for key in selected_bandwidths:
            value = settings.get(key)
            if type(value) in (int, float):
                try:
                    converted = float(value)
                    if key == "target-megabits-per-sec":
                        converted *= 1000000.0
                except (OverflowError, ValueError):
                    converted = math.inf
                if not math.isfinite(converted) or converted >= 2**64:
                    add(
                        f"settings.{key}",
                        "SpeedTestClient converted target bandwidth must be finite and less than 2^64 bits per second.",
                    )

    if node_type in {"TcpUdpConnector", "UdpStatelessSocket"}:
        dns = settings.get("dns-behaviour")
        if isinstance(dns, dict):
            resolve = dns.get("resolve")
            mode = dns.get("mode", "native") if resolve is True else None
            if resolve is True:
                servers = dns.get("servers")
                if mode == "native" and ("servers" in dns or "dns-next" in dns):
                    add(
                        "settings.dns-behaviour",
                        "TcpUdpConnector native DNS mode rejects servers and dns-next.",
                    )
                elif mode == "direct":
                    if not isinstance(servers, list) or not servers:
                        add(
                            "settings.dns-behaviour.servers",
                            "Direct DNS mode requires 1..32 numeric server endpoints.",
                        )
                    if "dns-next" in dns:
                        add(
                            "settings.dns-behaviour.dns-next",
                            "Direct DNS mode does not accept dns-next.",
                        )
                elif mode == "chain":
                    if not isinstance(servers, list) or not servers:
                        add(
                            "settings.dns-behaviour.servers",
                            "Chain DNS mode requires 1..32 numeric server endpoints.",
                        )
                    dns_next = dns.get("dns-next")
                    if not isinstance(dns_next, str) or not dns_next.strip():
                        add(
                            "settings.dns-behaviour.dns-next",
                            "Chain DNS mode requires an explicit non-empty dns-next branch.",
                        )
                    elif dns_next == config.get("name"):
                        add(
                            "settings.dns-behaviour.dns-next",
                            "TcpUdpConnector dns-next cannot reference the connector itself.",
                        )

                if isinstance(servers, list):
                    for index, endpoint in enumerate(servers):
                        endpoint_path = f"settings.dns-behaviour.servers[{index}]"
                        if (
                            not isinstance(endpoint, str)
                            or not endpoint
                            or endpoint != endpoint.strip()
                            or "%" in endpoint
                        ):
                            add(
                                endpoint_path,
                                "DNS server must be a numeric IP endpoint without whitespace or an IPv6 interface scope.",
                            )
                            continue

                        host = endpoint
                        port_text = None
                        bracketed_ipv6 = endpoint.startswith("[")
                        valid_endpoint = True
                        if bracketed_ipv6:
                            closing = endpoint.find("]")
                            if closing < 0:
                                valid_endpoint = False
                            else:
                                host = endpoint[1:closing]
                                suffix = endpoint[closing + 1:]
                                if not suffix.startswith(":") or len(suffix) == 1:
                                    valid_endpoint = False
                                else:
                                    port_text = suffix[1:]
                        else:
                            try:
                                ipaddress.ip_address(endpoint)
                            except ValueError:
                                if endpoint.count(":") == 1:
                                    host, port_text = endpoint.rsplit(":", 1)
                                else:
                                    valid_endpoint = False
                        try:
                            parsed_host = ipaddress.ip_address(host)
                        except ValueError:
                            parsed_host = None
                            valid_endpoint = False
                        if bracketed_ipv6 and (
                            parsed_host is None or parsed_host.version != 6
                        ):
                            valid_endpoint = False
                        if port_text is not None and (
                            not 1 <= len(port_text) <= 5
                            or not port_text.isdigit()
                            or not 1 <= int(port_text) <= 65535
                        ):
                            valid_endpoint = False
                        if not valid_endpoint:
                            add(
                                endpoint_path,
                                "Use numeric IPv4, IPv4:port, bare IPv6 or [IPv6]:port with port 1..65535.",
                            )


    if node_type == "APIServer":
        gateway_name = config.get("name")
        if isinstance(gateway_name, str):
            try:
                gateway_name_bytes = gateway_name.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                add("name", "APIServer gateway name must be valid UTF-8.")
            else:
                if not 1 <= len(gateway_name_bytes) <= 256:
                    add("name", "APIServer gateway name must be 1..256 UTF-8 bytes.")
        clients = settings.get("clients")
        if isinstance(clients, list):
            names: set[str] = set()
            tokens: set[bytes] = set()
            for index, client in enumerate(clients):
                if not isinstance(client, dict):
                    continue
                name = client.get("name")
                token = client.get("token")
                if isinstance(name, str):
                    try:
                        name_bytes = name.encode("utf-8", errors="strict")
                    except UnicodeEncodeError:
                        add(f"settings.clients[{index}].name", "APIServer client name must be valid UTF-8.")
                    else:
                        if not name_bytes or len(name_bytes) > 256 or name == "*":
                            add(f"settings.clients[{index}].name", "APIServer client name must be 1..256 UTF-8 bytes and cannot be '*'.")
                        if name in names:
                            add(f"settings.clients[{index}].name", "APIServer client names must be unique.")
                        names.add(name)
                if isinstance(token, str):
                    try:
                        decoded = bytes.fromhex(token)
                    except ValueError:
                        decoded = b""
                    if decoded:
                        if decoded in tokens:
                            add(f"settings.clients[{index}].token", "APIServer bearer tokens must be unique after hexadecimal decoding.")
                        tokens.add(decoded)
                permissions = client.get("allow")
                if isinstance(permissions, list):
                    for permission_index, permission in enumerate(permissions):
                        if not isinstance(permission, dict):
                            continue
                        for field in ("config", "node"):
                            value = permission.get(field)
                            if isinstance(value, str):
                                try:
                                    length = len(value.encode("utf-8", errors="strict"))
                                except UnicodeEncodeError:
                                    add(f"settings.clients[{index}].allow[{permission_index}].{field}", "Permission label must be valid UTF-8.")
                                else:
                                    if not 1 <= length <= 256 or value == "*":
                                        add(f"settings.clients[{index}].allow[{permission_index}].{field}", "Permission label must be 1..256 UTF-8 bytes and cannot be '*'.")
                        operations = permission.get("operations")
                        if isinstance(operations, list):
                            for operation_index, operation in enumerate(operations):
                                if isinstance(operation, str):
                                    try:
                                        length = len(operation.encode("utf-8", errors="strict"))
                                    except UnicodeEncodeError:
                                        add(f"settings.clients[{index}].allow[{permission_index}].operations[{operation_index}]", "Operation name must be valid UTF-8.")
                                    else:
                                        if not 1 <= length <= 64 or operation == "*":
                                            add(f"settings.clients[{index}].allow[{permission_index}].operations[{operation_index}]", "Operation name must be 1..64 UTF-8 bytes and cannot be '*'.")
        # APIServer validates a set of coupled resource ceilings, not just individual integer ranges.
        defaults = {
            "max_request_envelope": 1024 * 1024,
            "max_response_envelope": 1024 * 1024,
            "max_input_bytes": 2 * 1024 * 1024,
            "max_line_memory": 8 * 1024 * 1024,
            "max_input_fragments": 256,
            "max_queued_requests": 8,
            "max_sessions": 256,
            "max_jobs": 64,
            "handler_working_memory": 8 * 1024 * 1024,
            "max_memory": 64 * 1024 * 1024,
        }
        limits = dict(defaults)
        valid_limits = True
        for key, default_value in defaults.items():
            value = settings.get(key, default_value)
            if type(value) is int and value > 0:
                limits[key] = value
            else:
                valid_limits = False
        if valid_limits:
            request = limits["max_request_envelope"]
            response = limits["max_response_envelope"]
            line_memory = limits["max_line_memory"]
            input_bytes = limits["max_input_bytes"]
            handler_memory = limits["handler_working_memory"]
            max_memory = limits["max_memory"]
            line_geometry = input_bytes + max(2 * (request + 1), 3 * request + 2) + response + 128 * 1024
            job_geometry = handler_memory + 2 * request + 2 * response + 128 * 1024
            unauth_default = max(line_memory, max_memory // 4)
            unauth = settings.get("max_unauthenticated_memory", unauth_default)
            if input_bytes < request + 4:
                add("settings.max_input_bytes", "APIServer max_input_bytes must be at least max_request_envelope + 4.")
            if line_memory < line_geometry:
                add("settings.max_line_memory", "APIServer max_line_memory is below the C parser/line-buffer geometry required by the configured request and response envelopes.")
            if response < 1024:
                add("settings.max_response_envelope", "APIServer max_response_envelope must be at least 1024 bytes.")
            if handler_memory < 4096 + 8192:
                add("settings.handler_working_memory", "APIServer handler_working_memory must be at least 12288 bytes.")
            if type(unauth) is int:
                if unauth < line_memory:
                    add("settings.max_unauthenticated_memory", "APIServer max_unauthenticated_memory must cover max_line_memory.")
                if unauth > max_memory - min(max_memory, job_geometry):
                    add("settings.max_unauthenticated_memory", "APIServer max_unauthenticated_memory leaves insufficient max_memory for one handler job.")
            if max_memory < line_memory + job_geometry:
                add("settings.max_memory", "APIServer max_memory must cover max_line_memory plus one complete handler job.")
        else:
            add("settings", "APIServer coupled memory geometry cannot be evaluated until all resource limits are valid positive integers.")

    def cjson_escaped_string_bytes(value: str) -> int | None:
        total = 0
        try:
            for char in value:
                codepoint = ord(char)
                if char in {'"', "\\", "\b", "\f", "\n", "\r", "\t"}:
                    total += 2
                elif codepoint < 0x20:
                    total += 6
                else:
                    total += len(char.encode("utf-8", errors="strict"))
        except UnicodeEncodeError:
            return None
        return total

    def authentication_credentials_fit(name: Any, secret: Any, path: str) -> None:
        if not isinstance(name, str) or not isinstance(secret, str):
            return
        name_size = cjson_escaped_string_bytes(name)
        secret_size = cjson_escaped_string_bytes(secret)
        if name_size is None or secret_size is None:
            add(path, "Authentication credentials must contain valid UTF-8.")
            return
        # The C helper reserves the exact JSON object framing and a fixed 64-byte resume epoch.
        fixed = len('{"name":"","secret":"","epoch":""}') + 64
        if name_size + secret_size > 16375 - fixed:
            add(path, "Authentication name and secret exceed the escaped 16,375-byte Authenticate data limit including the 64-byte resume epoch.")

    if node_type == "AuthenticationClient":
        authentication_credentials_fit(settings.get("name"), settings.get("secret"), "settings")
        multiplier = settings.get("traffic-multiplier", 1)
        if type(multiplier) in (int, float):
            try:
                multiplier_value = float(multiplier)
            except (OverflowError, ValueError):
                multiplier_value = math.inf
            if math.isfinite(multiplier_value):
                scaled = int(multiplier_value * 1000 + 0.5)
                if scaled / 1000 != multiplier_value:
                    add("settings.traffic-multiplier", "AuthenticationClient traffic-multiplier supports at most three effective decimal places.")
        for key in ("sync-max-users", "sync-max-bytes"):
            value = settings.get(key)
            if value is not None and type(value) is int and not 1 <= value <= (1 << 64) - 1:
                add(f"settings.{key}", "AuthenticationClient sync limits must fit a positive unsigned 64-bit host-representable integer.")

    if node_type == "AuthenticationServer":
        snapshot_max_bytes = settings.get("snapshot-max-bytes")
        if type(snapshot_max_bytes) is int and not 1 <= snapshot_max_bytes <= (1 << 63) - 1:
            add("settings.snapshot-max-bytes", "AuthenticationServer snapshot-max-bytes must be a positive host-representable signed 64-bit integer.")
        auth_clients = settings.get("auth-clients")
        if isinstance(auth_clients, list):
            names: set[str] = set()
            for index, client in enumerate(auth_clients):
                if not isinstance(client, dict):
                    continue
                name = client.get("name")
                secret = client.get("secret")
                if isinstance(name, str):
                    if name in names:
                        add(f"settings.auth-clients[{index}].name", "AuthenticationServer auth-client names must be unique.")
                    names.add(name)
                authentication_credentials_fit(name, secret, f"settings.auth-clients[{index}]")

    if node_type in {"FakeTcpHeaderClient", "FakeTcpHeaderServer"}:
        server_port = settings.get("server-port", 40000)
        first = 40001
        last = 40016
        if "client-port" in settings and type(settings.get("client-port")) is int:
            first = last = settings["client-port"]
        elif isinstance(settings.get("client-port-range"), list):
            client_range = settings["client-port-range"]
            if len(client_range) == 2 and all(type(value) is int for value in client_range):
                first, last = client_range
                if first > last:
                    add("settings.client-port-range", "FakeTcpHeader client-port-range first port must be <= last port.")
                if last - first + 1 > 1024:
                    add("settings.client-port-range", "FakeTcpHeader client-port-range may contain at most 1024 ports.")
        if type(server_port) is int and first <= server_port <= last:
            add("settings.server-port", "FakeTcpHeader server-port must be outside the selected client-port or client-port-range.")
        if settings.get("acknowledgment") == "random_packet" and settings.get("increment-acknowledgment") is True:
            add("settings.increment-acknowledgment", "FakeTcpHeader increment-acknowledgment cannot be true with acknowledgment=random_packet.")

    if node_type == "IpManipulator":
        stateful = [key for key in ("first-sni", "smuggle-sni", "overlap-sni", "synfin-sni", "ech-sni-trick") if key in settings]
        if len(stateful) > 1:
            add("settings", "IpManipulator permits only one stateful SNI trick in a single node.")
        sni_blender = settings.get("sni-blender") is True
        packet_duplicate = "packet-duplicate" in settings
        source_ghost = settings.get("source-port-ghost") is True
        dest_ghost = settings.get("dest-port-ghost") is True
        if stateful and sni_blender:
            add("settings.sni-blender", "IpManipulator stateful SNI tricks cannot be combined with sni-blender in one node.")
        if stateful and packet_duplicate:
            add("settings.packet-duplicate", "IpManipulator stateful SNI tricks cannot be combined with packet-duplicate in one node.")
        if sni_blender and (source_ghost or dest_ghost):
            add("settings.sni-blender", "IpManipulator sni-blender cannot be combined with source-port-ghost or dest-port-ghost.")
        upstream_actions = [f"up-tcp-bit-{bit}" for bit in ("cwr", "ece", "urg", "ack", "psh", "rst", "syn", "fin")]
        has_upstream_actions = any(key in settings for key in upstream_actions)
        preserve_flags = False
        for preserve_key in ("bit-transport", "carry-original-tcp-flags", "preserve-tcp-bitflags"):
            if preserve_key in settings and type(settings[preserve_key]) is bool:
                preserve_flags = settings[preserve_key]
        if stateful and has_upstream_actions:
            add("settings", "IpManipulator upstream TCP-bit actions cannot be combined with a stateful SNI trick.")
        if preserve_flags and has_upstream_actions and sni_blender:
            add("settings.sni-blender", "IpManipulator preserve-tcp-bitflags with upstream TCP-bit actions cannot be combined with sni-blender.")
        tcp_mapping = settings.get("protoswap-tcp", settings.get("protoswap"))
        udp_mapping = settings.get("protoswap-udp")
        if type(tcp_mapping) is int and type(udp_mapping) is int and tcp_mapping == udp_mapping:
            add("settings.protoswap-udp", "IpManipulator TCP and UDP protocol-swap mappings must be distinct.")
        if (
            type(settings.get("synfin-sni-additional-range-min")) is int
            and type(settings.get("synfin-sni-additional-range-max")) is int
            and settings["synfin-sni-additional-range-min"] > settings["synfin-sni-additional-range-max"]
        ):
            add("settings.synfin-sni-additional-range-min", "IpManipulator synfin-sni additional range minimum must be <= maximum.")
        if settings.get("synfin-sni-additional-range-min") is not None and settings.get("synfin-sni-additional-range-max") is None:
            # The C parser copies a lone minimum into maximum.
            pass
        for sni_key, byte_limit in (("first-sni", 65535), ("smuggle-sni", 255), ("overlap-sni", 255), ("synfin-sni", 255), ("ech-sni-trick", 255)):
            sni_value = settings.get(sni_key)
            if isinstance(sni_value, str):
                try:
                    sni_length = len(sni_value.encode("utf-8", errors="strict"))
                except UnicodeEncodeError:
                    add(f"settings.{sni_key}", "IpManipulator SNI values must be valid UTF-8.")
                else:
                    if not 1 <= sni_length <= byte_limit:
                        add(f"settings.{sni_key}", f"IpManipulator {sni_key} must be 1..{byte_limit} UTF-8 bytes.")
        if "first-sni" in settings:
            count = settings.get("first-sni-count", 1)
            replay = settings.get("first-sni-replay-delay", 0)
            final = settings.get("first-sni-final-delay", 0)
            if type(count) is int and type(replay) is int and type(final) is int:
                span = max(0, count - 1) * replay
                if span > 0xFFFFFFFF or span + final > 0xFFFFFFFF:
                    add("settings", "IpManipulator first-sni replay schedule plus final delay must fit unsigned 32-bit milliseconds.")
        if "ech-sni-trick" in settings:
            shard1 = settings.get("data-shard-1-delay", 0)
            shard2 = settings.get("data-shard-2-delay", 0)
            if type(shard1) is int and type(shard2) is int and shard1 + shard2 > 0xFFFFFFFF:
                add("settings", "IpManipulator ech-sni-trick combined shard delay must fit unsigned 32-bit milliseconds.")
        node_name = config.get("name")
        next_name = config.get("next")
        for key in ("real-sni-upstream-node", "real-fin-upstream-node"):
            target = settings.get(key)
            if isinstance(target, str) and (target == node_name or target == next_name):
                add(f"settings.{key}", "IpManipulator helper branch must be a distinct node, not this node or its normal next.")
        trick_enabled = (
            any(key in settings for key in ("protoswap", "protoswap-tcp", "protoswap-udp"))
            or sni_blender
            or bool(stateful)
            or "packet-duplicate" in settings
            or preserve_flags
            or source_ghost
            or dest_ghost
            or settings.get("smuggle-fin") is True
            or has_upstream_actions
            or any(f"dw-tcp-bit-{bit}" in settings for bit in ("cwr", "ece", "urg", "ack", "psh", "rst", "syn", "fin"))
        )
        if not trick_enabled:
            add("settings", "IpManipulator requires at least one enabled trick; mtu and stateful-flow-limit alone are not sufficient.")

    if node_type == "UdpStatelessSocket":
        # The listener and source override are literal IP addresses, never domains.
        for key in ("listen-address", "source-ip"):
            value = settings.get(key)
            if isinstance(value, str):
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    add(f"settings.{key}", "UdpStatelessSocket address fields must be literal IPv4 or IPv6 addresses.")

    if node_type == "UserController":
        mode = settings.get("payload-mode")
        if not isinstance(mode, str) or mode not in {"stream", "datagram", "dest_context->protocol"}:
            add("settings.payload-mode", "UserController requires a supported payload-mode for a manually configured instance.")
        auth_name = settings.get("auth-client-node-name")
        node_name = config.get("name")
        if isinstance(auth_name, str) and auth_name == node_name:
            add("settings.auth-client-node-name", "UserController auth-client-node-name must refer to a distinct AuthenticationClient node.")

    if node_type == "StreamFragmenter":
        cuts = settings.get("cuts")
        if isinstance(cuts, list):
            previous_offset = None
            for index, cut in enumerate(cuts):
                if not isinstance(cut, list) or len(cut) != 3:
                    continue
                offset = cut[0]
                if type(offset) is not int:
                    continue
                if previous_offset is not None and offset <= previous_offset:
                    add(
                        f"settings.cuts[{index}][0]",
                        "StreamFragmenter cut offsets must be strictly increasing.",
                    )
                previous_offset = offset

    if node_type == "DomainResolver":
        resolve = settings.get("resolve", True)
        mode = settings.get("mode", "native")
        servers = settings.get("servers")

        if resolve is False:
            for key in ("mode", "strategy", "verbose", "servers", "dns-next"):
                if key in settings:
                    add(
                        f"settings.{key}",
                        "DomainResolver resolve=false rejects all other DNS policy fields.",
                    )
        else:
            if mode == "native":
                for key in ("servers", "dns-next"):
                    if key in settings:
                        add(
                            f"settings.{key}",
                            "DomainResolver native mode uses core DNS and rejects servers and dns-next.",
                        )
            elif mode == "direct":
                if not isinstance(servers, list) or not servers:
                    add(
                        "settings.servers",
                        "DomainResolver direct mode requires 1..32 numeric DNS server endpoints.",
                    )
                if "dns-next" in settings:
                    add(
                        "settings.dns-next",
                        "DomainResolver direct mode does not accept dns-next.",
                    )
            elif mode == "chain":
                if not isinstance(servers, list) or not servers:
                    add(
                        "settings.servers",
                        "DomainResolver chain mode requires 1..32 numeric DNS server endpoints.",
                    )
                dns_next = settings.get("dns-next")
                if dns_next is not None and (
                    not isinstance(dns_next, str) or not dns_next.strip()
                ):
                    add(
                        "settings.dns-next",
                        "DomainResolver dns-next must be a non-empty node name when supplied.",
                    )

        if isinstance(servers, list):
            if not 1 <= len(servers) <= 32:
                add(
                    "settings.servers",
                    "DomainResolver servers must contain between 1 and 32 numeric endpoints.",
                )
            for index, endpoint in enumerate(servers):
                endpoint_path = f"settings.servers[{index}]"
                if (
                    not isinstance(endpoint, str)
                    or not endpoint
                    or endpoint != endpoint.strip()
                    or "%" in endpoint
                ):
                    add(
                        endpoint_path,
                        "DNS server must be a numeric IP endpoint without whitespace or an IPv6 interface scope.",
                    )
                    continue

                host = endpoint
                port_text = None
                bracketed_ipv6 = endpoint.startswith("[")
                endpoint_valid = True

                if bracketed_ipv6:
                    closing = endpoint.find("]")
                    if closing < 0:
                        endpoint_valid = False
                    else:
                        host = endpoint[1:closing]
                        suffix = endpoint[closing + 1 :]
                        if not suffix.startswith(":") or len(suffix) == 1:
                            endpoint_valid = False
                        else:
                            port_text = suffix[1:]
                else:
                    try:
                        ipaddress.ip_address(endpoint)
                    except ValueError:
                        if endpoint.count(":") == 1:
                            host, port_text = endpoint.rsplit(":", 1)
                        else:
                            endpoint_valid = False

                try:
                    parsed_host = ipaddress.ip_address(host)
                except ValueError:
                    endpoint_valid = False
                    parsed_host = None

                if bracketed_ipv6 and (
                    parsed_host is None or parsed_host.version != 6
                ):
                    endpoint_valid = False
                if port_text is not None and (
                    not port_text.isdigit()
                    or not 1 <= int(port_text) <= 65535
                ):
                    endpoint_valid = False

                if not endpoint_valid:
                    add(
                        endpoint_path,
                        "Use a numeric IPv4, IPv4:port, bare IPv6, or [IPv6]:port endpoint with a port from 1 through 65535.",
                    )

    if node_type == "SynReply":
        reply_source = settings.get("reply-source-ip")
        if isinstance(reply_source, str):
            try:
                reply_address = ipaddress.ip_address(reply_source)
            except ValueError:
                add(
                    "settings.reply-source-ip",
                    "SynReply reply-source-ip must be a plain unicast IPv4 address.",
                )
            else:
                if (
                    reply_address.version != 4
                    or reply_address.is_multicast
                    or reply_address.is_unspecified
                    or reply_address == ipaddress.IPv4Address("255.255.255.255")
                ):
                    add(
                        "settings.reply-source-ip",
                        "SynReply reply-source-ip must be a plain unicast IPv4 address.",
                    )

    if node_type == "PacketGenerator":
        source_value = settings.get("source-ipv4-range")
        source_items = [source_value] if isinstance(source_value, str) else source_value
        if isinstance(source_items, list):
            for index, value in enumerate(source_items):
                path = (
                    "settings.source-ipv4-range"
                    if isinstance(source_value, str)
                    else f"settings.source-ipv4-range[{index}]"
                )
                if not isinstance(value, str) or not value:
                    add(path, "PacketGenerator source ranges must be IPv4 CIDR strings.")
                    continue
                if "/" not in value:
                    add(path, "PacketGenerator source range must use explicit IPv4 CIDR notation.")
                    continue
                try:
                    network = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    add(path, "PacketGenerator source range must be a valid IPv4 CIDR.")
                    continue
                if network.version != 4:
                    add(path, "PacketGenerator source range must use IPv4, not IPv6.")

    if node_type in {"RtmpClient", "RtmpServer"}:
        byte_limits = {
            "app": (settings.get("app", "waterwall"), 127),
            "stream": (settings.get("stream", "tunnel"), 255),
        }
        if node_type == "RtmpClient":
            byte_limits["tc-url"] = (settings.get("tc-url"), 255)
        for key, (value, maximum) in byte_limits.items():
            if not isinstance(value, str):
                continue
            try:
                encoded_length = len(value.encode("utf-8", errors="strict"))
            except UnicodeEncodeError:
                add(f"settings.{key}", f"RTMP {key} must be valid UTF-8.")
                continue
            if encoded_length < 1 or encoded_length > maximum:
                add(
                    f"settings.{key}",
                    f"RTMP {key} must contain between 1 and {maximum} UTF-8 bytes.",
                )

    if node_type in {"EnetClient", "EnetServer"}:
        no_recv_timeout = settings.get("no-recv-timeout-ms", 30000)
        ping_interval = settings.get("ping-interval-ms", 10000)
        if (
            type(no_recv_timeout) is int
            and type(ping_interval) is int
            and ping_interval >= no_recv_timeout
        ):
            add(
                "settings.ping-interval-ms",
                "ENet ping-interval-ms must be strictly smaller than no-recv-timeout-ms.",
            )

    if node_type == "ReverseServer":
        activation_min = settings.get("activation-min-size", 64)
        activation_max = settings.get("activation-max-size", 1024)
        if (
            type(activation_min) is int
            and type(activation_max) is int
            and activation_min > activation_max
        ):
            add(
                "settings.activation-min-size",
                "ReverseServer activation-min-size must not exceed activation-max-size.",
            )
            add(
                "settings.activation-max-size",
                "ReverseServer activation-max-size must be at least activation-min-size.",
            )

    if node_type == "SpeedLimit":
        rate_fields = (
            ("bytes-per-sec", 1),
            ("kilo-bytes-per-sec", 1024),
            ("mega-bytes-per-sec", 1024 * 1024),
        )
        selected = [(key, multiplier) for key, multiplier in rate_fields if key in settings]
        if len(selected) == 1:
            key, multiplier = selected[0]
            raw_rate = settings.get(key)
            if type(raw_rate) in (int, float):
                try:
                    numeric_rate = float(raw_rate)
                except (OverflowError, ValueError):
                    numeric_rate = math.inf

                if not math.isfinite(numeric_rate):
                    add(f"settings.{key}", "SpeedLimit rate must be finite and representable.")
                elif numeric_rate > 0:
                    rounded_rate = numeric_rate * multiplier + 0.5
                    if not math.isfinite(rounded_rate) or rounded_rate >= 2**64:
                        add(f"settings.{key}", "SpeedLimit scaled rate exceeds the unsigned 64-bit conversion range.")
                    else:
                        bytes_per_sec = int(rounded_rate)
                        if bytes_per_sec == 0:
                            add(f"settings.{key}", "SpeedLimit rate rounds to zero bytes per second.")
                        else:
                            uint64_max = (1 << 64) - 1
                            if bytes_per_sec > uint64_max // 1000:
                                add(
                                    f"settings.{key}",
                                    "SpeedLimit rate overflows the one-second token bucket capacity calculation.",
                                )
                            interval = settings.get("token-recharge-rate", 10)
                            if type(interval) is int and interval > 0 and bytes_per_sec > uint64_max // interval:
                                add(
                                    f"settings.{key}",
                                    "SpeedLimit rate combined with token-recharge-rate overflows token refill calculation.",
                                )


    if node_type == "IpOverrider":
        def validate_rule_address(rule: Any, path: str) -> None:
            if not isinstance(rule, dict):
                return
            if "ipv4" in rule:
                value = rule["ipv4"]
                if isinstance(value, str):
                    addresses = [value]
                elif isinstance(value, list):
                    addresses = value
                else:
                    return
                for index, address in enumerate(addresses):
                    address_path = path if isinstance(value, str) else f"{path}[{index}]"
                    if not isinstance(address, str) or not address:
                        continue
                    try:
                        socket.inet_aton(address)
                    except OSError:
                        add(
                            address_path,
                            "IpOverrider IPv4 value must be a plain IPv4 address literal, not CIDR or hostname.",
                        )
                return
            if "ipv6" in rule:
                address = rule["ipv6"]
                if isinstance(address, str) and address:
                    try:
                        socket.inet_pton(socket.AF_INET6, address)
                    except OSError:
                        add(
                            f"{path}.ipv6",
                            "IpOverrider ipv6 must be a plain IPv6 address literal, not CIDR or hostname.",
                        )

        if "up" in settings or "down" in settings:
            for direction in ("up", "down"):
                direction_settings = settings.get(direction)
                if not isinstance(direction_settings, dict):
                    continue
                for mode in ("source-ip", "dest-ip"):
                    if mode in direction_settings:
                        validate_rule_address(
                            direction_settings[mode],
                            f"settings.{direction}.{mode}",
                        )
        else:
            validate_rule_address(settings, "settings")

    if node_type == "PacketSplitStream":
        up_target = settings.get("up")
        down_target = settings.get("down")
        node_name = config.get("name")
        if (
            isinstance(up_target, str)
            and isinstance(down_target, str)
            and up_target == down_target
        ):
            add(
                "settings.down",
                "PacketSplitStream up and down must reference different nodes.",
            )
        if isinstance(node_name, str):
            if up_target == node_name:
                add(
                    "settings.up",
                    "PacketSplitStream up cannot reference the PacketSplitStream itself.",
                )
            if down_target == node_name:
                add(
                    "settings.down",
                    "PacketSplitStream down cannot reference the PacketSplitStream itself.",
                )

    if node_type == "PacketCounter":
        source_key = "source-ipv4-range" if "source-ipv4-range" in settings else "source-ip4-range"
        source_value = settings.get(source_key)
        source_items = [source_value] if isinstance(source_value, str) else source_value
        source_count = 0
        source_ranges_valid = isinstance(source_items, list) and bool(source_items)
        if source_ranges_valid:
            for index, value in enumerate(source_items):
                path = f"settings.{source_key}" if isinstance(source_value, str) else f"settings.{source_key}[{index}]"
                if not isinstance(value, str) or not value:
                    add(path, "PacketCounter source ranges must be non-empty IPv4 CIDR strings.")
                    source_ranges_valid = False
                    continue
                if "/" not in value:
                    add(path, "PacketCounter source range must use strict IPv4 CIDR notation with an explicit prefix.")
                    source_ranges_valid = False
                    continue
                try:
                    network = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    add(path, "PacketCounter source range must be a valid IPv4 CIDR.")
                    source_ranges_valid = False
                    continue
                if network.version != 4:
                    add(path, "PacketCounter source range must use IPv4, not IPv6.")
                    source_ranges_valid = False
                    continue
                source_count += network.num_addresses
                if source_count > (1 << 64) - 1:
                    add(path, "PacketCounter total source IP count exceeds the unsigned 64-bit range.")
                    source_ranges_valid = False
                    break
        elif source_value is not None:
            add(
                f"settings.{source_key}",
                "PacketCounter source-ipv4-range must be one CIDR string or a non-empty array of CIDR strings.",
            )

        protocol_value = settings.get("protocol-number")
        protocol_numbers: list[int] = []
        protocols_valid = True
        named_protocols = {"tcp": 6, "udp": 17, "icmp": 1}

        def protocol_number(value: Any, path: str, *, allow_all: bool) -> int | None:
            if type(value) is int and 0 <= value <= 255:
                return value
            if (
                type(value) is float
                and math.isfinite(value)
                and value.is_integer()
                and 0 <= value <= 255
            ):
                return int(value)
            if isinstance(value, str):
                normalized = value.casefold()
                if normalized in named_protocols:
                    return named_protocols[normalized]
                if allow_all and normalized == "all":
                    return -1
            add(
                path,
                "PacketCounter protocol must be TCP, UDP, ICMP, standalone ALL, or an integer from 0 through 255.",
            )
            return None

        if isinstance(protocol_value, str):
            selected = protocol_number(protocol_value, "settings.protocol-number", allow_all=True)
            if selected == -1:
                protocol_numbers = list(range(255))
            elif selected is not None:
                protocol_numbers = [selected]
            else:
                protocols_valid = False
        elif type(protocol_value) in {int, float}:
            selected = protocol_number(protocol_value, "settings.protocol-number", allow_all=False)
            if selected is not None:
                protocol_numbers = [selected]
            else:
                protocols_valid = False
        elif isinstance(protocol_value, list):
            if not 1 <= len(protocol_value) <= 256:
                add(
                    "settings.protocol-number",
                    "PacketCounter protocol arrays must contain between 1 and 256 entries.",
                )
                protocols_valid = False
            for index, value in enumerate(protocol_value):
                selected = protocol_number(
                    value,
                    f"settings.protocol-number[{index}]",
                    allow_all=False,
                )
                if selected is None:
                    protocols_valid = False
                    continue
                if selected in protocol_numbers:
                    add(
                        f"settings.protocol-number[{index}]",
                        "Duplicate protocol selections are not allowed, including TCP/UDP/ICMP aliases and their numeric values.",
                    )
                    protocols_valid = False
                else:
                    protocol_numbers.append(selected)
        elif protocol_value is not None:
            protocols_valid = False

        def effective_positive_int(value: Any, default: int) -> int | None:
            selected = default if value is None else value
            if type(selected) is int:
                return selected if 1 <= selected <= 2147483647 else None
            if type(selected) is float and math.isfinite(selected) and selected.is_integer():
                converted = int(selected)
                return converted if 1 <= converted <= 2147483647 else None
            return None

        expected_packets = effective_positive_int(settings.get("expected-packets-per-ip"), 1)
        if expected_packets is None:
            add(
                "settings.expected-packets-per-ip",
                "PacketCounter expected-packets-per-ip must be a positive integer representable by a signed C int.",
            )

        report_after = effective_positive_int(settings.get("report-after-ms"), 1000)
        if report_after is None:
            add(
                "settings.report-after-ms",
                "PacketCounter report-after-ms must be a positive integer representable by a signed C int.",
            )

        output_file = settings.get("output-file", "packet-counter-report.txt")
        if not isinstance(output_file, str) or not output_file:
            add("settings.output-file", "PacketCounter output-file must be a non-empty string.")

        if (
            source_ranges_valid
            and protocols_valid
            and protocol_numbers
            and expected_packets is not None
        ):
            expected_per_source = expected_packets * len(protocol_numbers)
            uint64_max = (1 << 64) - 1
            if source_count > uint64_max // expected_per_source:
                add(
                    f"settings.{source_key}",
                    "PacketCounter total expected packet count would overflow unsigned 64-bit runtime arithmetic.",
                )
                add(
                    "settings.expected-packets-per-ip",
                    "Expected packet count per IP is too large for the selected ranges and protocols.",
                )

    if node_type in {"TcpListener", "UdpListener", "TcpUdpListener"}:
        port_range = settings.get("port-range")
        if (
            isinstance(port_range, list)
            and len(port_range) == 2
            and all(type(value) is int for value in port_range)
            and port_range[0] > port_range[1]
        ):
            add("settings.port-range", "The first port must be less than or equal to the second port.")

    if node_type in {"TcpConnector", "UdpConnector"}:
        destination_sets = []
        for key in ("addresses", "adresses"):
            value = settings.get(key)
            if isinstance(value, list):
                destination_sets.extend((f"settings.{key}[{index}]", item) for index, item in enumerate(value))
        if node_type == "UdpConnector":
            candidates = [("settings.port", settings.get("port"))]
            candidates.extend((f"{path}.port", item.get("port")) for path, item in destination_sets if isinstance(item, dict))
            for path, value in candidates:
                if isinstance(value, str) and value.isdigit() and not 1 <= int(value) <= 65535:
                    add(path, "Numeric UDP port strings must be in the range 1 through 65535.")
                if isinstance(value, str):
                    match = re.fullmatch(r"random\((\d+),(\d+)\)", value)
                    if match:
                        lower, upper = map(int, match.groups())
                        if not (1 <= lower <= upper <= 65535):
                            add(path, "random(min,max) requires 1 <= min <= max <= 65535.")
        dns = settings.get("dns-behaviour")
        if isinstance(dns, dict) and dns.get("resolve") is True:
            mode = dns.get("mode", "native")
            if mode == "native" and ("servers" in dns or "dns-next" in dns):
                add("settings.dns-behaviour", "Native mode uses core DNS and rejects servers and dns-next.")
            if mode == "direct" and "servers" not in dns:
                add("settings.dns-behaviour.servers", "Direct mode requires one or more DNS server endpoints.")
            if mode == "chain":
                if "servers" not in dns:
                    add("settings.dns-behaviour.servers", "Chain mode requires DNS server endpoints.")
                if not dns.get("dns-next") and node_type != "VmessClient":
                    add("settings.dns-behaviour.dns-next", "Chain mode requires the name of a separate DNS branch.")
            servers = dns.get("servers")
            if isinstance(servers, list):
                for index, endpoint in enumerate(servers):
                    if not isinstance(endpoint, str) or not endpoint.strip():
                        add(f"settings.dns-behaviour.servers[{index}]", "DNS endpoint must be a non-empty string.")
                    else:
                        host = endpoint
                        port_text = None
                        if endpoint.startswith("["):
                            closing = endpoint.find("]")
                            if closing < 0:
                                host = ""
                            else:
                                host = endpoint[1:closing]
                                suffix = endpoint[closing + 1 :]
                                if suffix:
                                    if not suffix.startswith(":"):
                                        host = ""
                                    else:
                                        port_text = suffix[1:]
                        elif endpoint.count(":") == 1:
                            host, port_text = endpoint.rsplit(":", 1)
                        try:
                            ipaddress.ip_address(host)
                        except ValueError:
                            add(f"settings.dns-behaviour.servers[{index}]", "Use a numeric IPv4, IPv4:port, or [IPv6]:port endpoint.")
                        if port_text is not None and (not port_text.isdigit() or not 1 <= int(port_text) <= 65535):
                            add(f"settings.dns-behaviour.servers[{index}]", "DNS endpoint port must be between 1 and 65535.")

    if node_type == "Socks5Client":
        address_aliases = [key for key in ("address", "target-address", "target") if key in settings]
        if len(address_aliases) != 1:
            add("settings.address", "Configure exactly one of address, target-address, or target.")
        user_aliases = [key for key in ("user", "username") if key in settings]
        pass_aliases = [key for key in ("pass", "password") if key in settings]
        if len(user_aliases) > 1:
            add("settings.user", "Use only one of user or username.")
        if len(pass_aliases) > 1:
            add("settings.pass", "Use only one of pass or password.")
        if bool(user_aliases) != bool(pass_aliases):
            missing_key = "password" if user_aliases else "user"
            add(f"settings.{missing_key}", "SOCKS username and password must be configured together.")
            add("settings.credentials", "SOCKS username and password must be configured together.")
        for key in user_aliases + pass_aliases:
            value = settings.get(key)
            if isinstance(value, str) and len(value.encode("utf-8")) > 255:
                add(f"settings.{key}", "SOCKS credentials must not exceed 255 UTF-8 bytes.")



    if node_type in {"KcpClient", "KcpServer"}:
        fec = settings.get("fec", False)
        if type(fec) is bool and fec:
            data_shards = settings.get("fec-data-shards", 10)
            parity_shards = settings.get("fec-parity-shards", 3)
            if (
                type(data_shards) is int
                and type(parity_shards) is int
                and (
                    data_shards <= 0
                    or parity_shards <= 0
                    or data_shards + parity_shards > 255
                )
            ):
                add(
                    "settings.fec-data-shards",
                    "KCP FEC requires positive data/parity shard counts whose sum does not exceed 255.",
                )
                add(
                    "settings.fec-parity-shards",
                    "KCP FEC requires positive data/parity shard counts whose sum does not exceed 255.",
                )

        send_mtu = settings.get("send-mtu")
        if type(send_mtu) is int:
            minimum_mtu = 126 if fec is True else 118
            if not minimum_mtu <= send_mtu <= 65535:
                add(
                    "settings.send-mtu",
                    f"KCP send-mtu must be an integer from {minimum_mtu} through 65535 for the effective FEC mode.",
                )

        recv_window = settings.get("kcp-recv-window", 8192)
        ack_batch = settings.get("kcp-ack-batch", 1)
        if (
            type(recv_window) is int
            and recv_window >= 1
            and type(ack_batch) is int
            and not 0 <= ack_batch <= recv_window
        ):
            add(
                "settings.kcp-ack-batch",
                "KCP kcp-ack-batch must be between 0 and the effective kcp-recv-window.",
            )

        send_window = settings.get("kcp-send-window", 8192)
        initial_cwnd = settings.get("kcp-initial-cwnd")
        if initial_cwnd is None and type(send_window) is int and send_window >= 1:
            initial_cwnd = max(1, send_window // 2)
        if (
            type(send_window) is int
            and send_window >= 1
            and type(initial_cwnd) is int
            and not 1 <= initial_cwnd <= send_window
        ):
            add(
                "settings.kcp-initial-cwnd",
                "KCP kcp-initial-cwnd must be between 1 and the effective kcp-send-window.",
            )
            if initial_cwnd > send_window:
                add(
                    "settings.kcp-send-window",
                    "KCP send window must be at least the configured initial congestion window.",
                )

        ping_interval = settings.get("ping-interval-ms", 10000)
        no_recv_timeout = settings.get("no-recv-timeout-ms", 30000)
        if (
            type(ping_interval) is int
            and ping_interval >= 1
            and type(no_recv_timeout) is int
            and no_recv_timeout <= ping_interval
        ):
            add(
                "settings.no-recv-timeout-ms",
                "KCP no-recv-timeout-ms must be greater than ping-interval-ms.",
            )

    if node_type in {"QuicClient", "QuicServer"}:
        protocol = settings.get("protocol", "h3")
        if isinstance(protocol, str):
            try:
                protocol_bytes = protocol.encode("ascii", errors="strict")
            except UnicodeEncodeError:
                protocol_bytes = b""
            if (
                not 1 <= len(protocol_bytes) <= 255
                or any(byte < 32 or byte > 126 for byte in protocol_bytes)
            ):
                add("settings.protocol", "QUIC protocol must be an exact printable ASCII ALPN identifier of 1..255 bytes.")

        if "carrier-mode" in settings:
            add("settings.carrier-mode", "QUIC carrier-mode was removed; use UdpOverTcpClient/UdpOverTcpServer for a TCP carrier.")

        max_bytes = settings.get("max-buffered-bytes", 2097152)
        max_buffers = settings.get("max-buffered-buffers", 1024)
        if (
            type(max_bytes) is int
            and type(max_buffers) is int
            and (max_buffers + 1) * 24 > max_bytes
        ):
            add(
                "settings.max-buffered-buffers",
                "QUIC event descriptor storage ((max-buffered-buffers + 1) * 24 bytes) must fit max-buffered-bytes.",
            )

        receive_window = settings.get("receive-window-bytes", 1048576)
        if (
            type(receive_window) is int
            and type(max_bytes) is int
            and receive_window > max_bytes
        ):
            add(
                "settings.receive-window-bytes",
                "QUIC receive-window-bytes must not exceed max-buffered-bytes.",
            )

        if node_type == "QuicClient":
            sni = settings.get("sni")
            valid_sni = isinstance(sni, str)
            if valid_sni:
                try:
                    sni_bytes = sni.encode("ascii", errors="strict")
                except UnicodeEncodeError:
                    sni_bytes = b""
                if not 1 <= len(sni_bytes) <= 253:
                    valid_sni = False
                else:
                    labels = sni.split(".")
                    valid_sni = all(
                        1 <= len(label) <= 63
                        and label[0] != "-"
                        and label[-1] != "-"
                        and all(
                            ("a" <= char <= "z")
                            or ("A" <= char <= "Z")
                            or ("0" <= char <= "9")
                            or char == "-"
                            for char in label
                        )
                        for label in labels
                    )
            if not valid_sni:
                add(
                    "settings.sni",
                    "QuicClient sni must be an ASCII DNS/A-label hostname of 1..253 bytes with valid DNS labels.",
                )

    if node_type in {"RealityClient", "RealityServer"}:
        # Reality derives the same root key independently on both peers. Keep
        # diagnostics value-free because password and salt are credentials.
        for key in ("password", "salt"):
            if key not in settings:
                continue
            value = settings.get(key)
            if not isinstance(value, str) or "\x00" in value:
                add(f"settings.{key}", f"Reality {key} must be a non-empty UTF-8 string without NUL.")
                continue
            try:
                encoded = value.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                add(f"settings.{key}", f"Reality {key} must be valid UTF-8.")
                continue
            if not 1 <= len(encoded) <= 32:
                add(f"settings.{key}", f"Reality {key} must contain 1..32 UTF-8 bytes.")

        algorithm_key = "algorithm" if "algorithm" in settings else "method"
        algorithm = settings.get(algorithm_key, "chacha20-poly1305")
        if not isinstance(algorithm, str):
            add(f"settings.{algorithm_key}", "Reality algorithm must be a supported string.")
        else:
            normalized = algorithm.casefold()
            aliases = {
                "chacha20poly1305": "chacha20-poly1305",
                "chacha20-poly1305": "chacha20-poly1305",
                "aes256gcm": "aes-256-gcm",
                "aes-256-gcm": "aes-256-gcm",
                "aes-gcm": "aes-256-gcm",
            }
            if normalized not in aliases:
                add(f"settings.{algorithm_key}", "Reality algorithm must be chacha20-poly1305 or aes-gcm.")
        iterations = settings.get("kdf-iterations", 12000)
        if type(iterations) is not int or not 1 <= iterations <= 1000000:
            add("settings.kdf-iterations", "Reality kdf-iterations must be an integer from 1 through 1000000.")

        if node_type == "RealityClient":
            sni = settings.get("sni")
            if not isinstance(sni, str) or "\x00" in sni:
                add("settings.sni", "RealityClient sni must be a non-empty string without NUL.")
            else:
                try:
                    sni_bytes = sni.encode("utf-8", errors="strict")
                except UnicodeEncodeError:
                    sni_bytes = b""
                if not 1 <= len(sni_bytes) <= 255:
                    add("settings.sni", "RealityClient sni must contain 1..255 UTF-8 bytes.")
        else:
            destination = settings.get("destination")
            if not isinstance(destination, str) or not destination:
                add("settings.destination", "RealityServer destination must name a visitor-target node.")
            sniffing_key = "sniffing-attempts" if "sniffing-attempts" in settings else "sniffing-counter"
            sniffing = settings.get(sniffing_key, 8)
            if type(sniffing) is not int or not 1 <= sniffing <= 1024:
                add(f"settings.{sniffing_key}", "RealityServer sniffing attempts must be an integer from 1 through 1024.")
            nonce_policy = settings.get("tls12-gcm-server-nonce-policy", "auto")
            if not isinstance(nonce_policy, str) or nonce_policy.casefold() not in {"auto", "sequence", "counter", "random"}:
                add(
                    "settings.tls12-gcm-server-nonce-policy",
                    "RealityServer TLS 1.2 GCM nonce policy must be auto, sequence, counter or random.",
                )

    if node_type == "VmessClient":
        credential_aliases = [key for key in ("uuid", "id", "user-id") if key in settings]
        if len(credential_aliases) != 1:
            add("settings.uuid", "Configure exactly one of uuid, id, or user-id.")
            for alias in credential_aliases:
                add(f"settings.{alias}", "Credential aliases are mutually exclusive.")
        elif _normalize_vmess_identity(settings.get(credential_aliases[0])) is None:
            add(
                f"settings.{credential_aliases[0]}",
                "VMess identity must be a strict UUID or an exact UTF-8 short ID of 1..30 bytes.",
            )

        address_aliases = [key for key in ("target-address", "address", "target") if key in settings]
        if len(address_aliases) != 1:
            add("settings.target-address", "Configure exactly one target-address, address, or target alias.")
            for alias in address_aliases:
                add(f"settings.{alias}", "Target address aliases are mutually exclusive.")
        elif isinstance(settings.get(address_aliases[0]), str):
            address = settings[address_aliases[0]]
            try:
                address_bytes = address.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                address_bytes = b""
            if not 1 <= len(address_bytes) <= 255 or b"\x00" in address_bytes:
                add(
                    f"settings.{address_aliases[0]}",
                    "VMess target address must contain 1..255 valid UTF-8 bytes and no NUL.",
                )

        protocol_aliases = [key for key in ("protocol", "proto") if key in settings]
        if len(protocol_aliases) > 1:
            add("settings.protocol", "Use only one of protocol or proto.")
            add("settings.proto", "Use only one of protocol or proto.")
        protocol = settings.get(protocol_aliases[0], "tcp") if protocol_aliases else "tcp"
        if isinstance(protocol, str):
            protocol = protocol.casefold()
            if protocol not in {
                "tcp", "connect", "udp", "udp-associate",
                "dest_context->protocol", "line->dest_ctx->protocol",
            }:
                add(
                    f"settings.{protocol_aliases[0] if protocol_aliases else 'protocol'}",
                    "VMess protocol must be tcp/connect, udp/udp-associate or a destination-context protocol token.",
                )

        schema_for_node = get_node_schema(node_type) or {}
        allowed_vm_settings = set(schema_for_node.get("properties", {}).get("settings", {}).get("properties", {}))
        for unknown_key in sorted(set(settings) - allowed_vm_settings):
            add(f"settings.{unknown_key}", "Unsupported VMessClient setting.")

        security = settings.get("security", "aes-128-gcm")
        if isinstance(security, str):
            security = security.casefold()
            if security not in {"aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"}:
                add("settings.security", "VMess security must be aes-128-gcm, chacha20-poly1305, auto, none or zero.")
            if security == "zero":
                if any(settings.get(key) is True for key in ("chunk-masking", "global-padding", "authenticated-length")):
                    add("settings.security", "VMess zero security requires chunk-masking, global-padding and authenticated-length to be false or omitted.")
                if protocol in {"udp", "udp-associate"}:
                    add("settings.security", "VMess zero security is unframed and supports TCP only.")
        if settings.get("authenticated-length") is True and security in {"none", "zero"}:
            add("settings.authenticated-length", "VMess authenticated-length is only supported by encrypted body-security modes.")

        if settings.get("packet-encoding") == "packetaddr" and protocol in {"tcp", "connect"}:
            add("settings.packet-encoding", "VMess packetaddr is not valid with a fixed TCP protocol.")

        dns = settings.get("dns-behaviour")
        if (
            isinstance(dns, dict)
            and dns.get("resolve") is True
            and dns.get("mode", "native") == "chain"
            and dns.get("dns-next") == config.get("name")
        ):
            add("settings.dns-behaviour.dns-next", "dns-next must name a separate DNS branch, not this VmessClient node.")

    if node_type == "VmessServer":
        auth_client = settings.get("auth-client-node-name")
        local_keys = ("uuid", "id", "user-id", "uuids", "users", "clients")
        local_present = [key for key in local_keys if key in settings]
        if auth_client:
            if local_present:
                add("settings.authentication", "Choose AuthenticationClient or local credentials, not both.")
                add("settings.auth-client-node-name", "Managed authentication cannot be mixed with local credentials.")
                for key in local_present:
                    add(f"settings.{key}", "Local credentials cannot be mixed with managed authentication.")
        elif not local_present:
            add("settings.authentication", "Configure auth-client-node-name or at least one local UUID credential source.")

        top_aliases = [key for key in ("uuid", "id", "user-id") if key in settings]
        if len(top_aliases) > 1:
            add("settings.uuid", "Use only one top-level uuid, id, or user-id alias.")
            for alias in top_aliases:
                add(f"settings.{alias}", "Top-level VMess identity aliases are mutually exclusive.")
        if "users" in settings and "clients" in settings:
            add("settings.users", "Use either users or clients, not both.")
            add("settings.clients", "Use either users or clients, not both.")
        fallback_aliases = [key for key in ("fallback-node-name", "fallback-node", "fallback") if key in settings]
        if len(fallback_aliases) > 1:
            for alias in fallback_aliases:
                add(f"settings.{alias}", "Configure only one VMess fallback node alias.")

        normalized_ids: set[str] = set()
        local_entries: list[tuple[str, Any]] = [
            (f"settings.{alias}", settings.get(alias)) for alias in top_aliases
        ]
        for key in ("uuids", "users", "clients"):
            entries = settings.get(key)
            if isinstance(entries, list):
                local_entries.extend(
                    (f"settings.{key}[{index}]", item)
                    for index, item in enumerate(entries)
                )

        if not auth_client:
            for path, entry in local_entries:
                identity_value: Any = entry
                if isinstance(entry, dict):
                    aliases = [key for key in ("uuid", "id", "user-id") if key in entry]
                    if len(aliases) != 1:
                        add(path, "Each VMess user object must contain exactly one of uuid, id, or user-id.")
                        continue
                    identity_value = entry[aliases[0]]
                elif not isinstance(entry, str):
                    add(path, "Each VMess local identity must be a UUID/short-ID string or a user object.")
                    continue

                normalized = _normalize_vmess_identity(identity_value)
                if normalized is None:
                    add(path, "VMess local identity must be a strict UUID or an exact UTF-8 short ID of 1..30 bytes.")
                    continue
                if normalized in normalized_ids:
                    add(path, "Duplicate normalized VMess identity in local authentication entries.")
                normalized_ids.add(normalized)

        connect = settings.get("connect", True)
        udp = settings.get("udp", True)
        if connect is False and udp is False:
            add("settings.connect", "At least one of connect or udp must be enabled.")

        allowed = settings.get("allowed-security")
        if connect is False and isinstance(allowed, list):
            udp_modes = {"aes-128-gcm", "chacha20-poly1305", "none"}
            if not any(item in udp_modes for item in allowed):
                add(
                    "settings.allowed-security",
                    "UDP-only VmessServer cannot allow only raw zero because zero cannot preserve UDP datagram boundaries.",
                )

    if node_type in {"VlessClient", "TrojanClient"}:
        address_aliases = [key for key in ("target-address", "address", "target") if key in settings]
        if len(address_aliases) != 1:
            add("settings.target-address", "Configure exactly one target address alias.")
        if node_type == "VlessClient":
            uuid_aliases = [key for key in ("uuid", "id", "user-id") if key in settings]
            if len(uuid_aliases) != 1:
                add("settings.uuid", "Configure exactly one of uuid, id, or user-id.")
        if node_type == "TrojanClient":
            password_aliases = [key for key in ("password", "pass", "sha224", "password-sha224", "password_sha224") if key in settings]
            if len(password_aliases) != 1:
                add("settings.password", "Configure exactly one raw password alias or one SHA224 alias.")
            if password_aliases:
                alias = password_aliases[0]
                value = settings.get(alias)
                if isinstance(value, str) and alias in {"password", "pass"} and not value.strip():
                    add(f"settings.{alias}", "Trojan password must not be empty.")
        if "protocol" in settings and "proto" in settings:
            add("settings.protocol", "Use only one of protocol or its compatibility alias proto.")

    if node_type in {"Socks5Client", "VlessClient", "TrojanClient", "VmessClient"}:
        dns = settings.get("dns-behaviour")
        if isinstance(dns, dict) and dns.get("resolve") is True:
            mode = dns.get("mode", "native")
            if mode == "native" and ("servers" in dns or "dns-next" in dns):
                add("settings.dns-behaviour", "Native mode uses core DNS and rejects servers and dns-next.")
            if mode == "direct":
                if "servers" not in dns:
                    add("settings.dns-behaviour.servers", "Direct mode requires one or more DNS server endpoints.")
                if "dns-next" in dns:
                    add("settings.dns-behaviour.dns-next", "dns-next is only valid for chain mode.")
            if mode == "chain" and "servers" not in dns:
                add("settings.dns-behaviour.servers", "Chain mode requires DNS server endpoints.")
            servers = dns.get("servers")
            if isinstance(servers, list):
                for index, endpoint in enumerate(servers):
                    path = f"settings.dns-behaviour.servers[{index}]"
                    if not isinstance(endpoint, str) or not endpoint.strip():
                        add(path, "DNS endpoint must be a non-empty string.")
                        continue
                    host = endpoint
                    port_text = None
                    if endpoint.startswith("["):
                        closing = endpoint.find("]")
                        if closing < 0:
                            host = ""
                        else:
                            host = endpoint[1:closing]
                            suffix = endpoint[closing + 1 :]
                            if suffix:
                                if not suffix.startswith(":"):
                                    host = ""
                                else:
                                    port_text = suffix[1:]
                    elif endpoint.count(":") == 1:
                        host, port_text = endpoint.rsplit(":", 1)
                    try:
                        ipaddress.ip_address(host)
                    except ValueError:
                        add(path, "Use a numeric IPv4, IPv4:port, or [IPv6]:port endpoint.")
                    if port_text is not None and (not port_text.isdigit() or not 1 <= int(port_text) <= 65535):
                        add(path, "DNS endpoint port must be between 1 and 65535.")

    if node_type in {"Socks5Server", "VlessServer", "TrojanServer"}:
        if node_type == "Socks5Server":
            auth_client = settings.get("auth-client-node-name")
            no_auth = settings.get("no-auth") is True
            if bool(auth_client) == no_auth:
                add("settings.authentication", "Choose authenticated mode with auth-client-node-name or set no-auth=true, but not both.")
            connect = settings.get("connect", True)
            udp = settings.get("udp", False)
            if udp and not (settings.get("ipv4") or settings.get("udp-ipv4")):
                add("settings.ipv4", "UDP ASSOCIATE requires ipv4 or udp-ipv4 as the reachable BND.ADDR returned to clients.")
        else:
            auth_key = "auth-client-node-name"
            auth_local_keys = (
                ("uuid", "id", "uuids", "users", "clients")
                if node_type == "VlessServer"
                else ("password", "pass", "passwords", "users", "clients")
            )
            auth_sources = [key for key in auth_local_keys if key in settings]
            auth_client = settings.get(auth_key)
            if bool(auth_client) == bool(auth_sources):
                add("settings.authentication", "Choose exactly one authentication mode: auth-client-node-name or local credentials.")
            if len(auth_sources) > 1:
                add("settings.authentication", "Configure only one local authentication source.")
            connect = settings.get("connect", True)
            udp = settings.get("udp", True)
        if connect is False and udp is False:
            add("settings.connect", "At least one of connect or udp must be enabled.")

    if node_type == "VlessServer":
        local_ids: list[str] = []
        for key in ("uuid", "id"):
            value = settings.get(key)
            if isinstance(value, str):
                local_ids.append(value.replace("-", "").casefold())
        for key in ("uuids", "users", "clients"):
            entries = settings.get(key)
            if not isinstance(entries, list):
                continue
            for index, item in enumerate(entries):
                value = item if isinstance(item, str) else next(
                    (item.get(candidate) for candidate in ("uuid", "id", "user-id") if isinstance(item, dict) and candidate in item),
                    None,
                )
                if not isinstance(value, str):
                    add(f"settings.{key}[{index}]", "Each local VLESS user must provide one UUID, id, or user-id.")
                    continue
                canonical = value.replace("-", "").casefold()
                if canonical in local_ids:
                    add(f"settings.{key}[{index}]", "Duplicate VLESS UUID in local authentication entries.")
                local_ids.append(canonical)

    if node_type == "TrojanServer":
        local_passwords: list[str] = []
        for key in ("password", "pass"):
            value = settings.get(key)
            if isinstance(value, str):
                local_passwords.append(value)
        entries = settings.get("passwords")
        if isinstance(entries, list):
            local_passwords.extend(value for value in entries if isinstance(value, str))
        local_users = settings.get("users", settings.get("clients"))
        if isinstance(local_users, list):
            for index, user in enumerate(local_users):
                if isinstance(user, str):
                    if not user:
                        add(f"settings.users[{index}]", "Trojan user password must not be empty.")
                    else:
                        local_passwords.append(user)
                elif isinstance(user, dict):
                    values = [user.get(key) for key in ("password", "pass") if key in user]
                    if len(values) != 1 or not isinstance(values[0], str) or not values[0]:
                        add(f"settings.users[{index}]", "Each user object must provide one non-empty password or pass value.")
                    else:
                        local_passwords.append(values[0])
        if len(local_passwords) != len(set(local_passwords)):
            add("settings.passwords", "Duplicate local Trojan passwords are not allowed.")
        if "sweep-interval-ms" in settings and not settings.get("auth-client-node-name"):
            add("settings.sweep-interval-ms", "This setting is only forwarded to UserController in database authentication mode.")

    if node_type in {"HttpClient", "HttpServer"}:
        http_mode = settings.get("http1-mode", "single")
        legacy_split = settings.get("http1-split") is True
        split_mode = http_mode == "split" or legacy_split
        http_version = settings.get("http-version", 2 if node_type == "HttpClient" else "both")
        version_1 = http_version in (1, 1.1, "1", "1.1", "http1", "http1.1")
        if split_mode and not version_1:
            add("settings.http-version", "HTTP/1.1 split mode requires http-version=1.")
        if split_mode and settings.get("websocket") is True:
            add("settings.websocket", "HTTP/1.1 split mode cannot be combined with WebSocket.")
        if node_type == "HttpClient" and isinstance(settings.get("split"), dict):
            split = settings["split"]
            if isinstance(split.get("upload"), dict) and any(
                key in split for key in ("upload-method", "upload-path", "upload-headers")
            ):
                add("settings.split.upload", "Use either direct upload fields or the nested upload object, not both.")
            if isinstance(split.get("download"), dict) and any(
                key in split for key in ("download-method", "download-path", "download-headers")
            ):
                add("settings.split.download", "Use either direct download fields or the nested download object, not both.")

    if node_type == "TlsClient":
        sni = settings.get("sni")
        if isinstance(sni, str) and not 1 <= len(sni.encode("utf-8")) <= 255:
            add("settings.sni", "SNI must contain between 1 and 255 UTF-8 bytes.")
        alpns = settings.get("alpns")
        if isinstance(alpns, list):
            total = 2
            seen: set[str] = set()
            for index, value in enumerate(alpns):
                if not isinstance(value, str):
                    continue
                encoded_length = len(value.encode("utf-8"))
                if not 1 <= encoded_length <= 255:
                    add(f"settings.alpns[{index}]", "Each ALPN name must contain between 1 and 255 UTF-8 bytes.")
                if value in seen:
                    add(f"settings.alpns[{index}]", "Duplicate ALPN names are not allowed.")
                seen.add(value)
                total += encoded_length + 1
            if total > 65533:
                add("settings.alpns", "The encoded ALPN list must not exceed 65,533 bytes.")
        ech = settings.get("ech-config-list")
        if isinstance(ech, str):
            try:
                base64.b64decode(ech, validate=True)
            except (ValueError, base64.binascii.Error):
                add("settings.ech-config-list", "ECHConfigList must be valid standard Base64.")
        fragment = settings.get("fragment")
        if isinstance(fragment, dict):
            cuts = fragment.get("cuts")
            if isinstance(cuts, list):
                offsets = [
                    cut[0]
                    for cut in cuts
                    if isinstance(cut, list) and len(cut) == 3 and type(cut[0]) is int
                ]
                if offsets != sorted(offsets) or len(offsets) != len(set(offsets)):
                    add("settings.fragment.cuts", "Cut offsets must be strictly increasing.")
        shaping = settings.get("tls13-record-shaping")
        if isinstance(shaping, dict):
            _validate_tls_record_shaping(shaping, "settings.tls13-record-shaping", add)

    if node_type == "TlsServer":
        sni = settings.get("sni")
        if isinstance(sni, str) and not 1 <= len(sni.encode("utf-8")) <= 255:
            add("settings.sni", "SNI must contain between 1 and 255 UTF-8 bytes.")
        select_alpns = settings.get("select-alpns")
        legacy_alpns = settings.get("alpns")
        def alpn_values(value: Any) -> list[str]:
            if not isinstance(value, list):
                return []
            return [
                item if isinstance(item, str) else item.get("value")
                for item in value
                if isinstance(item, str) or (isinstance(item, dict) and isinstance(item.get("value"), str))
            ]
        preferred = alpn_values(select_alpns)
        legacy = alpn_values(legacy_alpns)
        if preferred and legacy:
            add("settings.select-alpns", "Do not configure non-empty select-alpns and legacy alpns together.")
            add("settings.alpns", "Do not configure non-empty select-alpns and legacy alpns together.")
        for path, values in (("settings.select-alpns", preferred), ("settings.alpns", legacy)):
            if len(values) != len(set(values)):
                add(path, "Duplicate ALPN values are not allowed.")
            for index, value in enumerate(values):
                if not 1 <= len(value.encode("utf-8")) <= 255:
                    add(f"{path}[{index}]", "Each ALPN value must contain between 1 and 255 UTF-8 bytes.")
        versions = {
            "TLSv1": (1, 0), "TLS1.0": (1, 0), "1.0": (1, 0),
            "TLSv1.1": (1, 1), "TLS1.1": (1, 1), "1.1": (1, 1),
            "TLSv1.2": (1, 2), "TLS1.2": (1, 2), "1.2": (1, 2),
            "TLSv1.3": (1, 3), "TLS1.3": (1, 3), "1.3": (1, 3),
        }
        minimum = versions.get(settings.get("min-version", "TLSv1.2"))
        maximum = versions.get(settings.get("max-version", "TLSv1.3"))
        if minimum and maximum and minimum > maximum:
            add("settings.min-version", "min-version must not be greater than max-version.")
            add("settings.max-version", "max-version must not be lower than min-version.")
        shaping = settings.get("tls13-record-shaping")
        if isinstance(shaping, dict):
            _validate_tls_record_shaping(shaping, "settings.tls13-record-shaping", add)

    if node_type in {"EncryptionClient", "EncryptionServer"}:
        password = settings.get("password")
        iterations = settings.get("kdf-iterations", 12000)
        packet_mode = settings.get("packet-mode", False)
        salt = settings.get("salt", "waterwall-encryption")
        algorithm = settings.get("algorithm", settings.get("method"))
        if isinstance(salt, str) and len(salt.encode("utf-8")) > 32:
            add("settings.salt", "Salt must be at most 32 UTF-8 bytes.")
        if packet_mode is True:
            if isinstance(algorithm, str) and algorithm.casefold() != "xchacha20-poly1305":
                add(
                    "settings.algorithm",
                    "Packet mode accepts only xchacha20-poly1305.",
                )
            if "max-frame-size" in settings:
                add(
                    "settings.max-frame-size",
                    "max-frame-size is a stream-mode setting and must be omitted in packet mode.",
                )
        elif isinstance(algorithm, str) and algorithm.casefold() == "xchacha20-poly1305":
            add(
                "settings.algorithm",
                "xchacha20-poly1305 is reserved for packet mode.",
            )
        if (
            isinstance(password, str)
            and packet_mode is False
            and type(iterations) is int
            and iterations > 1
            and len(password.encode("utf-8")) > 32
        ):
            add("settings.password", "On normal lines with more than one KDF iteration, password must be at most 32 UTF-8 bytes.")

    if node_type in {"MuxClient", "MuxServer"}:
        pause = settings.get("parent-write-buffer-pause-threshold", 134217728)
        resume = settings.get("parent-write-buffer-resume-threshold", 4194304)
        limit = settings.get("parent-write-buffer-limit", 536870912)
        if all(type(value) is int for value in (pause, resume, limit)) and not (0 <= resume < pause < limit):
            add(
                "settings.parent-write-buffer-*",
                "Effective values must satisfy 0 <= resume threshold < pause threshold < hard limit.",
            )
    if node_type == "MuxServer":
        initial = settings.get("initial-child-idle-timeout-ms", 10000)
        active = settings.get("active-child-idle-timeout-ms", 300000)
        if type(initial) is int and type(active) is int and active < initial:
            add("settings.active-child-idle-timeout-ms", "Active idle timeout must be at least the initial idle timeout.")
        high = settings.get("memory-high-watermark-percent", 85)
        low = settings.get("memory-low-watermark-percent", 80)
        if type(high) is int and type(low) is int and low >= high:
            add("settings.memory-high-watermark-percent", "Memory high watermark must be greater than the low watermark.")
            add("settings.memory-low-watermark-percent", "Memory low watermark must be lower than the high watermark.")
        max_children = settings.get("max-children", 10000)
        max_live = settings.get("max-live-children", 0)
        if type(max_children) is int and type(max_live) is int and max_live != 0 and max_children > max_live:
            add("settings.max-children", "max-children cannot exceed a non-zero max-live-children limit.")


    if node_type == "MuxClient":
        mode = settings.get("mode")
        required_by_mode = {
            "timer": "connection-duration-ms",
            "counter": "connection-capacity",
            "fixed-connections-count": "per-worker-connections-count",
        }
        required_setting = required_by_mode.get(mode) if isinstance(mode, str) else None
        if required_setting and required_setting not in settings:
            add("settings.mode", f"Mux mode '{mode}' requires {required_setting}.")

    if node_type == "HeaderClient":
        data_mode = settings.get("data")
        if (
            isinstance(data_mode, str)
            and data_mode.casefold() == "proxy-protocol-v2"
            and not settings.get("frontend-ipv4")
        ):
            add("settings.data", "Proxy Protocol v2 requires frontend-ipv4 metadata.")

    if node_type == "BlackHole" and "next" in config:
        add("next", "BlackHole is a terminal node and must not define next.")

    # Semantics for schemas added after the initial protocol families.
    if node_type in {"WireGuardClient", "WireGuardServer"}:
        privatekey = settings.get("privatekey")
        if isinstance(privatekey, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", privatekey):
            errors.append(_issue(["settings", "privatekey"], "WireGuard private key must be canonical Base64 of 32 bytes (44 chars ending in =)"))
        peers = settings.get("peers")
        if isinstance(peers, list):
            for idx, peer in enumerate(peers):
                if isinstance(peer, dict):
                    pk = peer.get("publickey")
                    if isinstance(pk, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pk):
                        errors.append(_issue(["settings", "peers", idx, "publickey"], "WireGuard public key must be canonical Base64 of 32 bytes (44 chars ending in =)"))
                    psk = peer.get("presharedkey")
                    if isinstance(psk, str) and not re.fullmatch(r"[A-Za-z0-9+/]{43}=", psk):
                        errors.append(_issue(["settings", "peers", idx, "presharedkey"], "WireGuard preshared key must be canonical Base64 of 32 bytes (44 chars ending in =)"))

    if node_type == "WireGuardClient" and isinstance(peers, list) and len(peers) != 1:
        errors.append(_issue(["settings", "peers"], "WireGuardClient peers array must contain exactly one peer"))

    if node_type == "WireGuardServer":
        mode = settings.get("mode")
        if mode == "packet" and not isinstance(peers, list):
            errors.append(_issue(["settings", "peers"], "WireGuardServer packet mode requires non-empty peers array"))
        if mode == "connection" and isinstance(peers, list) and len(peers) > 0:
            errors.append(_issue(["settings", "peers"], "WireGuardServer connection mode must not contain peers"))
        if mode == "connection" and not settings.get("auth-client-node-name"):
            errors.append(_issue(["settings", "auth-client-node-name"], "WireGuardServer connection mode requires auth-client-node-name"))

    if node_type == "TunDevice":
        device_ip = settings.get("device-ip")
        if isinstance(device_ip, str) and not re.fullmatch(r"([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}", device_ip):
            errors.append(_issue(["settings", "device-ip"], "device-ip must be a valid IPv4 CIDR string (e.g., 10.10.0.1/24)"))
        dns = settings.get("dns")
        if isinstance(dns, list):
            for idx, entry in enumerate(dns):
                if not isinstance(entry, str) or not re.fullmatch(r"([0-9]{1,3}\.){3}[0-9]{1,3}", entry):
                    errors.append(_issue(["settings", "dns", idx], "DNS entry must be a valid IPv4 address"))

    if node_type == "RawSocket":
        capture_ips = settings.get("capture-ips") or settings.get("capture-ip") or settings.get("listen-ips")
        if capture_ips is not None:
            cfm = settings.get("capture-filter-mode")
            if cfm != "source-ip":
                errors.append(_issue(["settings", "capture-filter-mode"], "capture-filter-mode must be 'source-ip' when capture ranges are configured; 'dest-ip' is not implemented"))

    if node_type == "Router":
        rules = settings.get("rules")
        if isinstance(rules, list) and len(rules) == 0:
            add("settings.rules", "Router with an empty rules array is invalid.")
        for idx, rule in enumerate(rules) if isinstance(rules, list) else []:
            if not isinstance(rule, dict):
                continue
            if "target" not in rule:
                errors.append(_issue(["settings", "rules", idx], "Every rule must contain a 'target' (name of existing node, not the Router itself)"))
            condition_keys = set(rule.keys()) - {"target"}
            if not condition_keys:
                errors.append(_issue(["settings", "rules", idx], "Every rule must contain at least one condition (conditions AND, rules first-match-wins)"))
            for cond in condition_keys:
                vals = rule[cond]
                if cond in ("source-ips", "destination-ip") and isinstance(vals, list):
                    for v in vals:
                        if (
                            isinstance(v, str)
                            and v.startswith(("geoip:", "!geoip:"))
                            and not settings.get("geoip-db-path")
                        ):
                            errors.append(_issue(["settings", "rules", idx, cond], "geoip token requires geoip-db-path in settings"))
                if cond == "destination-domain" and isinstance(vals, list):
                    for v in vals:
                        if isinstance(v, str) and v.startswith("geosite:") and not settings.get("geosite-db-path"):
                            errors.append(_issue(["settings", "rules", idx, cond], "geosite token requires geosite-db-path in settings"))
                if cond == "protocol":
                    vals = rule[cond] if isinstance(rule[cond], list) else [rule[cond]]
                    for v in vals:
                        if v not in ("http1", "tls", "bittorrent"):
                            errors.append(_issue(["settings", "rules", idx, cond], f"protocol value '{v}' invalid; must be http1, tls, or bittorrent"))
                if cond == "attributes":
                    vals = rule[cond] if isinstance(rule[cond], list) else [rule[cond]]
                    for v in vals:
                        if v != "http_upgrade_present":
                            errors.append(_issue(["settings", "rules", idx, cond], f"attributes value '{v}' invalid; only http_upgrade_present is supported"))
                if (
                    cond == "line-mark"
                    and isinstance(rule[cond], str)
                    and not re.fullmatch(r"[0-9a-fA-F]{32}", rule[cond])
                ):
                    errors.append(_issue(["settings", "rules", idx, cond], "line-mark must be exactly 32 hex digits"))

    if node_type == "SniffRouter":
        routes = settings.get("routes")
        if isinstance(routes, list):
            for idx, route in enumerate(routes):
                if not isinstance(route, dict):
                    continue
                if "next" not in route and "target" not in route:
                    errors.append(_issue(["settings", "routes", idx], "Every route must contain 'next' (or 'target')"))
                det = route.get("detection")
                if (det == "reverse" or (isinstance(det, list) and "reverse" in det)) and not settings.get("reverse-secret"):
                    errors.append(_issue(["settings", "routes", idx], "reverse detection requires reverse-secret in settings"))
        if isinstance(routes, list):
            for idx, route in enumerate(routes):
                if not isinstance(route, dict):
                    continue
                has_domain = "domains" in route or "domain" in route
                det = route.get("detection")
                is_reverse_only = det == "reverse" or (isinstance(det, list) and det == ["reverse"])
                if not has_domain and not is_reverse_only:
                    errors.append(_issue(["settings", "routes", idx], "Route must have domain pattern(s) or detection: reverse"))

    if node_type == "SoftIpLimiter":
        identifier = settings.get("identifier")
        if identifier is not None and identifier not in {"vless", "trojan"}:
            errors.append(_issue(["settings", "identifier"], "identifier must be 'vless' or 'trojan'"))
        limit = settings.get("simultaneous-user-limit")
        if isinstance(limit, int) and not (1 <= limit <= 6):
            errors.append(_issue(["settings", "simultaneous-user-limit"], "simultaneous-user-limit must be 1-6"))
        tolerance = settings.get("tolerance-ms")
        if isinstance(tolerance, int) and tolerance < 1:
            errors.append(_issue(["settings", "tolerance-ms"], "tolerance-ms must be >= 1"))

    if node_type == "HttpProxyClient":
        if settings.get("mode") == "http":
            bm = settings.get("body-mode")
            if bm == "fixed" and "content-length" not in settings:
                errors.append(_issue(["settings", "content-length"], "content-length required for body-mode: fixed"))
            if bm == "none" and "content-length" in settings:
                errors.append(_issue(["settings", "content-length"], "content-length invalid with body-mode: none"))
            if settings.get("method") == "HEAD" and bm != "none":
                errors.append(_issue(["settings", "body-mode"], "HEAD requires body-mode: none"))
        if "username" in settings and "password" not in settings:
            errors.append(_issue(["settings", "password"], "password must be supplied with username"))
        if "password" in settings and "username" not in settings:
            errors.append(_issue(["settings", "username"], "username must be supplied with password"))

    if node_type == "HttpProxyServer":
        auth_modes = sum([
            settings.get("no-auth") is True,
            isinstance(settings.get("users"), list) and len(settings.get("users", [])) > 0,
            bool(settings.get("auth-client-node-name"))
        ])
        if auth_modes != 1:
            errors.append(_issue(["settings"], "Choose EXACTLY ONE authentication mode: no-auth:true, local users, or auth-client-node-name"))


    return errors


def validate_node_config(node_type: str, config: dict[str, Any]) -> dict[str, Any]:
    schema = get_node_schema(node_type)
    if schema is None:
        raise KeyError(node_type)

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = [
        _issue(list(error.absolute_path), error.message)
        for error in validator.iter_errors(config)
    ]
    errors.extend(_semantic_checks(node_type, config))

    allowed_root = set(schema.get("properties", {}))
    warnings: list[dict[str, str]] = []
    for key in sorted(set(config) - allowed_root):
        warnings.append(
            _issue([key], "Unknown top-level key is preserved; confirm support in the installed WaterWall build.")
        )
    settings_schema = schema.get("properties", {}).get("settings", {})
    allowed_settings = set(settings_schema.get("properties", {}))
    node_settings = config.get("settings")
    if isinstance(node_settings, dict):
        for key in sorted(set(node_settings) - allowed_settings):
            warnings.append(
                _issue(["settings", key], "Unknown setting is preserved for Expert JSON; confirm runtime support.")
            )

    errors.sort(key=lambda item: (item["path"], item["message"]))
    warnings.sort(key=lambda item: (item["path"], item["message"]))
    return {
        "valid": not errors,
        "node_type": node_type,
        "errors": errors,
        "warnings": warnings,
        "documentation_version": schema.get("x-waterwall", {}).get("documentation_version"),
        "schema_status": schema.get("x-waterwall", {}).get("schema_status"),
        "runtime_validation_required": True,
        "message": (
            "Reference schema checks passed. The installed WaterWall binary still needs a capability/runtime validation."
            if not errors
            else "The node configuration contains reference-schema or semantic validation errors."
        ),
    }
