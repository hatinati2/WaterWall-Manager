"""High-level, generic two-endpoint topology builder.

The builder converts a small tunnel blueprint into two ordinary WaterWall
configuration graphs, then delegates graph/pair validation and normalization
to the existing config compiler. It does not write files or contact hosts.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from waterwall_manager.config_compiler import compile_config_pair

SUPPORTED_TEMPLATES = {"tcp-forward", "tcp-encrypted"}
SUPPORTED_ENCRYPTION = {"chacha20-poly1305"}
HOST_MAX_LENGTH = 255


def _issue(path: str, message: str) -> dict[str, str]:
    return {"path": path, "message": message}


def _object(value: Any, path: str, errors: list[dict[str, str]]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(_issue(path, "An object is required."))
        return {}
    return value


def _address(
    data: dict[str, Any],
    field: str,
    path: str,
    errors: list[dict[str, str]],
) -> str:
    value = data.get(field)
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value.strip()) > HOST_MAX_LENGTH
        or any(character.isspace() or ord(character) < 32 for character in value)
        or "/" in value
    ):
        errors.append(
            _issue(
                f"{path}.{field}",
                "Use a non-empty TCP address or hostname (up to 255 characters, without spaces or URL paths).",
            )
        )
        return ""
    return value.strip()


def _connector_address(
    data: dict[str, Any],
    field: str,
    path: str,
    errors: list[dict[str, str]],
) -> str:
    """Validate a TcpConnector destination, not a local listener bind."""
    value = _address(data, field, path, errors)
    if not value:
        return value

    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        # Hostnames are valid TcpConnector destinations.
        return value

    is_unspecified = parsed.is_unspecified
    if parsed.version == 6 and parsed.ipv4_mapped is not None:
        is_unspecified = is_unspecified or parsed.ipv4_mapped.is_unspecified
    if is_unspecified:
        errors.append(
            _issue(
                f"{path}.{field}",
                "Use a concrete reachable IP address or hostname for TcpConnector. "
                "0.0.0.0 and :: are listener bind addresses, not connector destinations.",
            )
        )
    return value


def _port(
    data: dict[str, Any],
    field: str,
    path: str,
    errors: list[dict[str, str]],
) -> int:
    value = data.get(field)
    if type(value) is not int or not 1 <= value <= 65535:
        errors.append(_issue(f"{path}.{field}", "Port must be an integer from 1 to 65535."))
        return 1
    return value


def _encryption_settings(
    value: Any,
    errors: list[dict[str, str]],
) -> dict[str, Any]:
    settings = _object(value, "encryption", errors)
    iterations = settings.get("kdf_iterations", 12000)
    if type(iterations) is not int or not 1 <= iterations <= 1_000_000:
        errors.append(
            _issue("encryption.kdf_iterations", "KDF iterations must be an integer from 1 to 1000000.")
        )
        iterations = 12000

    password = settings.get("password")
    if not isinstance(password, str) or not password:
        errors.append(_issue("encryption.password", "A non-empty shared password is required."))
        password = ""
    elif iterations > 1 and len(password.encode("utf-8")) > 32:
        errors.append(
            _issue(
                "encryption.password",
                "The password must be at most 32 UTF-8 bytes when KDF iterations are greater than 1.",
            )
        )

    salt = settings.get("salt", "waterwall-encryption")
    if not isinstance(salt, str) or len(salt.encode("utf-8")) > 32:
        errors.append(_issue("encryption.salt", "Salt must be a string of at most 32 UTF-8 bytes."))
        salt = "waterwall-encryption"

    algorithm = settings.get("algorithm", "chacha20-poly1305")
    if not isinstance(algorithm, str) or algorithm not in SUPPORTED_ENCRYPTION:
        errors.append(
            _issue(
                "encryption.algorithm",
                "This blueprint currently supports only chacha20-poly1305; additional algorithms need runtime capability checks.",
            )
        )
        algorithm = "chacha20-poly1305"

    return {
        "password": password,
        "salt": salt,
        "kdf-iterations": iterations,
        "algorithm": algorithm,
        "packet-mode": False,
        "max-frame-size": 16356,
    }


def _config(name: str, nodes: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "name": name,
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": nodes,
    }


def build_topology(request: dict[str, Any]) -> dict[str, Any]:
    """Build and compile a TCP tunnel from user-level endpoint and service data.

    The client/server labels describe WaterWall protocol roles only. Endpoint IDs,
    labels and addresses are supplied by the user and carry no geographic meaning.
    """
    errors: list[dict[str, str]] = []
    template = request.get("template", "tcp-encrypted")
    if not isinstance(template, str) or template not in SUPPORTED_TEMPLATES:
        errors.append(
            _issue("template", "Choose either tcp-forward or tcp-encrypted.")
        )
        template = "tcp-encrypted"

    client_endpoint = request.get("client_endpoint")
    server_endpoint = request.get("server_endpoint")
    client = _object(request.get("client"), "client", errors)
    server = _object(request.get("server"), "server", errors)

    client_listen_address = _address(
        client, "listen_address", "client", errors
    )
    client_listen_port = _port(client, "listen_port", "client", errors)
    remote_address = _connector_address(client, "remote_address", "client", errors)
    remote_port = _port(client, "remote_port", "client", errors)

    server_listen_address = _address(
        server, "listen_address", "server", errors
    )
    server_listen_port = _port(server, "listen_port", "server", errors)
    destination_address = _connector_address(
        server, "destination_address", "server", errors
    )
    destination_port = _port(server, "destination_port", "server", errors)

    requested_remote_port = client.get("remote_port")
    requested_listener_port = server.get("listen_port")
    if (
        type(requested_remote_port) is int
        and 1 <= requested_remote_port <= 65535
        and type(requested_listener_port) is int
        and 1 <= requested_listener_port <= 65535
        and remote_port != server_listen_port
    ):
        errors.append(
            _issue(
                "client.remote_port",
                "Must match server.listen_port so the client TcpConnector reaches "
                "the server TcpListener.",
            )
        )

    encryption: dict[str, Any] | None = None
    if template == "tcp-encrypted":
        encryption = _encryption_settings(request.get("encryption"), errors)
    elif request.get("encryption") not in (None, {}):
        errors.append(
            _issue(
                "encryption",
                "Remove encryption settings when using the tcp-forward template.",
            )
        )

    if errors:
        return {
            "built": False,
            "compiled": False,
            "template": template,
            "topology": None,
            "artifacts": None,
            "errors": sorted(errors, key=lambda item: (item["path"], item["message"])),
            "warnings": [],
            "runtime_validation_required": True,
            "message": "Topology generation stopped. Correct the blueprint fields and try again.",
        }

    client_nodes: list[dict[str, Any]] = [
        {
            "name": "local-entry",
            "type": "TcpListener",
            "settings": {
                "address": client_listen_address,
                "port": client_listen_port,
                "nodelay": True,
            },
            "next": "remote-transport" if encryption is None else "encrypt-out",
        }
    ]
    server_nodes: list[dict[str, Any]] = [
        {
            "name": "remote-entry",
            "type": "TcpListener",
            "settings": {
                "address": server_listen_address,
                "port": server_listen_port,
                "nodelay": True,
            },
            "next": "local-service" if encryption is None else "decrypt-in",
        }
    ]
    pairs: list[dict[str, str]] = []

    if encryption is not None:
        client_nodes.append(
            {
                "name": "encrypt-out",
                "type": "EncryptionClient",
                "settings": encryption,
                "next": "remote-transport",
            }
        )
        server_nodes.append(
            {
                "name": "decrypt-in",
                "type": "EncryptionServer",
                "settings": dict(encryption),
                "next": "local-service",
            }
        )
        pairs.append(
            {"client_node": "encrypt-out", "server_node": "decrypt-in"}
        )

    client_nodes.append(
        {
            "name": "remote-transport",
            "type": "TcpConnector",
            "settings": {
                "address": remote_address,
                "port": remote_port,
                "nodelay": True,
            },
        }
    )
    server_nodes.append(
        {
            "name": "local-service",
            "type": "TcpConnector",
            "settings": {
                "address": destination_address,
                "port": destination_port,
                "nodelay": True,
            },
        }
    )

    compilation = compile_config_pair(
        {
            "client_endpoint": client_endpoint,
            "server_endpoint": server_endpoint,
            "client_config": _config("waterwall-topology-client", client_nodes),
            "server_config": _config("waterwall-topology-server", server_nodes),
            "pairs": pairs,
        }
    )

    warnings = list(compilation.get("warnings", []))
    if template == "tcp-forward":
        warnings.append(
            _issue(
                "template",
                "TCP-forward does not encrypt traffic between the two endpoints. Use tcp-encrypted when the inter-endpoint network is not trusted.",
            )
        )

    topology = {
        "client_endpoint": compilation.get("endpoints", {}).get("client"),
        "server_endpoint": compilation.get("endpoints", {}).get("server"),
        "template": template,
        "client_flow": [
            f"TcpListener {client_listen_address}:{client_listen_port}",
            *([] if encryption is None else ["EncryptionClient"]),
            f"TcpConnector {remote_address}:{remote_port}",
        ],
        "server_flow": [
            f"TcpListener {server_listen_address}:{server_listen_port}",
            *([] if encryption is None else ["EncryptionServer"]),
            f"TcpConnector {destination_address}:{destination_port}",
        ],
    }

    return {
        **compilation,
        "built": compilation["compiled"],
        "template": template,
        "topology": topology,
        "warnings": warnings,
        "message": (
            "The high-level blueprint generated and compiled two WaterWall configs in memory. "
            "Review the files and validate them with the exact installed WaterWall builds."
            if compilation["compiled"]
            else "The generated graphs did not pass validation; no config artifacts were produced."
        ),
    }
