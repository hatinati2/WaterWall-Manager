from __future__ import annotations

import json

import pytest

from waterwall_manager.agents import deployment_protocol
from waterwall_manager.agents.deployment_protocol import (
    MAX_DEPLOYMENT_MESSAGE_BYTES,
    DeploymentProtocolError,
    PreparedDeploymentReceipt,
    parse_prepare_deployment_request,
    topology_blueprint_sha256,
    topology_sha256,
    validate_prepared_deployment_receipt,
)

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"
DEPLOYMENT_ID = "6e92cc72-8398-4f29-80ad-0b448f3dc244"
CANDIDATE_ID = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
TOKEN = "A" * 43


def blueprint(template: str = "tcp-encrypted") -> dict:
    value = {
        "template": template,
        "client_endpoint": {"id": "source-west", "label": "Source edge"},
        "server_endpoint": {"id": "service-hub", "label": "Service hub"},
        "client": {
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "remote_address": "203.0.113.44",
            "remote_port": 9443,
        },
        "server": {
            "listen_address": "0.0.0.0",
            "listen_port": 9443,
            "destination_address": "127.0.0.1",
            "destination_port": 443,
        },
    }
    if template == "tcp-encrypted":
        value["encryption"] = {
            "password": "replace-with-a-random-secret",
            "salt": "tunnel-alpha",
            "kdf_iterations": 12000,
            "algorithm": "chacha20-poly1305",
        }
    return value


def request_payload(**overrides) -> dict:
    payload = {
        "deployment_protocol_version": 1,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare",
        "local_role": "server",
        "topology": blueprint(),
    }
    payload.update(overrides)
    return payload


def receipt_payload(**overrides) -> dict:
    payload = {
        "deployment_protocol_version": 1,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "candidate_id": CANDIDATE_ID,
        "operation": "waterwall.config.prepared",
        "local_role": "server",
        "topology_sha256": "a" * 64,
        "config_sha256": "b" * 64,
        "nodes_sha256": "c" * 64,
        "waterwall_version": "1.6.96",
        "prepare_token": TOKEN,
        "prepared_at": NOW,
        "expires_at": NOW + 300,
    }
    payload.update(overrides)
    return payload


def parse(payload: dict):
    return parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)


def test_parse_strict_prepare_request_and_role() -> None:
    request = parse(request_payload())

    assert request.operation == "waterwall.config.prepare"
    assert request.local_role == "server"
    assert request.topology.client.remote_port == request.topology.server.listen_port
    assert request.topology.encryption is not None


def test_runtime_validation_skip_flag_defaults_off_and_requires_a_strict_boolean() -> None:
    assert parse(request_payload()).skip_runtime_validation is False
    assert parse(request_payload(skip_runtime_validation=True)).skip_runtime_validation is True

    for invalid in (1, "true", None):
        with pytest.raises(DeploymentProtocolError):
            parse(request_payload(skip_runtime_validation=invalid))


def test_plain_topology_requires_absent_encryption_settings() -> None:
    request = parse(request_payload(topology=blueprint("tcp-forward")))

    assert request.topology.template == "tcp-forward"
    assert request.topology.encryption is None


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(local_role="host"),
        lambda p: p.update(extra="not-allowed"),
        lambda p: p["topology"].update(extra="not-allowed"),
        lambda p: p["topology"]["client"].update(config_path="/etc/shadow"),
        lambda p: p.update(operation="shell.execute"),
        lambda p: p.update(deployment_protocol_version=2),
    ],
)
def test_prepare_parser_rejects_unknown_roles_fields_and_operations(change) -> None:
    payload = request_payload()
    change(payload)

    with pytest.raises(DeploymentProtocolError):
        parse(payload)


def test_prepare_parser_rejects_invalid_topology_and_plain_encryption_mismatch() -> None:
    payload = request_payload()
    payload["topology"]["client"]["remote_port"] = 9444
    with pytest.raises(DeploymentProtocolError):
        parse(payload)

    payload = request_payload(topology=blueprint("tcp-forward"))
    payload["topology"]["encryption"] = {"password": "unused"}
    with pytest.raises(DeploymentProtocolError):
        parse(payload)


def test_prepare_parser_rejects_nonmatching_encryption_or_oversized_password() -> None:
    payload = request_payload()
    payload["topology"]["encryption"]["password"] = "x" * 33
    with pytest.raises(DeploymentProtocolError):
        parse(payload)


def test_prepare_parser_rejects_duplicate_keys_and_large_messages() -> None:
    raw = (
        b'{"deployment_protocol_version":1,"request_id":"' + REQUEST_ID.encode()
        + b'","deployment_id":"' + DEPLOYMENT_ID.encode()
        + b'","issued_at":1800000000,"expires_at":1800000030,'
        b'"operation":"waterwall.config.prepare","operation":"shell.execute",'
        b'"local_role":"server","topology":{}}'
    )
    with pytest.raises(DeploymentProtocolError, match="Duplicate"):
        parse_prepare_deployment_request(raw, now_epoch=NOW)
    with pytest.raises(DeploymentProtocolError, match="size"):
        parse_prepare_deployment_request(b"x" * (MAX_DEPLOYMENT_MESSAGE_BYTES + 1), now_epoch=NOW)


def test_prepare_parser_enforces_expiry_clock_and_strict_integer_types() -> None:
    with pytest.raises(DeploymentProtocolError, match="expired"):
        parse(request_payload(issued_at=NOW - 30, expires_at=NOW))
    with pytest.raises(DeploymentProtocolError):
        parse(request_payload(expires_at=NOW + 61))
    with pytest.raises(DeploymentProtocolError, match="future"):
        parse(request_payload(issued_at=NOW + 31, expires_at=NOW + 60))
    with pytest.raises(DeploymentProtocolError):
        parse(request_payload(issued_at=True))


def test_topology_digest_is_canonical_and_changes_with_secret() -> None:
    first = parse(request_payload())
    second_payload = request_payload()
    second_payload["topology"]["client"] = dict(reversed(list(second_payload["topology"]["client"].items())))
    second = parse(second_payload)
    assert topology_sha256(first) == topology_sha256(second)

    changed = request_payload()
    changed["topology"]["encryption"]["password"] = "another-secret"
    assert topology_sha256(first) != topology_sha256(parse(changed))



def test_blueprint_digest_uses_strict_validated_topology_and_rejects_unknown_fields() -> None:
    valid = blueprint()
    digest = topology_blueprint_sha256(valid)
    assert len(digest) == 64
    invalid = dict(valid)
    invalid["filesystem_path"] = "/etc/passwd"
    with pytest.raises(DeploymentProtocolError):
        topology_blueprint_sha256(invalid)

def test_valid_prepared_receipt_is_typed_and_contains_no_config_path() -> None:
    receipt = validate_prepared_deployment_receipt(receipt_payload())

    assert isinstance(receipt, PreparedDeploymentReceipt)
    assert receipt.deployment_id == DEPLOYMENT_ID
    assert receipt.local_role == "server"
    assert receipt.expires_at == NOW + 300


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(extra="not-allowed"),
        lambda p: p.update(prepare_token="short"),
        lambda p: p.update(config_sha256="not-a-digest"),
        lambda p: p.update(expires_at=NOW),
        lambda p: p.update(expires_at=NOW + 601),
        lambda p: p.update(local_role="host"),
    ],
)
def test_receipt_validation_rejects_bad_token_hashes_expiry_and_extra_fields(change) -> None:
    payload = receipt_payload()
    change(payload)

    with pytest.raises(DeploymentProtocolError):
        validate_prepared_deployment_receipt(payload)



def test_cancel_request_is_strict_and_token_bound() -> None:
    from waterwall_manager.agents.deployment_protocol import (
        CancelPreparedDeploymentRequest,
        parse_prepare_deployment_request,
    )

    payload = {
        "deployment_protocol_version": 1,
        "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.prepare.cancel",
        "candidate_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "prepare_token": "A" * 43,
    }
    request = parse_prepare_deployment_request(
        json.dumps(payload).encode(),
        now_epoch=NOW,
    )
    assert isinstance(request, CancelPreparedDeploymentRequest)
    assert request.candidate_id == payload["candidate_id"]

    payload["candidate_id"] = "../candidate"
    with pytest.raises(DeploymentProtocolError):
        parse_prepare_deployment_request(json.dumps(payload).encode(), now_epoch=NOW)



@pytest.mark.parametrize(
    "operation",
    [
        "waterwall.config.commit",
        "waterwall.config.verify",
        "waterwall.config.activate",
        "waterwall.config.health",
        "waterwall.config.rollback",
    ],
)
def test_apply_request_is_strict_and_bound_to_candidate_role_and_token(operation: str) -> None:
    payload = {
        "deployment_protocol_version": 1,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "candidate_id": CANDIDATE_ID,
        "local_role": "server",
        "prepare_token": TOKEN,
    }
    request = parse(payload)
    assert request.operation == operation
    assert request.candidate_id == CANDIDATE_ID
    assert request.local_role == "server"
    assert request.prepare_token == TOKEN


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(extra="not-allowed"),
        lambda p: p.update(candidate_id="../candidate"),
        lambda p: p.update(local_role="host"),
        lambda p: p.update(prepare_token="short"),
        lambda p: p.update(operation="systemd.start"),
        lambda p: p.update(expires_at=NOW),
    ],
)
def test_apply_request_rejects_unscoped_or_invalid_capabilities(change) -> None:
    payload = {
        "deployment_protocol_version": 1,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.config.commit",
        "candidate_id": CANDIDATE_ID,
        "local_role": "server",
        "prepare_token": TOKEN,
    }
    change(payload)
    with pytest.raises(DeploymentProtocolError):
        parse(payload)



def multi_manifest(count: int = 2) -> dict:
    return {
        "manifest_version": 1,
        "tunnels": [
            {
                "name": f"Tunnel {index + 1}",
                "design_sha256": f"{index + 1:064x}",
            }
            for index in range(count)
        ],
    }


def multi_request_payload(**overrides) -> dict:
    payload = {
        "deployment_protocol_version": 2,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.prepare",
        "local_role": "client",
        "manifest": multi_manifest(),
    }
    payload.update(overrides)
    return payload


def parse_multi(payload: dict):
    return deployment_protocol.parse_multi_tunnel_deployment_request(
        json.dumps(payload).encode(),
        now_epoch=NOW,
    )


def test_multi_tunnel_v2_manifest_request_is_strict_and_manifest_only() -> None:
    request = parse_multi(multi_request_payload())

    assert request.deployment_protocol_version == 2
    assert request.operation == "waterwall.multi_tunnel.prepare"
    assert request.local_role == "client"
    assert len(request.manifest.tunnels) == 2
    assert not hasattr(request, "topology")
    assert not hasattr(request, "client_config")
    assert parse(request_payload()).deployment_protocol_version == 1


def test_multi_tunnel_manifest_digest_is_order_independent_and_role_independent() -> None:
    manifest = multi_manifest()
    reordered = {
        "manifest_version": 1,
        "tunnels": list(reversed(manifest["tunnels"])),
    }

    first = deployment_protocol.multi_tunnel_manifest_sha256(manifest)
    second = deployment_protocol.multi_tunnel_manifest_sha256(reordered)

    assert first == second
    assert len(first) == 64
    client = parse_multi(multi_request_payload(local_role="client"))
    server = parse_multi(multi_request_payload(local_role="server"))
    assert deployment_protocol.multi_tunnel_manifest_sha256(
        client.manifest.model_dump(mode="json")
    ) == deployment_protocol.multi_tunnel_manifest_sha256(
        server.manifest.model_dump(mode="json")
    )


def test_multi_tunnel_manifest_enforces_count_and_unique_names_and_fingerprints() -> None:
    with pytest.raises(DeploymentProtocolError):
        parse_multi(multi_request_payload(manifest=multi_manifest(0)))
    with pytest.raises(DeploymentProtocolError):
        parse_multi(multi_request_payload(manifest=multi_manifest(33)))

    duplicate_name = multi_manifest()
    duplicate_name["tunnels"][1]["name"] = "tUNNEL 1"
    with pytest.raises(DeploymentProtocolError):
        parse_multi(multi_request_payload(manifest=duplicate_name))

    duplicate_digest = multi_manifest()
    duplicate_digest["tunnels"][1]["design_sha256"] = duplicate_digest["tunnels"][0]["design_sha256"]
    with pytest.raises(DeploymentProtocolError):
        parse_multi(multi_request_payload(manifest=duplicate_digest))


@pytest.mark.parametrize(
    "change",
    [
        lambda p: p.update(extra="not-allowed"),
        lambda p: p.update(operation="waterwall.config.prepare"),
        lambda p: p.update(deployment_protocol_version=1),
        lambda p: p.update(local_role="host"),
        lambda p: p["manifest"].update(extra="not-allowed"),
        lambda p: p["manifest"]["tunnels"][0].update(config={"password": "must-not-be-sent"}),
        lambda p: p["manifest"]["tunnels"][0].update(design_sha256="not-a-digest"),
        lambda p: p["manifest"]["tunnels"][0].update(name=" padded "),
        lambda p: p.update(skip_runtime_validation=True),
    ],
)
def test_multi_tunnel_v2_rejects_unknown_fields_secrets_and_invalid_values(change) -> None:
    payload = multi_request_payload()
    change(payload)

    with pytest.raises(DeploymentProtocolError):
        parse_multi(payload)


def test_multi_tunnel_v2_validates_expiry_clock_and_duplicate_json_keys() -> None:
    with pytest.raises(DeploymentProtocolError, match="expired"):
        parse_multi(multi_request_payload(issued_at=NOW - 30, expires_at=NOW))
    with pytest.raises(DeploymentProtocolError):
        parse_multi(multi_request_payload(expires_at=NOW + 61))
    with pytest.raises(DeploymentProtocolError, match="future"):
        parse_multi(multi_request_payload(issued_at=NOW + 31, expires_at=NOW + 60))

    raw = (
        b'{"deployment_protocol_version":2,"request_id":"' + REQUEST_ID.encode()
        + b'","deployment_id":"' + DEPLOYMENT_ID.encode()
        + b'","issued_at":1800000000,"expires_at":1800000030,'
        b'"operation":"waterwall.multi_tunnel.prepare",'
        b'"operation":"systemd.start","local_role":"client","manifest":{}}'
    )
    with pytest.raises(DeploymentProtocolError, match="Duplicate"):
        deployment_protocol.parse_multi_tunnel_deployment_request(raw, now_epoch=NOW)



def test_multi_tunnel_v2_cancel_request_is_strict_and_bound_to_generation() -> None:
    candidate_id = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
    generation_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    payload = {
        "deployment_protocol_version": 2,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.prepare.cancel",
        "candidate_id": candidate_id,
        "generation_id": generation_id,
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "prepare_token": TOKEN,
    }
    request = parse_multi(payload)
    assert isinstance(
        request,
        deployment_protocol.CancelPreparedMultiTunnelDeploymentRequest,
    )
    assert request.candidate_id == candidate_id
    assert request.generation_id == generation_id
    assert request.local_role == "server"

    for field, value in (
        ("candidate_id", "../candidate"),
        ("generation_id", "not-a-uuid"),
        ("local_role", "both"),
        ("manifest_sha256", "invalid"),
        ("generation_sha256", "invalid"),
        ("prepare_token", "short"),
        ("operation", "waterwall.multi_tunnel.unknown"),
        ("deployment_protocol_version", 1),
        ("expires_at", NOW),
    ):
        invalid = dict(payload)
        invalid[field] = value
        with pytest.raises(DeploymentProtocolError):
            parse_multi(invalid)

    extra = dict(payload, config={"nodes": []})
    with pytest.raises(DeploymentProtocolError):
        parse_multi(extra)


def test_multi_tunnel_v2_prepared_receipt_is_strict_and_bounded() -> None:
    payload = {
        "deployment_protocol_version": 2,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "candidate_id": CANDIDATE_ID,
        "generation_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "operation": "waterwall.multi_tunnel.prepared",
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "f" * 64,
        "core_config_sha256": "b" * 64,
        "tunnel_count": 2,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "d" * 64,
        "prepare_token": TOKEN,
        "prepared_at": NOW,
        "expires_at": NOW + 300,
    }
    receipt = deployment_protocol.validate_prepared_multi_tunnel_deployment_receipt(payload)
    assert receipt.tunnel_count == 2
    assert receipt.generation_id == payload["generation_id"]

    for field, value in (("tunnel_count", 33), ("manifest_sha256", "invalid"), ("generation_sha256", "invalid"), ("waterwall_binary_sha256", "invalid"), ("extra", True)):
        invalid = dict(payload)
        invalid[field] = value
        with pytest.raises(DeploymentProtocolError):
            deployment_protocol.validate_prepared_multi_tunnel_deployment_receipt(invalid)

    expired = dict(payload)
    expired["expires_at"] = NOW
    with pytest.raises(DeploymentProtocolError):
        deployment_protocol.validate_prepared_multi_tunnel_deployment_receipt(expired)



@pytest.mark.parametrize(
    "operation",
    [
        "waterwall.multi_tunnel.commit",
        "waterwall.multi_tunnel.verify",
        "waterwall.multi_tunnel.activate",
        "waterwall.multi_tunnel.health",
        "waterwall.multi_tunnel.rollback",
    ],
)
def test_multi_tunnel_v2_lifecycle_request_is_exact_generation_and_token_bound(operation: str) -> None:
    payload = {
        "deployment_protocol_version": 2,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": operation,
        "candidate_id": CANDIDATE_ID,
        "generation_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "f" * 64,
        "prepare_token": TOKEN,
    }

    request = parse_multi(payload)
    assert request.operation == operation
    assert request.deployment_id == DEPLOYMENT_ID
    assert request.candidate_id == CANDIDATE_ID
    assert request.generation_id == payload["generation_id"]
    assert request.local_role == "server"
    assert request.manifest_sha256 == "a" * 64
    assert request.generation_sha256 == "f" * 64
    assert request.prepare_token == TOKEN


@pytest.mark.parametrize(
    "change",
    [
        lambda payload: payload.update(extra="not-allowed"),
        lambda payload: payload.update(candidate_id="../candidate"),
        lambda payload: payload.update(generation_id="../generation"),
        lambda payload: payload.update(local_role="host"),
        lambda payload: payload.update(manifest_sha256="invalid"),
        lambda payload: payload.update(generation_sha256="invalid"),
        lambda payload: payload.update(prepare_token="short"),
        lambda payload: payload.update(operation="systemd.start"),
        lambda payload: payload.update(deployment_protocol_version=1),
        lambda payload: payload.update(expires_at=NOW),
    ],
)
def test_multi_tunnel_v2_lifecycle_parser_rejects_unscoped_or_invalid_requests(change) -> None:
    payload = {
        "deployment_protocol_version": 2,
        "request_id": REQUEST_ID,
        "deployment_id": DEPLOYMENT_ID,
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.commit",
        "candidate_id": CANDIDATE_ID,
        "generation_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "server",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "f" * 64,
        "prepare_token": TOKEN,
    }
    change(payload)

    with pytest.raises(DeploymentProtocolError):
        parse_multi(payload)
