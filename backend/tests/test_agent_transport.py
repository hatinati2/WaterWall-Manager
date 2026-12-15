from __future__ import annotations

import asyncio
import json
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from waterwall_manager.agents.listener import start_agent_listener
from waterwall_manager.agents.noise_pairing import NOISE_PREFACE
from waterwall_manager.agents.registry import (
    approve_agent,
    complete_pairing,
    generate_agent_keypair,
    issue_pairing_invitation,
    revoke_agent,
    set_agent_deployment_permission,
    sign_enrollment_proof,
)
from waterwall_manager.agents.transport import (
    AgentTransportError,
    agent_fingerprint_from_certificate,
    authenticate_agent_certificate,
    authenticate_agent_multi_tunnel_deployment_request,
    authenticate_agent_request,
    authenticate_agent_tunnel_transfer_request,
    build_client_tls_context,
    build_server_tls_context,
)

NOW = 1_800_000_000
REQUEST_ID = "a41cc101-1c9a-4f66-9a42-3de33af5a0bc"


def _issue_certificate(
    *,
    public_key,
    subject_name: str,
    issuer: x509.Name,
    issuer_key: Ed25519PrivateKey,
    ca: bool,
    extended_usage: ExtendedKeyUsageOID | None = None,
    server_name: str | None = None,
    agent_id: str | None = None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=1 if ca else None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
    )
    if extended_usage is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage([extended_usage]), critical=False)
    if server_name is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(server_name)]),
            critical=False,
        )
    if agent_id is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(f"urn:waterwall-manager:agent:{agent_id}")]
            ),
            critical=False,
        )
    return builder.sign(private_key=issuer_key, algorithm=None)


def _write_private_key(key: Ed25519PrivateKey, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def _tls_material(
    tmp_path: Path,
    agent_private_raw: bytes,
    *,
    agent_id: str | None = None,
) -> dict[str, Path]:
    directory = tmp_path / "agent-tls"
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)

    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WaterWall test CA")])
    ca_certificate = _issue_certificate(
        public_key=ca_key.public_key(),
        subject_name="WaterWall test CA",
        issuer=ca_name,
        issuer_key=ca_key,
        ca=True,
    )

    server_key = Ed25519PrivateKey.generate()
    server_certificate = _issue_certificate(
        public_key=server_key.public_key(),
        subject_name="localhost",
        issuer=ca_name,
        issuer_key=ca_key,
        ca=False,
        extended_usage=ExtendedKeyUsageOID.SERVER_AUTH,
        server_name="localhost",
    )

    agent_key = Ed25519PrivateKey.from_private_bytes(agent_private_raw)
    agent_certificate = _issue_certificate(
        public_key=agent_key.public_key(),
        subject_name="approved-agent",
        issuer=ca_name,
        issuer_key=ca_key,
        ca=False,
        extended_usage=ExtendedKeyUsageOID.CLIENT_AUTH,
        agent_id=agent_id,
    )

    paths = {
        "ca": directory / "ca.pem",
        "server_cert": directory / "manager.pem",
        "server_key": directory / "manager-key.pem",
        "agent_cert": directory / "agent.pem",
        "agent_key": directory / "agent-key.pem",
    }
    paths["ca"].write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    paths["server_cert"].write_bytes(server_certificate.public_bytes(serialization.Encoding.PEM))
    paths["agent_cert"].write_bytes(agent_certificate.public_bytes(serialization.Encoding.PEM))
    for name in ("ca", "server_cert", "agent_cert"):
        paths[name].chmod(0o600)
    _write_private_key(server_key, paths["server_key"])
    _write_private_key(agent_key, paths["agent_key"])
    return paths


def _approved_agent(database: Path):
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    proof = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    peer = complete_pairing(
        database,
        token=invitation.token,
        display_name="edge-agent",
        public_key=keys.public_key,
        proof_signature=proof,
        now_epoch=NOW + 1,
    )
    approved = approve_agent(database, peer.agent_id, now_epoch=NOW + 2)
    return keys, approved


def _handshake(server_context: ssl.SSLContext, client_context: ssl.SSLContext) -> bytes:
    server_socket, client_socket = socket.socketpair()
    server_socket.settimeout(5)
    client_socket.settimeout(5)
    results: dict[str, object] = {}

    def server_handshake() -> None:
        try:
            with server_context.wrap_socket(server_socket, server_side=True) as tls_socket:
                tls_socket.do_handshake()
                results["peer_certificate"] = tls_socket.getpeercert(binary_form=True)
                results["version"] = tls_socket.version()
        except (OSError, ssl.SSLError, ValueError) as exc:  # captured for assertion
            results["error"] = exc

    thread = threading.Thread(target=server_handshake, daemon=True)
    thread.start()
    try:
        with client_context.wrap_socket(client_socket, server_hostname="localhost") as tls_socket:
            tls_socket.do_handshake()
            assert tls_socket.version() == "TLSv1.3"
    finally:
        thread.join(timeout=6)

    assert not thread.is_alive(), "TLS server handshake thread did not finish"
    assert "error" not in results, repr(results.get("error"))
    assert results["version"] == "TLSv1.3"
    certificate = results.get("peer_certificate")
    assert isinstance(certificate, bytes)
    return certificate


def _request(*, request_id: str = REQUEST_ID) -> bytes:
    return json.dumps(
        {
            "protocol_version": 1,
            "request_id": request_id,
            "issued_at": NOW,
            "expires_at": NOW + 30,
            "operation": "agent.ping",
            "args": {},
        }
    ).encode()


def test_tls_contexts_enforce_tls13_and_both_certificate_directions(tmp_path):
    keys = generate_agent_keypair()
    paths = _tls_material(tmp_path, keys.private_key_raw)

    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )

    assert server_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert server_context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert server_context.verify_mode == ssl.CERT_REQUIRED
    assert client_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert client_context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert client_context.verify_mode == ssl.CERT_REQUIRED
    assert client_context.check_hostname is True

    peer_certificate = _handshake(server_context, client_context)
    assert agent_fingerprint_from_certificate(peer_certificate).startswith("sha256:")


def test_authenticated_tls_identity_matches_approved_registry_agent(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )

    certificate = _handshake(server_context, client_context)
    resolved = authenticate_agent_certificate(database, certificate)

    assert resolved.agent_id == approved.agent_id
    assert resolved.fingerprint == approved.fingerprint
    assert resolved.status == "approved"


def test_agent_certificate_uri_must_match_the_approved_registry_peer(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    wrong_agent_id = "00000000-0000-4000-8000-000000000001"
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=wrong_agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)

    assert approved.agent_id != wrong_agent_id
    with pytest.raises(AgentTransportError, match="bound to this approved Agent"):
        authenticate_agent_certificate(database, certificate)


def test_authenticated_agent_request_rejects_case_insensitive_replay(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)

    authenticated = authenticate_agent_request(
        database,
        peer_certificate_der=certificate,
        raw_message=_request(),
        now_epoch=NOW,
    )
    assert authenticated.peer.agent_id == approved.agent_id
    assert authenticated.request.operation == "agent.ping"

    for replay_id in (REQUEST_ID, REQUEST_ID.upper()):
        with pytest.raises(AgentTransportError, match="replay"):
            authenticate_agent_request(
                database,
                peer_certificate_der=certificate,
                raw_message=_request(request_id=replay_id),
                now_epoch=NOW,
            )


def test_pending_agent_certificate_is_not_authorized_for_transport(tmp_path):
    database = tmp_path / "agents.sqlite3"
    invitation = issue_pairing_invitation(database, now_epoch=NOW)
    keys = generate_agent_keypair()
    proof = sign_enrollment_proof(
        keys.private_key_raw,
        invitation.manager_id,
        invitation.token,
        keys.public_key,
    )
    pending = complete_pairing(
        database,
        token=invitation.token,
        display_name="pending-agent",
        public_key=keys.public_key,
        proof_signature=proof,
        now_epoch=NOW + 1,
    )
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=pending.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)

    with pytest.raises(AgentTransportError, match="approved"):
        authenticate_agent_request(
            database,
            peer_certificate_der=certificate,
            raw_message=_request(),
            now_epoch=NOW,
        )
    assert pending.status == "pending_approval"


def test_tls_material_rejects_world_readable_private_key_and_symlink(tmp_path):
    keys = generate_agent_keypair()
    paths = _tls_material(tmp_path, keys.private_key_raw)
    paths["agent_key"].chmod(0o644)

    with pytest.raises(AgentTransportError, match="permissions"):
        build_client_tls_context(
            certificate_path=paths["agent_cert"],
            private_key_path=paths["agent_key"],
            server_ca_path=paths["ca"],
        )

    paths["agent_key"].chmod(0o600)
    link = paths["agent_key"].parent / "key-link.pem"
    link.symlink_to(paths["agent_key"])
    with pytest.raises(AgentTransportError, match="symlinks"):
        build_client_tls_context(
            certificate_path=paths["agent_cert"],
            private_key_path=link,
            server_ca_path=paths["ca"],
        )


def test_non_ed25519_certificate_cannot_be_used_as_agent_identity(tmp_path):
    from cryptography.hazmat.primitives.asymmetric import rsa

    keys = generate_agent_keypair()
    paths = _tls_material(tmp_path, keys.private_key_raw)
    ca_pem = paths["ca"].read_bytes()
    ca_certificate = x509.load_pem_x509_certificate(ca_pem)
    ca_key = Ed25519PrivateKey.generate()
    now = datetime.now(UTC)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "wrong-key-agent")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_certificate.subject)
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(private_key=ca_key, algorithm=None)
    )

    with pytest.raises(AgentTransportError, match="Ed25519"):
        agent_fingerprint_from_certificate(certificate.public_bytes(serialization.Encoding.DER))



def test_concurrent_duplicate_requests_only_allow_one_acceptance(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)

    def attempt():
        try:
            result = authenticate_agent_request(
                database,
                peer_certificate_der=certificate,
                raw_message=_request(),
                now_epoch=NOW,
            )
            return ("accepted", result.peer.agent_id)
        except AgentTransportError:
            return ("rejected", None)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: attempt(), range(2)))

    assert sum(result[0] == "accepted" for result in results) == 1
    assert sum(result[0] == "rejected" for result in results) == 1
    assert next(value for state, value in results if state == "accepted") == approved.agent_id


def test_revoked_agent_certificate_is_rejected_on_next_request(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)
    revoke_agent(database, approved.agent_id, now_epoch=NOW + 3)

    with pytest.raises(AgentTransportError, match="approved"):
        authenticate_agent_request(
            database,
            peer_certificate_der=certificate,
            raw_message=_request(),
            now_epoch=NOW + 4,
        )




def test_agent_revocation_between_certificate_check_and_replay_acceptance_is_rechecked(
    tmp_path, monkeypatch
):
    from waterwall_manager.agents import transport

    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    certificate = _handshake(server_context, client_context)
    original_parse = transport.parse_agent_request

    def parse_then_revoke(raw_message, *, now_epoch=None):
        request = original_parse(raw_message, now_epoch=now_epoch)
        revoke_agent(database, approved.agent_id, now_epoch=NOW + 3)
        return request

    monkeypatch.setattr(transport, "parse_agent_request", parse_then_revoke)

    with pytest.raises(AgentTransportError, match="identity or replay"):
        authenticate_agent_request(
            database,
            peer_certificate_der=certificate,
            raw_message=_request(),
            now_epoch=NOW + 4,
        )


def test_authenticated_mtls_multi_tunnel_v2_request_is_replay_checked(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    peer_certificate = _handshake(server_context, client_context)
    request_id = "b41cc101-1c9a-4f66-9a42-3de33af5a0bc"
    payload = {
        "deployment_protocol_version": 2,
        "request_id": request_id,
        "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.prepare",
        "local_role": "server",
        "manifest": {
            "manifest_version": 1,
            "tunnels": [
                {"name": "Telegram", "design_sha256": "a" * 64},
                {"name": "Web", "design_sha256": "b" * 64},
            ],
        },
    }
    raw = json.dumps(payload).encode("utf-8")

    authenticated = authenticate_agent_multi_tunnel_deployment_request(
        database,
        peer_certificate_der=peer_certificate,
        raw_message=raw,
        now_epoch=NOW,
    )
    assert authenticated.peer.agent_id == approved.agent_id
    assert authenticated.request.operation == "waterwall.multi_tunnel.prepare"
    assert authenticated.request.local_role == "server"
    assert len(authenticated.request.manifest.tunnels) == 2

    with pytest.raises(AgentTransportError, match="replay"):
        authenticate_agent_multi_tunnel_deployment_request(
            database,
            peer_certificate_der=peer_certificate,
            raw_message=raw,
            now_epoch=NOW,
        )


def test_authenticated_mtls_multi_tunnel_v2_cancel_request_is_replay_checked(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    peer_certificate = _handshake(server_context, client_context)
    payload = {
        "deployment_protocol_version": 2,
        "request_id": "c41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.multi_tunnel.prepare.cancel",
        "candidate_id": "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30",
        "generation_id": "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
        "local_role": "client",
        "manifest_sha256": "a" * 64,
        "generation_sha256": "b" * 64,
        "prepare_token": "A" * 43,
    }
    raw = json.dumps(payload).encode("utf-8")
    authenticated = authenticate_agent_multi_tunnel_deployment_request(
        database,
        peer_certificate_der=peer_certificate,
        raw_message=raw,
        now_epoch=NOW,
    )
    assert authenticated.request.operation == "waterwall.multi_tunnel.prepare.cancel"
    assert authenticated.request.candidate_id == payload["candidate_id"]

    with pytest.raises(AgentTransportError, match="replay"):
        authenticate_agent_multi_tunnel_deployment_request(
            database,
            peer_certificate_der=peer_certificate,
            raw_message=raw,
            now_epoch=NOW,
        )


def test_mtls_listener_dispatches_one_read_only_request_and_rejects_replay(tmp_path):
    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    database = state_directory / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )

    async def exchange(server, port: int, request_payload: bytes) -> dict:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=client_context,
            server_hostname="localhost",
        )
        writer.write(struct.pack("!I", len(request_payload)) + request_payload)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=5)
        response_size = struct.unpack("!I", header)[0]
        response_payload = await asyncio.wait_for(
            reader.readexactly(response_size),
            timeout=5,
        )
        writer.close()
        await writer.wait_closed()
        return json.loads(response_payload)

    async def exercise() -> tuple[dict, dict]:
        server = await start_agent_listener(
            state_directory,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            port = server.sockets[0].getsockname()[1]
            now = int(time.time())
            request_payload = json.dumps(
                {
                    "protocol_version": 1,
                    "request_id": REQUEST_ID,
                    "issued_at": now,
                    "expires_at": now + 30,
                    "operation": "agent.ping",
                    "args": {},
                }
            ).encode()
            first = await exchange(server, port, request_payload)
            replay = await exchange(server, port, request_payload)
            return first, replay
        finally:
            server.close()
            await server.wait_closed()

    first_response, replay_response = asyncio.run(exercise())

    assert first_response["operation"] == "agent.ping"
    assert first_response["result"]["status"] == "ok"
    assert replay_response["status"] == "rejected"
    assert replay_response["error"] == "request_rejected"


def test_mtls_listener_routes_v2_multi_tunnel_prepare_and_token_bound_cancel(tmp_path, monkeypatch):
    from waterwall_manager import core_lifecycle, main

    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    database = state_directory / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    set_agent_deployment_permission(database, approved.agent_id, enabled=True, local_role="server")
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    now = int(time.time())
    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    generation_id = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
    manifest_sha256 = "a" * 64
    generation_sha256 = "b" * 64
    token = "A" * 43
    candidate = {
        "candidate_id": candidate_id,
        "deployment_id": deployment_id,
        "generation_id": generation_id,
        "local_role": "server",
        "manifest_sha256": manifest_sha256,
        "generation_sha256": generation_sha256,
        "core_config_sha256": "c" * 64,
        "tunnel_count": 2,
        "waterwall_version": "1.6.96",
        "waterwall_binary_sha256": "d" * 64,
        "prepare_token": token,
        "prepared_at": now,
        "expires_at": now + 300,
    }
    prepare_calls = []
    monkeypatch.setattr(
        main,
        "manager_core_tunnels_prepare",
        lambda body: prepare_calls.append(body) or {"prepared": True, "candidate": candidate},
    )
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "service": {
            "staged_multi_tunnel_candidate": {
                "available": True,
                "expired": False,
                "cleanup_pending": False,
                "candidate_id": candidate_id,
                "deployment_id": deployment_id,
                "generation_id": generation_id,
                "local_role": "server",
                "tunnel_count": 2,
                "manifest_sha256": manifest_sha256,
                "generation_sha256": generation_sha256,
            },
        },
    })
    discard_calls = []
    monkeypatch.setattr(
        core_lifecycle,
        "discard_prepared_core_multi_tunnel_candidate",
        lambda candidate_value, deployment_value, token_value: discard_calls.append(
            (candidate_value, deployment_value, token_value)
        ) or {
            "candidate_id": candidate_value,
            "deployment_id": deployment_value,
            "generation_id": generation_id,
            "local_role": "server",
            "generation_sha256": generation_sha256,
            "manifest_sha256": manifest_sha256,
            "discarded": True,
            "already_discarded": False,
        },
    )

    manifest = {
        "manifest_version": 1,
        "tunnels": [
            {"name": "Telegram", "design_sha256": "1" * 64},
            {"name": "Web", "design_sha256": "2" * 64},
        ],
    }
    prepare_raw = json.dumps({
        "deployment_protocol_version": 2,
        "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.multi_tunnel.prepare",
        "local_role": "server",
        "manifest": manifest,
    }).encode("utf-8")
    cancel_raw = json.dumps({
        "deployment_protocol_version": 2,
        "request_id": "c41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.multi_tunnel.prepare.cancel",
        "candidate_id": candidate_id,
        "generation_id": generation_id,
        "local_role": "server",
        "manifest_sha256": manifest_sha256,
        "generation_sha256": generation_sha256,
        "prepare_token": token,
    }).encode("utf-8")

    async def exchange(server, port: int, raw: bytes) -> dict:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=client_context,
            server_hostname="localhost",
        )
        writer.write(struct.pack("!I", len(raw)) + raw)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=5)
        response_size = struct.unpack("!I", header)[0]
        body = await asyncio.wait_for(reader.readexactly(response_size), timeout=5)
        writer.close()
        await writer.wait_closed()
        return json.loads(body)

    async def exercise() -> tuple[dict, dict, dict]:
        server = await start_agent_listener(
            state_directory,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            port = server.sockets[0].getsockname()[1]
            prepared = await exchange(server, port, prepare_raw)
            cancelled = await exchange(server, port, cancel_raw)
            replay = await exchange(server, port, cancel_raw)
            return prepared, cancelled, replay
        finally:
            server.close()
            await server.wait_closed()

    prepared, cancelled, replay = asyncio.run(exercise())

    assert prepared["deployment_protocol_version"] == 2
    assert prepared["operation"] == "waterwall.multi_tunnel.prepared"
    assert prepared["receipt"]["candidate_id"] == candidate_id
    assert prepared["receipt"]["generation_id"] == generation_id
    assert prepared["receipt"]["prepare_token"] == token
    assert prepared["runtime_validation_required"] is True
    assert prepared["runtime_validation_performed"] is False
    assert len(prepare_calls) == 1
    assert prepare_calls[0]["local_role"] == "server"
    assert prepare_calls[0]["manifest"] == manifest

    assert cancelled["operation"] == "waterwall.multi_tunnel.prepare.cancelled"
    assert cancelled["candidate_id"] == candidate_id
    assert cancelled["generation_id"] == generation_id
    assert cancelled["cancelled"] is True
    assert token not in json.dumps(cancelled)
    assert discard_calls == [(candidate_id, deployment_id, token)]
    assert replay["status"] == "rejected"
    assert replay["error"] == "request_rejected"



def test_agent_listener_rejects_hostname_bind_and_non_mtls_context(tmp_path):
    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    keys = generate_agent_keypair()
    paths = _tls_material(tmp_path, keys.private_key_raw)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )

    async def run_invalid_host() -> None:
        with pytest.raises(ValueError, match="IP address"):
            await start_agent_listener(
                state_directory,
                listen_host="manager.example.test",
                listen_port=12345,
                tls_context=server_context,
            )

    asyncio.run(run_invalid_host())

    client_context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    async def run_invalid_context() -> None:
        with pytest.raises(ValueError, match="mTLS"):
            await start_agent_listener(
                state_directory,
                listen_host="127.0.0.1",
                listen_port=12345,
                tls_context=client_context,
            )

    asyncio.run(run_invalid_context())



def test_mtls_listener_routes_explicitly_granted_prepare_to_local_manager_only(
    tmp_path, monkeypatch
):
    from waterwall_manager import main
    from waterwall_manager.agents.deployment_protocol import topology_blueprint_sha256
    from waterwall_manager.agents.registry import set_agent_deployment_permission

    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    database = state_directory / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    set_agent_deployment_permission(database, approved.agent_id, enabled=True, local_role="client")
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    now = int(time.time())
    topology = {
        "template": "tcp-forward",
        "client_endpoint": {"id": "endpoint-a", "label": "Client"},
        "server_endpoint": {"id": "endpoint-b", "label": "Server"},
        "client": {
            "listen_address": "127.0.0.1",
            "listen_port": 1080,
            "remote_address": "203.0.113.10",
            "remote_port": 9443,
        },
        "server": {
            "listen_address": "0.0.0.0",
            "listen_port": 9443,
            "destination_address": "127.0.0.1",
            "destination_port": 443,
        },
    }
    deployment_id = "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    candidate_id = "e73e8b02-7a17-4dc8-8ea9-04b4ab676a12"
    staged = {
        "prepared": True,
        "candidate_id": candidate_id,
        "deployment_id": deployment_id,
        "local_role": "client",
        "topology_sha256": topology_blueprint_sha256(topology),
        "config_sha256": "b" * 64,
        "nodes_sha256": "c" * 64,
        "waterwall_version": "1.6.96",
        "prepare_token": "A" * 43,
        "prepared_at": now,
        "expires_at": now + 300,
    }
    calls = []
    monkeypatch.setattr(
        main,
        "manager_core_prepare_config",
        lambda body: calls.append(body) or staged,
    )
    raw = json.dumps({
        "deployment_protocol_version": 1,
        "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "deployment_id": deployment_id,
        "issued_at": now,
        "expires_at": now + 30,
        "operation": "waterwall.config.prepare",
        "local_role": "client",
        "topology": topology,
    }).encode()

    async def exchange(server, port: int) -> dict:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=client_context,
            server_hostname="localhost",
        )
        writer.write(struct.pack("!I", len(raw)) + raw)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=5)
        response_size = struct.unpack("!I", header)[0]
        body = await asyncio.wait_for(reader.readexactly(response_size), timeout=5)
        writer.close()
        await writer.wait_closed()
        return json.loads(body)

    async def exercise() -> dict:
        server = await start_agent_listener(
            state_directory,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            return await exchange(server, server.sockets[0].getsockname()[1])
        finally:
            server.close()
            await server.wait_closed()

    response = asyncio.run(exercise())
    assert response["operation"] == "waterwall.config.prepared"
    assert response["receipt"]["candidate_id"] == candidate_id
    assert response["receipt"]["prepare_token"] == "A" * 43
    assert calls[0]["role"] == "client"
    assert calls[0]["deployment_id"] == deployment_id


def test_authenticated_mtls_client_tunnel_transfer_request_is_replay_checked(tmp_path):
    database = tmp_path / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    peer_certificate = _handshake(server_context, client_context)
    payload = {
        "tunnel_transfer_protocol_version": 1,
        "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "transfer_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
        "issued_at": NOW,
        "expires_at": NOW + 30,
        "operation": "waterwall.tunnel.client.transfer",
        "local_role": "client",
        "name": "Office tunnel",
        "client_config": {"nodes": []},
        "listen_address": "127.0.0.1",
        "listen_port": 7589,
    }
    raw = json.dumps(payload).encode("utf-8")

    authenticated = authenticate_agent_tunnel_transfer_request(
        database,
        peer_certificate_der=peer_certificate,
        raw_message=raw,
        now_epoch=NOW,
    )
    assert authenticated.peer.agent_id == approved.agent_id
    assert authenticated.request.operation == "waterwall.tunnel.client.transfer"
    assert authenticated.request.local_role == "client"

    with pytest.raises(AgentTransportError, match="replay"):
        authenticate_agent_tunnel_transfer_request(
            database,
            peer_certificate_der=peer_certificate,
            raw_message=raw,
            now_epoch=NOW,
        )


def test_mtls_listener_dispatches_scoped_client_tunnel_transfer(tmp_path, monkeypatch):
    from waterwall_manager import core_lifecycle, graph_validator

    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    database = state_directory / "agents.sqlite3"
    keys, approved = _approved_agent(database)
    set_agent_deployment_permission(database, approved.agent_id, enabled=True, local_role="client")
    paths = _tls_material(tmp_path, keys.private_key_raw, agent_id=approved.agent_id)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )
    client_context = build_client_tls_context(
        certificate_path=paths["agent_cert"],
        private_key_path=paths["agent_key"],
        server_ca_path=paths["ca"],
    )
    monkeypatch.setattr(graph_validator, "validate_config_graph", lambda _config: {"valid": True})
    monkeypatch.setattr(core_lifecycle, "list_core_tunnels", lambda: {"mode": "empty", "items": [], "total": 0})
    monkeypatch.setattr(
        core_lifecycle,
        "check_core_config_ports",
        lambda _config, role: {"status": "clear", "conflicts": []},
    )
    monkeypatch.setattr(
        core_lifecycle,
        "register_core_tunnel",
        lambda tunnel_id, name, _config, role: {
            "saved": True,
            "mode": "multi",
            "config_ready": True,
            "service_state": "stopped",
            "active_tunnel_count": 1,
            "tunnel": {"tunnel_id": tunnel_id, "name": name, "role": role},
        },
    )

    client_graph = {
        "name": "client",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "local-entry",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True},
                "next": "remote-transport",
            },
            {
                "name": "remote-transport",
                "type": "TcpConnector",
                "settings": {"address": "203.0.113.20", "port": 24787, "nodelay": True},
            },
        ],
    }

    async def exchange(server, port: int, request_payload: bytes) -> dict:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            port,
            ssl=client_context,
            server_hostname="localhost",
        )
        writer.write(struct.pack("!I", len(request_payload)) + request_payload)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(4), timeout=5)
        response_size = struct.unpack("!I", header)[0]
        response_payload = await asyncio.wait_for(reader.readexactly(response_size), timeout=5)
        writer.close()
        await writer.wait_closed()
        return json.loads(response_payload)

    async def exercise() -> dict:
        server = await start_agent_listener(
            state_directory,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            port = server.sockets[0].getsockname()[1]
            now = int(time.time())
            payload = {
                "tunnel_transfer_protocol_version": 1,
                "request_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
                "transfer_id": "a41cc101-1c9a-4f66-9a42-3de33af5a0bc",
                "issued_at": now,
                "expires_at": now + 30,
                "operation": "waterwall.tunnel.client.transfer",
                "local_role": "client",
                "name": "Office tunnel",
                "client_config": client_graph,
                "listen_address": "127.0.0.1",
                "listen_port": 7589,
            }
            return await exchange(server, port, json.dumps(payload).encode("utf-8"))
        finally:
            server.close()
            await server.wait_closed()

    response = asyncio.run(exercise())
    assert response["operation"] == "waterwall.tunnel.client.transferred"
    assert response["registered"] is True
    assert response["service_state"] == "stopped"
    assert response["core_service_changed"] is False
    assert "client_config" not in response
    assert "server_config" not in response


def test_agent_listener_rejects_noise_pairing_when_bootstrap_is_not_enabled(tmp_path):
    state_directory = tmp_path / "manager-state"
    state_directory.mkdir(mode=0o700)
    state_directory.chmod(0o700)
    keys = generate_agent_keypair()
    paths = _tls_material(tmp_path, keys.private_key_raw)
    server_context = build_server_tls_context(
        certificate_path=paths["server_cert"],
        private_key_path=paths["server_key"],
        client_ca_path=paths["ca"],
    )

    async def exercise() -> None:
        server = await start_agent_listener(
            state_directory,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=server_context,
        )
        try:
            port = server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(NOISE_PREFACE + bytes(range(32)))
            await writer.drain()
            assert await asyncio.wait_for(reader.read(), timeout=5) == b""
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(exercise())
    assert not (state_directory / "agents.sqlite3").exists()

