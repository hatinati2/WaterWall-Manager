from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path

import pytest
import websockets

from waterwall_manager.agent_pairing import (
    create_invitation_bundle,
    create_pairing_request,
    import_connection_response_bundle,
)
from waterwall_manager.agent_pairing_exchange import (
    AgentPairingExchangeError,
    decode_pairing_code,
    dispatch_pairing_bootstrap,
    encode_pairing_code,
    exchange_pairing_bootstrap,
)
from waterwall_manager.agents.listener import start_agent_listener
from waterwall_manager.agents.manager_tls import build_manager_mtls_server_context
from waterwall_manager.agents.noise_pairing import (
    NOISE_ID_BYTES,
    NOISE_PREFACE,
    NoisePairingError,
    build_noise_connection,
    serve_noise_pairing_session,
)
from waterwall_manager.agents.peer_profiles import list_outbound_agent_peer_profiles
from waterwall_manager.agents.registry import (
    derive_pairing_noise_psk,
    has_agent_deployment_permission,
    list_agents,
)


def _private_state(path: Path) -> Path:
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def test_single_code_pairing_connects_two_managers_and_resumes_exact_retry(tmp_path, monkeypatch):
    inviter_state = _private_state(tmp_path / "inviter")
    joining_state = _private_state(tmp_path / "joining")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )

    invitation = create_invitation_bundle(
        inviter_state,
        ttl_seconds=300,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.90",
        endpoint_role="server",
    )
    code = encode_pairing_code(invitation, inviter_state)
    assert code.startswith("WWM1.")
    decoded = decode_pairing_code(code)
    assert decoded == invitation

    request = create_pairing_request(
        joining_state,
        invitation_bundle_text=json.dumps(decoded),
        display_name="manager-joining",
    )
    retry_request = create_pairing_request(
        joining_state,
        invitation_bundle_text=json.dumps(decoded),
        display_name="manager-joining",
    )
    assert retry_request == request

    envelope = json.dumps({
        "protocol_version": 1,
        "operation": "agent.pairing.bootstrap",
        "request_bundle": request,
    }).encode("utf-8")
    first = dispatch_pairing_bootstrap(inviter_state, envelope)
    assert first["status"] == "connected"

    # A retry after the first response was lost must resume the same identity,
    # not consume a new invitation or create a duplicate Agent.
    second = dispatch_pairing_bootstrap(inviter_state, envelope)
    assert second["status"] == "connected"
    peers = list_agents(inviter_state / "agents.sqlite3")
    assert len(peers) == 1
    assert peers[0].status == "approved"
    assert has_agent_deployment_permission(
        inviter_state / "agents.sqlite3",
        peers[0].agent_id,
        "server",
    )

    connected = import_connection_response_bundle(
        joining_state,
        response_bundle_text=json.dumps(second["response_bundle"]),
    )
    assert connected["status"] == "connected"
    profiles = list_outbound_agent_peer_profiles(joining_state)
    assert len(profiles) == 1
    assert profiles[0].local_role == "server"
    assert not list((joining_state / "agent-pairing" / "outgoing-attempts").glob("*.json"))


def test_pairing_code_rejects_bad_prefix_or_expired_code(tmp_path, monkeypatch):
    with pytest.raises(AgentPairingExchangeError):
        decode_pairing_code("not-a-waterwall-code")

    state = _private_state(tmp_path / "expired-inviter")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )
    invitation = create_invitation_bundle(
        state,
        ttl_seconds=30,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.91",
        endpoint_role="server",
    )
    code = encode_pairing_code(invitation, state)
    with pytest.raises(AgentPairingExchangeError, match="expired"):
        decode_pairing_code(code, now_epoch=invitation["expires_at"] + 1)


def test_pairing_code_signature_prevents_endpoint_and_role_tampering(tmp_path, monkeypatch):
    state = _private_state(tmp_path / "signed-inviter")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )
    invitation = create_invitation_bundle(
        state,
        ttl_seconds=300,
        listen_host="0.0.0.0",
        listen_port=24786,
        advertised_host="192.0.2.92",
        endpoint_role="server",
    )
    code = encode_pairing_code(invitation, state)
    raw = base64.urlsafe_b64decode(code[len("WWM1."): ] + "=" * (-len(code[len("WWM1."):]) % 4))
    payload = json.loads(raw)
    payload["invitation"]["endpoint_role"] = "client"
    modified = "WWM1." + base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    with pytest.raises(AgentPairingExchangeError, match="signature"):
        decode_pairing_code(modified)


def test_pairing_bootstrap_accepts_only_the_exact_one_time_operation(tmp_path):
    state = _private_state(tmp_path / "state")
    payload = json.dumps({
        "protocol_version": 1,
        "operation": "shell.exec",
        "request_bundle": {},
    }).encode("utf-8")
    with pytest.raises(AgentPairingExchangeError):
        dispatch_pairing_bootstrap(state, payload)

    duplicate_fields = (
        b'{"protocol_version":1,"protocol_version":1,'
        b'"operation":"agent.pairing.bootstrap","request_bundle":{}}'
    )
    with pytest.raises(AgentPairingExchangeError):
        dispatch_pairing_bootstrap(state, duplicate_fields)



def test_direct_noise_psk_bootstrap_connects_on_the_existing_agent_port(tmp_path, monkeypatch):
    inviter_state = _private_state(tmp_path / "noise-inviter")
    joining_state = _private_state(tmp_path / "noise-joining")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )
    invitation = create_invitation_bundle(
        inviter_state,
        ttl_seconds=300,
        listen_host="127.0.0.1",
        listen_port=24786,
        advertised_host="127.0.0.1",
        endpoint_role="server",
    )

    async def run_exchange():
        identity = build_manager_mtls_server_context(
            inviter_state,
            dns_names=(),
            ip_addresses=("127.0.0.1",),
            certificate_mode="private_ca",
        )
        server = await start_agent_listener(
            inviter_state,
            listen_host="127.0.0.1",
            listen_port=0,
            tls_context=identity.context,
            allow_pairing_bootstrap=True,
        )
        try:
            actual_port = server.sockets[0].getsockname()[1]
            network_invitation = dict(invitation)
            network_invitation["listener"] = {
                "host": "127.0.0.1",
                "port": actual_port,
                "server_name": "127.0.0.1",
            }
            request = create_pairing_request(
                joining_state,
                invitation_bundle_text=json.dumps(network_invitation),
                display_name="noise-joining",
            )
            response = await asyncio.to_thread(
                exchange_pairing_bootstrap,
                network_invitation,
                request,
            )
            imported = import_connection_response_bundle(
                joining_state,
                response_bundle_text=json.dumps(response),
            )
            assert imported["status"] == "connected"
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(run_exchange())


def test_noise_pairing_uses_panel_websocket_when_direct_tcp_is_unavailable(tmp_path, monkeypatch):
    inviter_state = _private_state(tmp_path / "ws-inviter")
    joining_state = _private_state(tmp_path / "ws-joining")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )
    invitation = create_invitation_bundle(
        inviter_state,
        ttl_seconds=300,
        listen_host="127.0.0.1",
        listen_port=24786,
        advertised_host="127.0.0.1",
        endpoint_role="server",
    )

    async def run_exchange():
        async def handler(websocket):
            preface = await websocket.recv()
            assert isinstance(preface, bytes)
            assert len(preface) == len(NOISE_PREFACE) + NOISE_ID_BYTES
            assert preface.startswith(NOISE_PREFACE)
            await serve_noise_pairing_session(
                inviter_state,
                preface[len(NOISE_PREFACE):],
                receive_frame=websocket.recv,
                send_frame=websocket.send,
            )

        async with websockets.serve(
            handler,
            "127.0.0.1",
            0,
            subprotocols=["wwm-noise-v1"],
        ) as server:
            websocket_port = server.sockets[0].getsockname()[1]
            network_invitation = dict(invitation)
            # Force the preferred direct TCP attempt to fail, proving that the
            # same signed invitation transparently falls back to this panel path.
            network_invitation["listener"] = {
                "host": "pairing-tcp-unavailable.invalid",
                "port": 24786,
                "server_name": "pairing-tcp-unavailable.invalid",
            }
            network_invitation["websocket"] = {
                "url": (
                    f"ws://127.0.0.1:{websocket_port}/"
                    f"{'a' * 32}/api/agents/pairing/transport"
                )
            }
            code = encode_pairing_code(network_invitation, inviter_state)
            decoded = decode_pairing_code(code)
            request = create_pairing_request(
                joining_state,
                invitation_bundle_text=json.dumps(decoded),
                display_name="ws-joining",
            )
            response = await asyncio.to_thread(
                exchange_pairing_bootstrap,
                decoded,
                request,
                timeout_seconds=5,
            )
            imported = import_connection_response_bundle(
                joining_state,
                response_bundle_text=json.dumps(response),
            )
            assert imported["status"] == "connected"

    asyncio.run(run_exchange())


def test_noise_pairing_rejects_unknown_invitation_before_protocol_io(tmp_path):
    state = _private_state(tmp_path / "noise-unknown-invite")
    protocol_io: list[str] = []

    async def receive_frame() -> bytes:
        protocol_io.append("receive")
        return b"unexpected"

    async def send_frame(_message: bytes) -> None:
        protocol_io.append("send")

    async def run_exchange() -> None:
        with pytest.raises(NoisePairingError, match="invitation is unavailable"):
            await serve_noise_pairing_session(
                state,
                b"\xA5" * NOISE_ID_BYTES,
                receive_frame=receive_frame,
                send_frame=send_frame,
            )

    asyncio.run(run_exchange())
    assert protocol_io == []


def test_noise_pairing_rejects_unauthenticated_request_before_bootstrap(
    tmp_path,
    monkeypatch,
):
    state = _private_state(tmp_path / "noise-invalid-payload")
    monkeypatch.setattr(
        "waterwall_manager.agent_pairing._invoke",
        lambda *_args, **_kwargs: {"ok": True, "result": {"action": "enable-start"}},
    )
    bootstrap_calls: list[bool] = []

    def unexpected_bootstrap(*_args, **_kwargs):
        bootstrap_calls.append(True)
        raise AssertionError("Unauthenticated Noise payload reached the bootstrap dispatcher")

    monkeypatch.setattr(
        "waterwall_manager.agent_pairing_exchange.dispatch_pairing_bootstrap",
        unexpected_bootstrap,
    )
    invitation = create_invitation_bundle(
        state,
        ttl_seconds=300,
        listen_host="127.0.0.1",
        listen_port=24786,
        advertised_host="127.0.0.1",
        endpoint_role="server",
    )
    invitation_id = hashlib.sha256(invitation["token"].encode("ascii")).digest()
    client = build_noise_connection(
        initiator=True,
        psk=derive_pairing_noise_psk(invitation["token"]),
        manager_id=invitation["manager_id"],
        invitation_id=invitation_id,
    )
    incoming = [bytes(client.write_message()), b"tampered-ciphertext"]
    sent: list[bytes] = []

    async def receive_frame() -> bytes:
        assert incoming, "Noise server requested more frames than the protocol allows"
        return incoming.pop(0)

    async def send_frame(message: bytes) -> None:
        sent.append(message)

    async def run_exchange() -> None:
        with pytest.raises(NoisePairingError, match="could not be authenticated"):
            await serve_noise_pairing_session(
                state,
                invitation_id,
                receive_frame=receive_frame,
                send_frame=send_frame,
            )

    asyncio.run(run_exchange())

    # The server may send the Noise handshake response, but never a bootstrap
    # response. Invalid ciphertext must fail before any pairing state is created.
    assert len(sent) == 1
    assert bootstrap_calls == []
    assert list_agents(state / "agents.sqlite3") == ()
