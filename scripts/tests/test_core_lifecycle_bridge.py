#!/usr/bin/env python3
"""Tests for the isolated, peer-checked Manager Core helper bridge."""

from __future__ import annotations

import hashlib
import importlib.util
from importlib.machinery import SourceFileLoader
import json
import os
import subprocess
import socket
from types import SimpleNamespace
import tempfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
BRIDGE_PATH = ROOT / "scripts" / "libexec" / "waterwall-manager-core-bridge"
SOCKET_UNIT = ROOT / "deploy" / "systemd" / "waterwall-manager-core-helper.socket"
SERVICE_UNIT = ROOT / "deploy" / "systemd" / "waterwall-manager-core-helper@.service"
INSTALL_HELPER = ROOT / "scripts" / "lib" / "install-core-helper.sh"

loader = SourceFileLoader("waterwall_manager_core_bridge", str(BRIDGE_PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec is not None
bridge = importlib.util.module_from_spec(spec)
loader.exec_module(bridge)


def request(arguments: list[str], input_text: str | None = None) -> bytes:
    return json.dumps(
        {"arguments": arguments, "input": input_text},
        separators=(",", ":"),
    ).encode("utf-8") + b"\n"


def test_bridge_accepts_only_fixed_core_lifecycle_actions() -> None:
    arguments, input_text = bridge._validate_request(request(["status"]))
    assert arguments == ["status"]
    assert input_text is None

    arguments, input_text = bridge._validate_request(
        request(["register-config", "--role", "server"], '{"nodes":[]}')
    )
    assert arguments == ["register-config", "--role", "server"]
    assert input_text == '{"nodes":[]}'


def test_bridge_accepts_only_exact_read_only_get_tunnel_command() -> None:
    tunnel_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    arguments, input_text = bridge._validate_request(
        request(["get-tunnel", "--tunnel-id", tunnel_id])
    )
    assert arguments == ["get-tunnel", "--tunnel-id", tunnel_id]
    assert input_text is None

    invalid = (
        ["get-tunnel"],
        ["get-tunnel", tunnel_id],
        ["get-tunnel", "--tunnel-id", "../unsafe"],
        ["get-tunnel", "--tunnel-id", tunnel_id, "--extra"],
    )
    for arguments in invalid:
        try:
            bridge._validate_request(request(arguments))
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError(f"invalid get-tunnel request was accepted: {arguments!r}")


def test_bridge_accepts_only_the_fixed_manager_agent_restart_action() -> None:
    arguments, input_text = bridge._validate_request(request(["agent-service", "restart"]))
    assert arguments == ["agent-service", "restart"]
    assert input_text is None


def test_bridge_rejects_shells_unknown_actions_and_unexpected_arguments() -> None:
    cases = [
        request(["bash", "-c", "id"]),
        request(["status", "--extra"]),
        request(["service", "enable"]),
        request(["agent-service", "enable"]),
        request(["uninstall"]),
        request(["verify-uninstall"]),
        request(["logs", "--lines", "999"]),
        request(["install", "--version", "../../etc/passwd"]),
        request(["register-config", "--role", "other"], '{"nodes":[]}'),
        request(["status"], "unexpected input"),
    ]
    for raw in cases:
        try:
            bridge._validate_request(raw)
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError(f"unsafe request was accepted: {raw!r}")


def test_bridge_rejects_oversized_and_malformed_requests() -> None:
    for raw in (b"", b'{"arguments":["status"],"input":null}', b"x" * (bridge.MAX_REQUEST_BYTES + 1)):
        try:
            bridge._validate_request(raw)
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError("malformed or oversized request was accepted")



def test_bridge_accepts_bounded_multi_tunnel_candidate_payload_and_fixed_discard_action() -> None:
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    arguments = [
        "prepare-multi-tunnel",
        "--role", "server",
        "--deployment-id", deployment_id,
        "--manifest-sha256", "a" * 64,
        "--generation-sha256", "b" * 64,
        "--ttl-seconds", "300",
    ]
    payload = '{"manifest_sha256":"' + "a" * 64 + '","generation_sha256":"' + "b" * 64 + '","tunnels":[]}'
    validated, input_text = bridge._validate_request(request(arguments, payload))
    assert validated == arguments
    assert input_text == payload

    discard = [
        "discard-prepared-multi-tunnel",
        "--candidate-id", candidate_id,
        "--deployment-id", deployment_id,
    ]
    validated, input_text = bridge._validate_request(request(discard, "A" * 43))
    assert validated == discard
    assert input_text == "A" * 43


def test_bridge_rejects_malformed_multi_tunnel_candidate_command_or_oversized_input() -> None:
    valid_prefix = [
        "prepare-multi-tunnel",
        "--role", "client",
        "--deployment-id", "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
        "--manifest-sha256", "a" * 64,
        "--generation-sha256", "b" * 64,
        "--ttl-seconds", "300",
    ]
    for arguments in (
        [*valid_prefix[:-1], "601"],
        [*valid_prefix[:2], "--deployment-id", "../bad", *valid_prefix[4:]],
        ["discard-prepared-multi-tunnel", "--candidate-id", "../bad", "--deployment-id", "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"],
    ):
        try:
            bridge._validate_request(request(arguments, "{}" if arguments[0] == "prepare-multi-tunnel" else "A" * 43))
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError(f"invalid multi-tunnel bridge request was accepted: {arguments!r}")

    with patch.object(bridge, "MAX_MULTI_TUNNEL_INPUT_BYTES", 16):
        try:
            bridge._validate_request(request(valid_prefix, "x" * 17))
        except bridge.BridgeError as exc:
            assert exc.code == "invalid_helper_request"
        else:
            raise AssertionError("oversized multi-tunnel input was accepted")



def test_bridge_reads_peer_uid_from_unix_socket_credentials() -> None:
    if not hasattr(socket, "SO_PEERCRED"):
        raise AssertionError("Linux SO_PEERCRED support is required")
    client, server = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        with patch.object(bridge.sys, "stdin", SimpleNamespace(fileno=lambda: server.fileno())):
            assert bridge._peer_uid() == os.getuid()
    finally:
        client.close()
        server.close()


def test_bridge_limits_private_tokens_to_fixed_size() -> None:
    oversized_token = "A" * 129
    raw = request(
        ["discard-prepared-config", "--candidate-id",
         "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
         "--deployment-id", "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"],
        oversized_token,
    )
    try:
        bridge._validate_request(raw)
    except bridge.BridgeError as exc:
        assert exc.code == "invalid_helper_request"
    else:
        raise AssertionError("oversized one-time token was accepted")


def test_bridge_accepts_only_fixed_agent_listener_service_actions() -> None:
    arguments, input_text = bridge._validate_request(request(["agent-service", "enable-start"]))
    assert arguments == ["agent-service", "enable-start"]
    assert input_text is None

    arguments, input_text = bridge._validate_request(request(["agent-service", "status"]))
    assert arguments == ["agent-service", "status"]
    assert input_text is None

    arguments, input_text = bridge._validate_request(request(["agent-service", "restart"]))
    assert arguments == ["agent-service", "restart"]
    assert input_text is None

    for action in ("enable", "reload", "../../etc/passwd"):
        try:
            bridge._validate_request(request(["agent-service", action]))
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError(f"unsafe Agent service action was accepted: {action}")


def test_bridge_verifies_the_manager_owned_agent_listener_unit() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-agent-unit-") as directory:
        root = Path(directory)
        unit = root / "waterwall-manager-agent.service"
        stamp = root / "waterwall-manager-agent.service.sha256"
        unit.write_text("[Service]\nExecStart=fixed\n", encoding="utf-8")
        unit.chmod(0o644)
        stamp.write_text(hashlib.sha256(unit.read_bytes()).hexdigest() + "\n", encoding="ascii")
        stamp.chmod(0o644)
        with patch.object(bridge, "AGENT_SERVICE_PATH", unit), patch.object(
            bridge, "AGENT_SERVICE_STAMP_PATH", stamp
        ):
            bridge._verify_agent_service_integrity(expected_owner_uid=os.getuid())
            unit.write_text("[Service]\nExecStart=changed\n", encoding="utf-8")
            try:
                bridge._verify_agent_service_integrity(expected_owner_uid=os.getuid())
            except bridge.BridgeError as exc:
                assert exc.code == "agent_unit_integrity_failed"
            else:
                raise AssertionError("modified Agent listener unit passed its integrity check")


def test_bridge_controls_only_the_fixed_agent_listener_unit_without_a_shell() -> None:
    captured = []

    def fake_run(command, **kwargs):
        captured.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    with patch.object(bridge, "_verify_agent_service_integrity"), patch.object(
        bridge.subprocess, "run", fake_run
    ):
        response = bridge.handle_request(
            request(["agent-service", "enable-start"]),
            peer_uid=os.getuid(),
            expected_uid=os.getuid(),
        )

    assert response == {"ok": True, "result": {
        "action": "enable-start",
        "unit": "waterwall-manager-agent.service",
    }}
    command, options = captured[0]
    assert command == ["systemctl", "enable", "--now", "waterwall-manager-agent.service"]
    assert options["shell"] is False
    assert options["stdin"] is subprocess.DEVNULL
    assert options["timeout"] == 20

def test_bridge_checks_peer_uid_before_executing_helper() -> None:
    with patch.object(bridge, "_verify_helper_integrity") as verify_integrity, patch.object(
        bridge, "_run_helper"
    ) as run_helper:
        response = bridge.handle_request(request(["status"]), peer_uid=1234, expected_uid=5678)
    assert response["ok"] is False
    assert response["code"] == "access_denied"
    verify_integrity.assert_not_called()
    run_helper.assert_not_called()


def test_bridge_verifies_root_owned_helper_and_integrity_stamp() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-core-bridge-") as directory:
        root = Path(directory)
        helper = root / "helper"
        stamp = root / "helper.sha256"
        helper.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        helper.chmod(0o750)
        stamp.write_text(hashlib.sha256(helper.read_bytes()).hexdigest() + "\n", encoding="ascii")
        stamp.chmod(0o644)
        with patch.object(bridge, "HELPER_PATH", helper), patch.object(bridge, "HELPER_STAMP_PATH", stamp):
            bridge._verify_helper_integrity(expected_owner_uid=os.getuid())
            helper.write_text("#!/usr/bin/env python3\n# changed\n", encoding="utf-8")
            try:
                bridge._verify_helper_integrity(expected_owner_uid=os.getuid())
            except bridge.BridgeError as exc:
                assert exc.code == "helper_integrity_failed"
            else:
                raise AssertionError("modified helper passed its integrity check")


def test_bridge_runs_only_the_root_owned_helper_without_a_shell() -> None:
    with tempfile.TemporaryDirectory(prefix="wm-core-bridge-run-") as directory:
        root = Path(directory)
        helper = root / "helper"
        stamp = root / "helper.sha256"
        helper.write_text("fixed helper\n", encoding="utf-8")
        helper.chmod(0o750)
        stamp.write_text(hashlib.sha256(helper.read_bytes()).hexdigest() + "\n", encoding="ascii")
        stamp.chmod(0o644)
        captured: dict = {}
        expected = {"ok": True, "result": {"status": {"installed": True}}}

        def fake_run(command, **kwargs):
            captured["command"] = command
            captured["kwargs"] = kwargs
            return subprocess.CompletedProcess(command, 0, json.dumps(expected), "")

        with patch.object(bridge, "HELPER_PATH", helper), patch.object(
            bridge, "HELPER_STAMP_PATH", stamp
        ), patch.object(bridge.subprocess, "run", fake_run), patch.object(
            bridge, "_verify_helper_integrity"
        ):
            response = bridge.handle_request(
                request(["register-config", "--role", "client"], '{"nodes":[]}'),
                peer_uid=os.getuid(),
                expected_uid=os.getuid(),
            )

        assert response == expected
        assert captured["command"] == [str(helper), "register-config", "--role", "client"]
        assert captured["kwargs"]["input"] == '{"nodes":[]}'
        assert captured["kwargs"]["shell"] is False
        assert captured["kwargs"]["cwd"] == "/"
        assert captured["kwargs"]["timeout"] == bridge.HELPER_TIMEOUT_SECONDS


def test_socket_and_root_service_are_private_and_confined() -> None:
    socket_unit = SOCKET_UNIT.read_text(encoding="utf-8")
    service_unit = SERVICE_UNIT.read_text(encoding="utf-8")
    assert "ListenStream=/run/waterwall-manager-core-helper.sock" in socket_unit
    assert "SocketUser=waterwall-manager" in socket_unit
    assert "SocketGroup=waterwall-manager" in socket_unit
    assert "SocketMode=0600" in socket_unit
    assert "Accept=yes" in socket_unit
    assert "MaxConnections=4" in socket_unit
    assert "RemoveOnStop=true" in socket_unit
    assert "User=root" in service_unit
    assert "StandardInput=socket" in service_unit
    assert "StandardOutput=socket" in service_unit
    assert "NoNewPrivileges=true" in service_unit
    assert "ProtectSystem=strict" in service_unit
    assert "ReadWritePaths=/opt /etc /var/lib /var/log /run" in service_unit
    assert "ExecStart=/usr/local/libexec/waterwall-manager-core-bridge" in service_unit



def test_helper_installer_supports_helper_only_refresh_without_systemd_mutations() -> None:
    script = INSTALL_HELPER.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(INSTALL_HELPER)], check=True, timeout=5)
    assert '"$1" == "--helper-only"' in script
    assert 'source_files=("$HELPER_SOURCE")' in script
    helper_install = script.index('install_verified_executable "$HELPER_SOURCE"')
    helper_only_guard = script.index("if (( HELPER_ONLY == 1 )); then", helper_install)
    helper_only_exit = script.index("exit 0", helper_only_guard)
    bridge_install = script.index('install_verified_executable "$BRIDGE_SOURCE"', helper_only_exit)
    socket_enable = script.index('systemctl enable --now "$SOCKET_NAME"', bridge_install)
    assert helper_install < helper_only_guard < helper_only_exit < bridge_install < socket_enable
    assert "no Core service, systemd unit, socket, bridge or sudoers rule was changed" in script

def test_helper_installer_does_not_grant_panel_direct_sudo_access() -> None:
    script = INSTALL_HELPER.read_text(encoding="utf-8")
    subprocess.run(["bash", "-n", str(INSTALL_HELPER)], check=True, timeout=5)
    assert "waterwall-manager-core-helper.socket" in script
    assert "waterwall-manager-core-helper@.service" in script
    assert "systemctl enable --now" in script
    assert "SOCKET_UNIT_STAMP=" in script
    assert "SERVICE_UNIT_STAMP=" in script
    assert "installed systemd unit differs from its ownership stamp" in script
    assert "rm -f -- \"$LEGACY_SUDOERS\"" in script
    assert "LEGACY_SUDOERS_RULE=" in script
    assert "visudo -c >/dev/null" not in script
    assert script.index('visudo -c -f "$LEGACY_SUDOERS"') < script.index('rm -f -- "$LEGACY_SUDOERS"')
    assert "visudo -c -f \"$LEGACY_SUDOERS\"" in script


def test_bridge_accepts_only_bounded_read_only_capability_reports() -> None:
    payload = json.dumps({"node_types": ["TcpListener", "TcpConnector"]}, separators=(",", ":"))
    arguments, input_text = bridge._validate_request(request(["capabilities"], payload))
    assert arguments == ["capabilities"]
    assert input_text == payload

    invalid = [
        request(["capabilities"]),
        request(["capabilities", "--path", "/etc/passwd"], payload),
        request(["capabilities"], "{\"node_types\":[\"TcpListener\"],\"command\":\"id\"}"),
        request(["capabilities"], "{\"graphs\":[{\"nodes\":[{\"type\":\"TcpListener\"}]}]}"),
        request(["capabilities"], "x" * (bridge.MAX_MULTI_TUNNEL_INPUT_BYTES + 1)),
    ]
    for raw in invalid:
        try:
            bridge._validate_request(raw)
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError("invalid capability report requests must be rejected")


def test_bridge_accepts_only_fixed_multi_tunnel_v2_lifecycle_commands_with_private_token() -> None:
    candidate_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
    deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
    generation_id = "2a16d0ae-1a73-4c68-ae0c-570a9f3c4f30"
    manifest_sha256 = "a" * 64
    generation_sha256 = "b" * 64
    token = "A" * 43
    actions = (
        "commit-prepared-multi-tunnel",
        "verify-multi-tunnel-deployment",
        "activate-multi-tunnel-deployment",
        "probe-multi-tunnel-deployment-health",
        "rollback-multi-tunnel-deployment",
    )
    for action in actions:
        arguments = [
            action,
            "--candidate-id", candidate_id,
            "--deployment-id", deployment_id,
            "--generation-id", generation_id,
            "--manifest-sha256", manifest_sha256,
            "--generation-sha256", generation_sha256,
            "server",
        ]
        validated, input_text = bridge._validate_request(request(arguments, token))
        assert validated == arguments
        assert input_text == token
        assert token not in " ".join(validated)

    invalid = [
        ["commit-prepared-multi-tunnel", "--candidate-id", "../candidate", "--deployment-id", deployment_id, "--generation-id", generation_id, "--manifest-sha256", manifest_sha256, "--generation-sha256", generation_sha256, "server"],
        ["activate-multi-tunnel-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, "--generation-id", generation_id, "--manifest-sha256", manifest_sha256, "--generation-sha256", generation_sha256, "admin"],
        ["rollback-multi-tunnel-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, "--generation-id", generation_id, "--manifest-sha256", "bad", "--generation-sha256", generation_sha256, "server"],
        ["rollback-multi-tunnel-deployment", "--candidate-id", candidate_id, "--deployment-id", deployment_id, "--generation-id", generation_id, "--manifest-sha256", manifest_sha256, "--generation-sha256", generation_sha256, "server", "extra"],
    ]
    for arguments in invalid:
        try:
            bridge._validate_request(request(arguments, token))
        except bridge.BridgeError:
            pass
        else:
            raise AssertionError(f"invalid v2 lifecycle helper arguments were accepted: {arguments!r}")


if __name__ == "__main__":
    test_bridge_accepts_only_fixed_core_lifecycle_actions()
    test_bridge_accepts_only_bounded_read_only_capability_reports()
    test_bridge_accepts_only_exact_read_only_get_tunnel_command()
    test_bridge_accepts_only_fixed_multi_tunnel_v2_lifecycle_commands_with_private_token()
    test_bridge_rejects_shells_unknown_actions_and_unexpected_arguments()
    test_bridge_rejects_oversized_and_malformed_requests()
    test_bridge_checks_peer_uid_before_executing_helper()
    test_bridge_reads_peer_uid_from_unix_socket_credentials()
    test_bridge_limits_private_tokens_to_fixed_size()
    test_bridge_accepts_only_fixed_agent_listener_service_actions()
    test_bridge_verifies_the_manager_owned_agent_listener_unit()
    test_bridge_controls_only_the_fixed_agent_listener_unit_without_a_shell()
    test_bridge_verifies_root_owned_helper_and_integrity_stamp()
    test_bridge_runs_only_the_root_owned_helper_without_a_shell()
    test_socket_and_root_service_are_private_and_confined()
    test_helper_installer_supports_helper_only_refresh_without_systemd_mutations()
    test_helper_installer_does_not_grant_panel_direct_sudo_access()
    print("Core lifecycle bridge tests passed.")
