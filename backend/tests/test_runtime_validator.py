import json
import os
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import runtime_validator
from waterwall_manager.main import app

client = TestClient(app)
def graph(name: str, listener_port: int) -> dict:
    return {
        "name": name,
        "author": "test",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "listener",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": listener_port},
                "next": "connector",
            },
            {
                "name": "connector",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 443},
            },
        ],
    }


def pair_body() -> dict:
    return {
        "client_config": graph("client", 1080),
        "server_config": graph("server", 9443),
    }


def test_sandbox_prefix_has_no_host_network_or_host_root_bind(tmp_path) -> None:
    command = runtime_validator._bwrap_prefix(
        Path("/usr/bin/bwrap"),
        Path("/usr/bin/Waterwall"),
        tmp_path,
        tmp_path,
    )

    assert "--unshare-all" in command
    assert "--cap-drop" in command
    assert "ALL" in command
    assert "--ro-bind" in command
    assert "/proc/sys" in command
    assert not any(
        command[index] == "--bind" and command[index + 1] == "/"
        for index in range(len(command) - 1)
    )
    assert str(tmp_path) in command


def test_validator_uses_only_manager_owned_runtime_probe() -> None:
    assert hasattr(runtime_validator, "probe_manager_owned_waterwall_binary")
    assert not hasattr(runtime_validator, "probe_waterwall_binary")


def test_system_mount_args_preserves_merged_usr_symlinks() -> None:
    args = runtime_validator._system_mount_args()
    for mount_point in runtime_validator.SYSTEM_MOUNT_POINTS:
        source = Path(mount_point)
        if source.is_symlink():
            expected = ["--symlink", os.readlink(source), mount_point]
            assert any(
                args[index:index + len(expected)] == expected
                for index in range(len(args) - len(expected) + 1)
            ), f"{mount_point} must retain its symlink in the sandbox"


def test_manager_service_allows_sandbox_namespaces_and_proc_mounts() -> None:
    repository_root = Path(__file__).resolve().parents[2]
    unit_path = repository_root / "deploy/systemd/waterwall-manager.service"
    unit_text = unit_path.read_text(encoding="utf-8")
    family_line = next(
        line for line in unit_text.splitlines()
        if line.startswith("RestrictAddressFamilies=")
    )

    allowed_families = set(family_line.partition("=")[2].split())
    assert {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"} <= allowed_families
    assert "ProtectKernelTunables=true" not in unit_text


def test_staged_preflight_checks_full_mounts_and_binary_inside_bubblewrap(tmp_path, monkeypatch) -> None:
    calls = []
    binary = Path("/opt/waterwall-manager-core/releases/test/Waterwall")
    bwrap = Path("/usr/bin/bwrap")
    sandbox_etc = tmp_path / "sandbox-etc"
    sandbox_etc.mkdir()

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[-2:] == ["--", "/usr/bin/true"]:
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
        assert command[-3:] == ["--", str(binary), "--version"]
        return subprocess.CompletedProcess(command, 0, stdout=b"Waterwall version 1.6.2\n", stderr=b"")

    monkeypatch.setattr(runtime_validator.subprocess, "run", fake_run)

    result = runtime_validator._run_staged_sandbox_preflight(
        binary,
        bwrap,
        tmp_path,
        sandbox_etc,
    )

    assert result is None
    assert len(calls) == 2
    for command in calls:
        assert "--unshare-all" in command
        assert "--chdir" in command
        assert "/work" in command
        assert str(tmp_path) in command
        assert "/work/sandbox-etc/passwd" in command
    assert calls[0][-2:] == ["--", "/usr/bin/true"]
    assert calls[1][-3:] == ["--", str(binary), "--version"]


def test_staged_preflight_classifies_bwrap_mount_failure_without_echoing_stderr(tmp_path, monkeypatch) -> None:
    secret = "PRIVATE-MOUNT-DETAIL"

    def failed_mount(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            1,
            stdout=b"",
            stderr=f"bwrap: Can't mount {secret}: Operation not permitted".encode(),
        )

    monkeypatch.setattr(runtime_validator.subprocess, "run", failed_mount)

    result = runtime_validator._run_staged_sandbox_preflight(
        Path("/usr/bin/Waterwall"),
        Path("/usr/bin/bwrap"),
        tmp_path,
        tmp_path,
    )

    assert result is not None
    assert result["status"] == "sandbox_execution_failed"
    assert result["startup_stage"] == "sandbox_filesystem_preflight"
    assert result["diagnostic_code"] == "sandbox_namespace_or_mount_denied"
    assert secret not in json.dumps(result)
    assert "Operation not permitted" not in json.dumps(result)


def test_staged_preflight_reports_binary_failure_after_filesystem_passes(tmp_path, monkeypatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[-2:] == ["--", "/usr/bin/true"]:
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
        return subprocess.CompletedProcess(
            command,
            127,
            stdout=b"",
            stderr=b"error while loading shared libraries: libexample.so",
        )

    monkeypatch.setattr(runtime_validator.subprocess, "run", fake_run)

    result = runtime_validator._run_staged_sandbox_preflight(
        Path("/opt/waterwall-manager-core/releases/test/Waterwall"),
        Path("/usr/bin/bwrap"),
        tmp_path,
        tmp_path,
    )

    assert result is not None
    assert result["startup_stage"] == "sandbox_binary_preflight"
    assert result["diagnostic_code"] == "sandbox_binary_dependency_missing"
    assert len(calls) == 2
    assert "libexample.so" not in json.dumps(result)


def test_run_one_config_stops_when_staged_preflight_fails(monkeypatch) -> None:
    failure = {
        "status": "sandbox_execution_failed",
        "exit_code": 1,
        "startup_marker_seen": False,
        "duration_ms": 10,
        "output_truncated": False,
        "startup_stage": "sandbox_filesystem_preflight",
        "diagnostic_code": "sandbox_namespace_or_mount_denied",
        "diagnostic_message": "safe failure",
        "message": "safe failure",
    }
    monkeypatch.setattr(runtime_validator, "_run_staged_sandbox_preflight", lambda *_: failure)
    monkeypatch.setattr(
        runtime_validator,
        "_monitor_startup",
        lambda *_: (_ for _ in ()).throw(AssertionError("WaterWall config must not run after a failed preflight")),
    )

    result = runtime_validator._run_one_config(
        Path("/usr/bin/Waterwall"),
        Path("/usr/bin/bwrap"),
        graph("staged", 1080),
    )

    assert result == failure


def test_sandbox_does_not_run_on_non_linux(monkeypatch) -> None:
    monkeypatch.setattr(runtime_validator.sys, "platform", "win32")

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "unavailable"
    assert result["available"] is False


def test_invalid_graph_is_rejected_before_probe_or_sandbox(monkeypatch) -> None:
    body = pair_body()
    body["client_config"]["nodes"][0]["next"] = "missing"
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: (_ for _ in ()).throw(AssertionError("binary probe must not run")),
    )

    result = runtime_validator.validate_runtime_pair(body)

    assert result["status"] == "graph_validation_failed"
    assert result["client"] is None
    assert result["errors"]


def test_missing_manager_owned_core_is_reported_without_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(runtime_validator, "probe_manager_owned_waterwall_binary", lambda: {"status": "not_found"})

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "runtime_unavailable"
    assert result["available"] is False


def test_missing_binary_fingerprint_stops_before_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall"},
            "probe": {"version": "1.46.96"},
        },
    )
    monkeypatch.setattr(
        runtime_validator,
        "_find_bwrap",
        lambda: (_ for _ in ()).throw(AssertionError("sandbox must not start without an exact build fingerprint")),
    )

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "runtime_fingerprint_unavailable"
    assert result["available"] is False
    assert result["client"] is None
    assert result["server"] is None


def test_missing_bubblewrap_has_no_unsandboxed_fallback(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall", "sha256": "a" * 64},
            "probe": {"version": "1.46.9"},
        },
    )
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: None)

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "sandbox_unavailable"
    assert result["available"] is False
    assert result["client"] is None


def test_failed_namespace_smoke_test_stops_before_running_waterwall(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall", "sha256": "a" * 64},
            "probe": {"version": "1.46.9"},
        },
    )
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: False)
    monkeypatch.setattr(
        runtime_validator,
        "_run_one_config",
        lambda *_: (_ for _ in ()).throw(AssertionError("runtime must not run")),
    )

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "sandbox_unavailable"
    assert result["client"] is None


def test_passed_sandbox_smoke_runs_both_configs_and_returns_no_config_secrets(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall", "sha256": "a" * 64},
            "probe": {"version": "1.46.96"},
        },
    )
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: True)
    calls = []

    def successful_run(binary, bwrap, config):
        calls.append((binary, bwrap, config))
        return {
            "status": "startup_window_passed",
            "exit_code": None,
            "startup_marker_seen": True,
            "duration_ms": 1200,
            "output_truncated": False,
            "message": "passed",
        }

    monkeypatch.setattr(runtime_validator, "_run_one_config", successful_run)
    body = pair_body()
    body["client_config"]["nodes"][0]["settings"]["secret"] = "must-not-appear"

    result = runtime_validator.validate_runtime_pair(body)

    assert result["status"] == "startup_window_passed"
    assert len(calls) == 2
    assert "must-not-appear" not in json.dumps(result)
    assert result["isolation"]["network"].startswith("isolated")
    evidence = result["capability_probe"]
    assert evidence["status"] == "graph_startup_observed"
    assert evidence["method"] == "isolated_graph_startup"
    assert evidence["waterwall_version"] == "1.46.96"
    assert evidence["core_build_fingerprint"] == {
        "algorithm": "sha256",
        "binary_sha256": "a" * 64,
        "waterwall_version": "1.46.96",
        "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
    }
    assert result["core_build_fingerprint"] == evidence["core_build_fingerprint"]
    assert evidence["endpoints"]["client"]["graph_startup_observed"] is True
    assert evidence["endpoints"]["client"]["node_type_evidence"] == [
        {
            "node_type": "TcpConnector",
            "status": "observed_in_combined_graph_startup",
            "method": "combined_graph_startup",
            "independently_validated": False,
        },
        {
            "node_type": "TcpListener",
            "status": "observed_in_combined_graph_startup",
            "method": "combined_graph_startup",
            "independently_validated": False,
        },
    ]
    assert evidence["endpoints"]["client"]["node_types_in_graph"] == ["TcpConnector", "TcpListener"]
    assert evidence["endpoints"]["server"]["node_types_in_graph"] == ["TcpConnector", "TcpListener"]
    assert result["sandbox_runtime_probe"] is None
    assert "password" not in json.dumps(evidence).lower()
    assert "settings" not in json.dumps(evidence).lower()


def test_failed_endpoint_runs_loopback_waterwall_bootstrap_probe_in_same_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall", "sha256": "a" * 64},
            "probe": {"version": "1.6.2"},
        },
    )
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: True)
    calls = []

    def failed_endpoints_then_passed_bootstrap(binary, bwrap, config):
        calls.append(config)
        if config["name"] == "manager-runtime-bootstrap-probe":
            return {
                "status": "startup_window_passed",
                "exit_code": None,
                "startup_marker_seen": True,
                "duration_ms": 1200,
                "output_truncated": False,
                "diagnostic_code": "none",
                "diagnostic_message": "passed",
                "message": "passed",
            }
        return {
            "status": "runtime_exited_before_startup",
            "exit_code": 1,
            "startup_marker_seen": False,
            "duration_ms": 14,
            "output_truncated": False,
            "diagnostic_code": "runtime_startup_failed",
            "diagnostic_message": "safe failure",
            "message": "failed",
        }

    monkeypatch.setattr(runtime_validator, "_run_one_config", failed_endpoints_then_passed_bootstrap)

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "rejected"
    assert [item["name"] for item in calls] == [
        "client",
        "server",
        "manager-runtime-bootstrap-probe",
    ]
    assert result["sandbox_runtime_probe"]["status"] == "startup_window_passed"
    probe_nodes = result["sandbox_runtime_probe"]
    assert "private" not in json.dumps(probe_nodes).lower()
    bootstrap_graph = calls[2]
    assert bootstrap_graph["nodes"][0]["settings"] == {"address": "127.0.0.1", "port": 29999}
    assert bootstrap_graph["nodes"][1]["settings"] == {"address": "127.0.0.1", "port": 29998}


def test_capability_evidence_is_not_confirmed_when_one_graph_fails(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {
            "status": "ready",
            "platform": {"system": "Linux", "machine": "x86_64", "python_platform": "linux"},
            "binary": {"path": "/usr/bin/Waterwall", "sha256": "a" * 64},
            "probe": {"version": "1.46.96"},
        },
    )
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: True)
    calls = iter(["startup_window_passed", "runtime_exited_before_startup", "startup_window_passed"])

    def mixed_run(*_args):
        status = next(calls)
        return {
            "status": status,
            "exit_code": 1 if status != "startup_window_passed" else None,
            "startup_marker_seen": status == "startup_window_passed",
            "duration_ms": 100,
            "output_truncated": False,
            "message": status,
        }

    monkeypatch.setattr(runtime_validator, "_run_one_config", mixed_run)
    result = runtime_validator.validate_runtime_pair(pair_body())

    evidence = result["capability_probe"]
    assert result["status"] == "rejected"
    assert evidence["status"] == "not_confirmed"
    assert evidence["endpoints"]["client"]["graph_startup_observed"] is True
    assert evidence["endpoints"]["server"]["graph_startup_observed"] is False
    assert evidence["endpoints"]["server"]["node_types_in_graph"] == ["TcpConnector", "TcpListener"]
    assert all(
        item["status"] == "observed_in_combined_graph_startup" and item["independently_validated"] is False
        for item in evidence["endpoints"]["client"]["node_type_evidence"]
    )
    assert all(
        item["status"] == "not_confirmed" and item["independently_validated"] is False
        for item in evidence["endpoints"]["server"]["node_type_evidence"]
    )


def test_node_type_evidence_uses_only_sanitized_type_labels() -> None:
    config = {
        "nodes": [
            {"type": "TcpListener", "name": "credential-bearing-name", "settings": {"password": "secret"}},
            {"type": "TcpListener"},
            {"type": "Bad type"},
            {"type": "A" * 65},
            {"type": 42},
        ]
    }

    labels, truncated = runtime_validator._safe_node_type_labels(config)

    assert labels == ["TcpListener"]
    assert truncated is False

    oversized = {"nodes": [{"type": f"Node{index}"} for index in range(300)]}
    bounded_labels, was_truncated = runtime_validator._safe_node_type_labels(oversized)
    assert len(bounded_labels) == runtime_validator.MAX_REPORTED_NODE_TYPES
    assert was_truncated is True


def test_stage_writes_only_private_temp_files(tmp_path) -> None:
    config = graph("staged", 1080)
    etc = runtime_validator._write_stage(tmp_path, config)

    assert json.loads((tmp_path / "nodes.json").read_text()) == config
    assert json.loads((tmp_path / "core.json").read_text())["misc"]["splice"] is False
    assert (tmp_path / "core.json").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "nodes.json").stat().st_mode & 0o777 == 0o600
    assert (etc / "resolv.conf").read_text() == "nameserver 127.0.0.1\n"


def test_api_accepts_only_config_objects_and_returns_unavailable_without_manager_owned_core(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: {"status": "not_found"},
    )

    response = client.post(
        "/api/runtime/validate-pair",
        json={
            **pair_body(),
            "binary_path": "/tmp/attacker-binary",
            "command": "run arbitrary shell",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "runtime_unavailable"
    assert response.json()["client"] is None


def test_api_rejects_non_object_configs() -> None:
    response = client.post(
        "/api/runtime/validate-pair",
        json={"client_config": [], "server_config": graph("server", 9443)},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "invalid_request"


def test_monitor_confirms_marker_then_stops_the_process(tmp_path, monkeypatch) -> None:
    runner = tmp_path / "fake-waterwall"
    runner.write_text(
        "#!/bin/sh\nprintf 'Core: starting workers ...\\\\n'\nsleep 4\n",
        encoding="utf-8",
    )
    runner.chmod(0o700)
    monkeypatch.setattr(runtime_validator, "STARTUP_TIMEOUT", 1.0)
    monkeypatch.setattr(runtime_validator, "POST_STARTUP_GRACE", 0.05)

    result = runtime_validator._monitor_startup([str(runner)])

    assert result["status"] == "startup_window_passed"
    assert result["startup_marker_seen"] is True


def test_monitor_marks_missing_startup_marker_inconclusive(tmp_path, monkeypatch) -> None:
    runner = tmp_path / "slow-waterwall"
    runner.write_text("#!/bin/sh\nsleep 4\n", encoding="utf-8")
    runner.chmod(0o700)
    monkeypatch.setattr(runtime_validator, "STARTUP_TIMEOUT", 0.1)

    result = runtime_validator._monitor_startup([str(runner)])

    assert result["status"] == "startup_not_confirmed"
    assert result["startup_marker_seen"] is False


def test_manager_service_allows_netlink_for_bubblewrap() -> None:
    repository_root = Path(__file__).resolve().parents[2]
    unit_path = repository_root / "deploy/systemd/waterwall-manager.service"
    unit_text = unit_path.read_text(encoding="utf-8")
    family_line = next(
        line for line in unit_text.splitlines()
        if line.startswith("RestrictAddressFamilies=")
    )

    allowed_families = set(family_line.partition("=")[2].split())
    assert {"AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"} <= allowed_families


def test_safe_runtime_diagnostic_classifies_config_parse_failure_without_echoing_logs() -> None:
    secret = "never-return-this-password"
    output = (
        "Starting Waterwall version 1.6.2\n"
        "Parsing core settings complete\n"
        "Core: begin parsing config file \"nodes.json\"\n"
        f"JSON Error: rejected input containing {secret}\n"
    ).encode()

    diagnostic = runtime_validator._safe_startup_diagnostic(output, "runtime_exited_before_startup")

    assert diagnostic["startup_stage"] == "node_config_parse"
    assert diagnostic["diagnostic_code"] == "node_config_parse_failed"
    assert "rejected the generated node configuration" in diagnostic["diagnostic_message"]
    assert secret not in json.dumps(diagnostic)
    assert "JSON Error" not in json.dumps(diagnostic)


def test_safe_runtime_diagnostic_identifies_unavailable_node_type() -> None:
    output = b"NodeBuilder: unsupported node type EncryptionClient"

    diagnostic = runtime_validator._safe_startup_diagnostic(output, "runtime_exited_before_startup")

    assert diagnostic["diagnostic_code"] == "node_type_unavailable"
    assert "did not recognize" in diagnostic["diagnostic_message"]


def test_safe_runtime_diagnostic_identifies_graph_build_failure() -> None:
    output = (
        b"Starting Waterwall version 1.6.2\n"
        b"Parsing core settings complete\n"
        b"Core: parsing config file \"nodes.json\" complete\n"
    )

    diagnostic = runtime_validator._safe_startup_diagnostic(output, "runtime_exited_before_startup")

    assert diagnostic["startup_stage"] == "node_graph_build_or_start"
    assert diagnostic["diagnostic_code"] == "node_graph_start_failed"


def test_safe_runtime_diagnostic_does_not_return_untrusted_process_output() -> None:
    secret = "do-not-leak"
    output = f"Unclassified WaterWall failure {secret}".encode()

    diagnostic = runtime_validator._safe_startup_diagnostic(output, "runtime_exited_before_startup")

    assert diagnostic["diagnostic_code"] == "runtime_startup_failed"
    assert secret not in json.dumps(diagnostic)
    assert "Unclassified" not in json.dumps(diagnostic)


def test_safe_runtime_diagnostic_has_explicit_timeout_status() -> None:
    diagnostic = runtime_validator._safe_startup_diagnostic(b"", "startup_not_confirmed")

    assert diagnostic["diagnostic_code"] == "startup_marker_timeout"
    assert diagnostic["startup_stage"] == "binary_or_core_settings_initialization"


def test_safe_runtime_diagnostic_identifies_global_state_initialization_failures_without_logs() -> None:
    cases = [
        (
            "Failed to initialize the operating-system secure random provider",
            "core_secure_random_init_failed",
        ),
        (
            "Failed to initialize process fast-random state",
            "core_fast_random_init_failed",
        ),
        (
            "Failed to initialize cryptography: backend detail contains PRIVATE-MATERIAL",
            "core_crypto_backend_init_failed",
        ),
        (
            "Failed to initialize c-ares: backend detail contains PRIVATE-MATERIAL",
            "core_dns_library_init_failed",
        ),
        (
            "GlobalState: failed to construct internal logger",
            "core_logger_init_failed",
        ),
        (
            "GlobalState: failed to construct mandatory manager metadata",
            "core_worker_or_manager_init_failed",
        ),
        (
            "lwIP initialization failed",
            "core_network_stack_init_failed",
        ),
    ]

    for raw_message, expected_code in cases:
        diagnostic = runtime_validator._safe_startup_diagnostic(
            raw_message.encode(),
            "runtime_exited_before_startup",
        )
        serialized = json.dumps(diagnostic)
        assert diagnostic["startup_stage"] == "global_state_initialization"
        assert diagnostic["diagnostic_code"] == expected_code
        assert "PRIVATE-MATERIAL" not in serialized
        assert raw_message not in serialized


def test_safe_runtime_diagnostic_identifies_worker_and_signal_initialization_failures_without_logs() -> None:
    cases = [
        (
            "Worker 0: failed to construct WIO/context/message/timer pool metadata",
            "core_worker_or_manager_init_failed",
        ),
        (
            "Worker 0: failed to construct buffer-pool metadata",
            "core_worker_or_manager_init_failed",
        ),
        (
            "Worker 0 failed to initialize async DNS resolver: PRIVATE-MATERIAL",
            "core_dns_resolver_init_failed",
        ),
        (
            "Worker 0: message admission could not be opened from the initialized state",
            "core_worker_or_manager_init_failed",
        ),
        (
            "Failed to create shutdown self-pipe!",
            "core_signal_manager_init_failed",
        ),
        (
            "Error setting SIGTERM signal handler",
            "core_signal_manager_init_failed",
        ),
    ]

    for raw_message, expected_code in cases:
        diagnostic = runtime_validator._safe_startup_diagnostic(
            raw_message.encode(),
            "runtime_exited_before_startup",
        )
        serialized = json.dumps(diagnostic)
        assert diagnostic["startup_stage"] == "global_state_initialization"
        assert diagnostic["diagnostic_code"] == expected_code
        assert "PRIVATE-MATERIAL" not in serialized
        assert raw_message not in serialized


def test_safe_runtime_diagnostic_identifies_cpu_and_cli_startup_guards() -> None:
    cpu = runtime_validator._safe_startup_diagnostic(
        b"Waterwall version 1.6.2\\nThis Waterwall binary was built for a newer x86-64 CPU than this machine/OS exposes.",
        "runtime_exited_before_startup",
    )
    cli = runtime_validator._safe_startup_diagnostic(
        b'Invalid command-line argument "secret-path"',
        "runtime_exited_before_startup",
    )

    assert cpu["startup_stage"] == "cpu_feature_check"
    assert cpu["diagnostic_code"] == "cpu_instruction_set_unavailable"
    assert "secret-path" not in json.dumps(cli)
    assert cli["startup_stage"] == "command_line_parse"
    assert cli["diagnostic_code"] == "core_cli_arguments_rejected"


def test_safe_runtime_diagnostic_distinguishes_empty_early_exit_from_bad_node_config() -> None:
    diagnostic = runtime_validator._safe_startup_diagnostic(
        b"",
        "runtime_exited_before_startup",
    )

    assert diagnostic["startup_stage"] == "binary_or_core_settings_initialization"
    assert diagnostic["diagnostic_code"] == "startup_early_exit_unclassified"
    assert "does not establish" in diagnostic["diagnostic_message"]


def test_safe_runtime_diagnostic_identifies_core_settings_parser_failure() -> None:
    secret = "never-return-this-core-json-value"
    output = f'CoreSettings: "misc.ram-profile" rejected {secret}'.encode()

    diagnostic = runtime_validator._safe_startup_diagnostic(
        output,
        "runtime_exited_before_startup",
    )

    assert diagnostic["startup_stage"] == "core_settings_parse"
    assert diagnostic["diagnostic_code"] == "core_settings_rejected"
    assert secret not in json.dumps(diagnostic)
    assert "CoreSettings:" not in json.dumps(diagnostic)



def _multi_runtime_items():
    first = graph("telegram", 1080)
    second = graph("service-b", 1081)
    first["nodes"][0]["name"] = "private-node-name-must-not-leak"
    return [
        {
            "name": "Telegram",
            "tunnel_id": "00000000-0000-4000-8000-000000000001",
            "config": first,
        },
        {
            "name": "Service B",
            "tunnel_id": "00000000-0000-4000-8000-000000000002",
            "config": second,
        },
    ]


def _runtime_probe(*, digest: str = "a" * 64, version: str = "1.46.96"):
    return {
        "status": "ready",
        "platform": {
            "system": "Linux",
            "machine": "x86_64",
            "python_platform": "linux",
        },
        "binary": {"path": "/opt/waterwall-manager-core/current/Waterwall", "sha256": digest},
        "probe": {"version": version},
    }


def test_multi_tunnel_stage_uses_private_graph_files_and_exact_multi_config_wrapper(tmp_path):
    items = _multi_runtime_items()
    sandbox_etc = runtime_validator._write_multi_tunnel_stage(tmp_path, items)

    wrapper = json.loads((tmp_path / "core.json").read_text(encoding="utf-8"))
    expected_paths = [
        "tunnels/00000000-0000-4000-8000-000000000001.json",
        "tunnels/00000000-0000-4000-8000-000000000002.json",
    ]
    assert wrapper["configs"] == expected_paths
    assert wrapper["log"]["path"] == "/tmp/ww-manager-logs/"
    assert wrapper["misc"] == {
        "workers": 1,
        "ram-profile": "minimal",
        "splice": False,
        "tcp-tune": False,
        "try-enabling-bbr": False,
    }
    assert not (tmp_path / "nodes.json").exists()
    assert (tmp_path / "libs").is_dir()
    assert sandbox_etc.is_dir()
    for entry, relative in zip(items, expected_paths, strict=True):
        path = tmp_path / relative
        assert path.stat().st_mode & 0o777 == 0o600
        assert json.loads(path.read_text(encoding="utf-8")) == entry["config"]
    assert wrapper["configs"] == sorted(wrapper["configs"])


def test_multi_tunnel_runtime_validation_is_bound_to_exact_binary_and_combined_graph(monkeypatch):
    items = _multi_runtime_items()
    calls = []
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: _runtime_probe(),
    )
    monkeypatch.setattr(runtime_validator, "_safe_executable", lambda path: path)
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: True)

    def fake_run(binary, bwrap, tunnels):
        calls.append((binary, bwrap, tunnels))
        return {
            "status": "startup_window_passed",
            "exit_code": None,
            "startup_marker_seen": True,
            "duration_ms": 1250,
            "output_truncated": False,
            "startup_stage": "socket_manager_startup",
            "diagnostic_code": "none",
            "diagnostic_message": "passed",
            "message": "passed",
        }

    monkeypatch.setattr(runtime_validator, "_run_multi_tunnel_generation", fake_run)
    result = runtime_validator.validate_runtime_multi_tunnel(
        items,
        expected_waterwall_version="1.46.96",
        expected_binary_sha256="a" * 64,
    )

    assert result["status"] == "startup_window_passed"
    assert result["available"] is True
    assert result["runtime_validation_attempted"] is True
    assert result["runtime_validation_performed"] is True
    assert result["runtime_validation_passed"] is True
    assert result["tunnel_count"] == 2
    assert result["waterwall_version"] == "1.46.96"
    assert result["core_build_fingerprint"]["binary_sha256"] == "a" * 64
    assert len(calls) == 1
    assert calls[0][0] == Path("/opt/waterwall-manager-core/current/Waterwall")
    assert [item["tunnel_id"] for item in calls[0][2]] == [
        item["tunnel_id"] for item in items
    ]
    assert [item["startup_status"] for item in result["tunnels"]] == [
        "observed_in_combined_generation_startup",
        "observed_in_combined_generation_startup",
    ]
    assert all(item["independently_validated"] is False for item in result["tunnels"])
    assert "private-node-name-must-not-leak" not in json.dumps(result)
    assert "settings" not in json.dumps(result)


def test_multi_tunnel_runtime_fingerprint_mismatch_stops_before_bubblewrap(monkeypatch):
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: _runtime_probe(digest="b" * 64),
    )
    monkeypatch.setattr(
        runtime_validator,
        "_find_bwrap",
        lambda: (_ for _ in ()).throw(AssertionError("sandbox must not be used")),
    )
    monkeypatch.setattr(
        runtime_validator,
        "_run_multi_tunnel_generation",
        lambda *_: (_ for _ in ()).throw(AssertionError("config must not be run")),
    )

    result = runtime_validator.validate_runtime_multi_tunnel(
        _multi_runtime_items(),
        expected_waterwall_version="1.46.96",
        expected_binary_sha256="a" * 64,
    )

    assert result["status"] == "runtime_fingerprint_mismatch"
    assert result["runtime_validation_attempted"] is False
    assert result["runtime_validation_performed"] is False
    assert result["runtime_validation_passed"] is False


def test_multi_tunnel_runtime_rejects_build_change_during_sandbox_startup(monkeypatch):
    probes = iter([
        _runtime_probe(digest="a" * 64),
        _runtime_probe(digest="b" * 64),
    ])
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: next(probes),
    )
    monkeypatch.setattr(runtime_validator, "_safe_executable", lambda path: path)
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: Path("/usr/bin/bwrap"))
    monkeypatch.setattr(runtime_validator, "_sandbox_smoke_test", lambda *_: True)
    monkeypatch.setattr(
        runtime_validator,
        "_run_multi_tunnel_generation",
        lambda *_: {"status": "startup_window_passed", "startup_marker_seen": True},
    )

    result = runtime_validator.validate_runtime_multi_tunnel(
        _multi_runtime_items(),
        expected_waterwall_version="1.46.96",
        expected_binary_sha256="a" * 64,
    )

    assert result["status"] == "runtime_fingerprint_changed"
    assert result["runtime_validation_performed"] is True
    assert result["runtime_validation_passed"] is False


def test_multi_tunnel_runtime_rejects_invalid_graph_without_probing_binary(monkeypatch):
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: (_ for _ in ()).throw(AssertionError("invalid graph must be rejected before binary probe")),
    )
    items = _multi_runtime_items()
    items[1]["config"]["nodes"] = []

    result = runtime_validator.validate_runtime_multi_tunnel(
        items,
        expected_waterwall_version="1.46.96",
        expected_binary_sha256="a" * 64,
    )

    assert result["status"] == "graph_validation_failed"
    assert result["runtime_validation_attempted"] is False
    assert result["tunnel_count"] == 0


def test_multi_tunnel_runtime_requires_bubblewrap_and_has_no_unsandboxed_fallback(monkeypatch):
    monkeypatch.setattr(
        runtime_validator,
        "probe_manager_owned_waterwall_binary",
        lambda: _runtime_probe(),
    )
    monkeypatch.setattr(runtime_validator, "_safe_executable", lambda path: path)
    monkeypatch.setattr(runtime_validator, "_find_bwrap", lambda: None)
    monkeypatch.setattr(
        runtime_validator,
        "_run_multi_tunnel_generation",
        lambda *_: (_ for _ in ()).throw(AssertionError("unsandboxed fallback is forbidden")),
    )

    result = runtime_validator.validate_runtime_multi_tunnel(
        _multi_runtime_items(),
        expected_waterwall_version="1.46.96",
        expected_binary_sha256="a" * 64,
    )

    assert result["status"] == "sandbox_unavailable"
    assert result["runtime_validation_attempted"] is False
    assert result["runtime_validation_performed"] is False

