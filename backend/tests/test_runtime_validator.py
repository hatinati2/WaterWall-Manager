import base64
import json
from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import auth, runtime_validator
from waterwall_manager.main import app

client = TestClient(app)
PANEL_PATH = "/abcdefghijklmnopqrstuvwxyz123456"


def login_api(monkeypatch):
    password = "local-test-admin-password"
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_USERNAME", "admin_test")
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", auth.hash_password(password))
    monkeypatch.setenv("WATERWALL_MANAGER_BASE_PATH", PANEL_PATH)
    monkeypatch.setenv(
        "WATERWALL_MANAGER_SESSION_SECRET",
        base64.urlsafe_b64encode(b"v" * 48).decode("ascii"),
    )
    client.cookies.clear()
    response = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_test", "password": password},
    )
    assert response.status_code == 200
    return response.json()["csrf_token"]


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
        "probe_waterwall_binary",
        lambda: (_ for _ in ()).throw(AssertionError("binary probe must not run")),
    )

    result = runtime_validator.validate_runtime_pair(body)

    assert result["status"] == "graph_validation_failed"
    assert result["client"] is None
    assert result["errors"]


def test_missing_waterwall_binary_is_reported_without_sandbox(monkeypatch) -> None:
    monkeypatch.setattr(runtime_validator, "probe_waterwall_binary", lambda: {"status": "not_found"})

    result = runtime_validator.validate_runtime_pair(pair_body())

    assert result["status"] == "runtime_unavailable"
    assert result["available"] is False


def test_missing_bubblewrap_has_no_unsandboxed_fallback(monkeypatch) -> None:
    monkeypatch.setattr(
        runtime_validator,
        "probe_waterwall_binary",
        lambda: {
            "status": "ready",
            "binary": {"path": "/usr/bin/Waterwall"},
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
        "probe_waterwall_binary",
        lambda: {
            "status": "ready",
            "binary": {"path": "/usr/bin/Waterwall"},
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
        "probe_waterwall_binary",
        lambda: {
            "status": "ready",
            "binary": {"path": "/usr/bin/Waterwall"},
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


def test_stage_writes_only_private_temp_files(tmp_path) -> None:
    config = graph("staged", 1080)
    etc = runtime_validator._write_stage(tmp_path, config)

    assert json.loads((tmp_path / "nodes.json").read_text()) == config
    assert json.loads((tmp_path / "core.json").read_text())["misc"]["splice"] is False
    assert (tmp_path / "core.json").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "nodes.json").stat().st_mode & 0o777 == 0o600
    assert (etc / "resolv.conf").read_text() == "nameserver 127.0.0.1\n"


def test_api_accepts_only_config_objects_and_returns_unavailable_without_host_binary(monkeypatch) -> None:
    csrf = login_api(monkeypatch)
    monkeypatch.setattr(
        runtime_validator,
        "probe_waterwall_binary",
        lambda: {"status": "not_found"},
    )

    response = client.post(
        f"{PANEL_PATH}/api/runtime/validate-pair",
        json={
            **pair_body(),
            "binary_path": "/tmp/attacker-binary",
            "command": "run arbitrary shell",
        },
        headers={"x-csrf-token": csrf},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "runtime_unavailable"
    assert response.json()["client"] is None


def test_api_rejects_non_object_configs(monkeypatch) -> None:
    csrf = login_api(monkeypatch)
    response = client.post(
        f"{PANEL_PATH}/api/runtime/validate-pair",
        json={"client_config": [], "server_config": graph("server", 9443)},
        headers={"x-csrf-token": csrf},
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
