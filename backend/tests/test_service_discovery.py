from __future__ import annotations

import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import service_discovery
from waterwall_manager.main import app

client = TestClient(app)


def completed(
    stdout: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["systemctl"],
        returncode=returncode,
        stdout=stdout,
        stderr="",
    )


def test_discovery_reads_matching_service_properties_without_executing_execstart(
    monkeypatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(
        systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        if args[0] == "list-units":
            return completed(
                "waterwall.service loaded active running WaterWall core tunnel\n"
            )
        if args[0] == "list-unit-files":
            return completed("waterwall.service enabled enabled\n")
        if args[0] == "show":
            return completed(
                "Id=waterwall.service\n"
                "Description=WaterWall core tunnel\n"
                "LoadState=loaded\n"
                "ActiveState=active\n"
                "SubState=running\n"
                "UnitFileState=enabled\n"
                "FragmentPath=/etc/systemd/system/waterwall.service\n"
                "DropInPaths=\n"
                "WorkingDirectory=/opt/waterwall\n"
                "User=root\n"
                "Group=root\n"
                "ExecStart={ path=/usr/local/bin/Waterwall ; "
                "argv[]=/usr/local/bin/Waterwall --config:/etc/waterwall/nodes.json "
                "--password=do-not-disclose ; ignore_errors=no }\n"
            )
        raise AssertionError(f"Unexpected systemctl operation: {args}")

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "found"
    assert result["read_only"] is True
    assert len(result["services"]) == 1
    service = result["services"][0]
    assert service["unit"] == "waterwall.service"
    assert service["active_state"] == "active"
    assert service["binary_path"] == "/usr/local/bin/Waterwall"
    assert service["working_directory"] == "/opt/waterwall"
    assert service["config_path"] == "/etc/waterwall/nodes.json"
    assert service["config_root"] == "/etc/waterwall"
    assert "do-not-disclose" not in str(result)
    assert all(
        call[0] in {"list-units", "list-unit-files", "show"}
        for call in calls
    )
    assert all(call[0] != "ExecStart" for call in calls)


def test_discovery_can_find_a_service_by_description(monkeypatch) -> None:
    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        if args[0] == "list-units":
            return completed(
                "custom-core.service loaded inactive dead "
                "WaterWall production instance\n"
            )
        if args[0] == "list-unit-files":
            return completed("")
        if args[0] == "show":
            return completed(
                "Id=custom-core.service\n"
                "Description=WaterWall production instance\n"
            )
        raise AssertionError(args)

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "found"
    assert result["services"][0]["unit"] == "custom-core.service"
    assert result["services"][0]["active_state"] == "inactive"


def test_discovery_reports_no_matching_units(monkeypatch) -> None:
    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        output = (
            "ssh.service loaded active running OpenSSH server\n"
            if args[0] == "list-units"
            else ""
        )
        return completed(output)

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "not_found"
    assert result["services"] == []


def test_discovery_fails_closed_when_systemctl_is_missing(monkeypatch) -> None:
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: None)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["services"] == []


def test_systemctl_runner_uses_fixed_args_no_shell_and_timeout(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_subprocess_run(command, **kwargs):
        captured["command"] = command
        captured.update(kwargs)
        return completed("ok")

    monkeypatch.setattr(
        service_discovery.subprocess,
        "run",
        fake_subprocess_run,
    )

    service_discovery._run_systemctl(
        Path("/usr/bin/systemctl"),
        ["list-units", "--all"],
    )

    assert captured["command"] == [
        "/usr/bin/systemctl",
        "--system",
        "list-units",
        "--all",
    ]
    assert captured["shell"] is False
    assert captured["stdin"] is subprocess.DEVNULL
    assert captured["timeout"] == service_discovery.COMMAND_TIMEOUT_SECONDS


def test_runtime_service_discovery_api_is_read_only(monkeypatch) -> None:
    payload = {
        "status": "not_found",
        "available": True,
        "services": [],
        "read_only": True,
    }
    monkeypatch.setattr(
        service_discovery,
        "discover_waterwall_services",
        lambda: payload,
    )

    response = client.get("/api/runtime/services")

    assert response.status_code == 200
    response_payload = response.json()
    assert all(response_payload.get(key) == value for key, value in payload.items())
