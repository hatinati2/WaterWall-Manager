from __future__ import annotations

import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import main as manager_main
from waterwall_manager import service_discovery
from waterwall_manager.main import app
from waterwall_manager.service_discovery import _systemd_hardening_summary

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


def service_properties(
    unit: str,
    *,
    description: str = "",
    active_state: str = "active",
    exec_start: str = "",
    control_group: str = "",
    fragment_path: str = "",
) -> str:
    return (
        f"Id={unit}\n"
        f"Description={description}\n"
        f"FragmentPath={fragment_path}\n"
        f"ControlGroup={control_group}\n"
        "LoadState=loaded\n"
        f"ActiveState={active_state}\n"
        "SubState=running\n"
        "UnitFileState=enabled\n"
        f"ExecStart={exec_start}\n"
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
                service_properties(
                    "waterwall.service",
                    description="WaterWall core tunnel",
                    exec_start=(
                        "{ path=/usr/local/bin/Waterwall ; "
                        "argv[]=/usr/local/bin/Waterwall --config:/etc/waterwall/nodes.json "
                        "--password=do-not-disclose ; ignore_errors=no }"
                    ),
                    control_group="/system.slice/waterwall.service",
                )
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
    assert service["config_path"] == "/etc/waterwall/nodes.json"
    assert service["config_root"] == "/etc/waterwall"
    assert service["control_group"] == "/system.slice/waterwall.service"
    assert service["match_reason"] == "unit_name"
    assert "do-not-disclose" not in str(result)
    assert all(call[0] in {"list-units", "list-unit-files", "show"} for call in calls)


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
                service_properties(
                    "custom-core.service",
                    description="WaterWall production instance",
                    active_state="inactive",
                )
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
    assert result["services"][0]["match_reason"] == "description"


def test_discovery_finds_custom_unit_by_executable_path_with_batched_show(
    monkeypatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        if args[0] == "list-units":
            return completed(
                "ssh.service loaded active running OpenSSH server\n"
                "custom-core.service loaded active running Generic core service\n"
            )
        if args[0] == "list-unit-files":
            return completed(
                "ssh.service enabled enabled\n"
                "custom-core.service enabled enabled\n"
            )
        if args[0] == "show":
            assert "ssh.service" in args
            assert "custom-core.service" in args
            return completed(
                service_properties(
                    "ssh.service",
                    description="OpenSSH server",
                    exec_start="{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }",
                )
                + "\n"
                + service_properties(
                    "custom-core.service",
                    description="Generic core service",
                    exec_start=(
                        "{ path=/opt/waterwall/bin/core ; "
                        "argv[]=/opt/waterwall/bin/core --config:/etc/core/nodes.json "
                        "--password=private-value ; ignore_errors=no }"
                    ),
                )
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
    assert len(result["services"]) == 1
    service = result["services"][0]
    assert service["unit"] == "custom-core.service"
    assert service["binary_path"] == "/opt/waterwall/bin/core"
    assert service["config_path"] == "/etc/core/nodes.json"
    assert service["match_reason"] == "executable_path"
    assert "private-value" not in str(result)
    show_calls = [call for call in calls if call[0] == "show"]
    assert len(show_calls) == 1


def test_discovery_reports_no_matching_units(monkeypatch) -> None:
    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        if args[0] == "list-units":
            return completed("ssh.service loaded active running OpenSSH server\n")
        if args[0] == "list-unit-files":
            return completed("ssh.service enabled enabled\n")
        if args[0] == "show":
            return completed(
                service_properties(
                    "ssh.service",
                    description="OpenSSH server",
                    exec_start="{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; ignore_errors=no }",
                )
            )
        raise AssertionError(args)

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "not_found"
    assert result["services"] == []
    assert result["scan"]["complete"] is True


def test_discovery_reports_partial_when_custom_scan_is_truncated(monkeypatch) -> None:
    unit_names = [f"service-{index:03d}.service" for index in range(70)]

    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        if args[0] == "list-units":
            return completed(
                "".join(
                    f"{unit} loaded inactive dead Generic service\n"
                    for unit in unit_names
                )
            )
        if args[0] == "list-unit-files":
            return completed("")
        if args[0] == "show":
            names = [name for name in args if name.endswith(".service")]
            return completed(
                "\n".join(
                    service_properties(
                        unit,
                        description="Generic service",
                        active_state="inactive",
                        exec_start="{ path=/usr/sbin/example ; argv[]=/usr/sbin/example ; ignore_errors=no }",
                    )
                    for unit in names
                )
            )
        raise AssertionError(args)

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "partial"
    assert result["services"] == []
    assert result["scan"]["candidate_units"] == 70
    assert result["scan"]["custom_units_scanned"] == 64
    assert result["scan"]["complete"] is False


def test_discovery_fails_closed_when_systemctl_is_missing(monkeypatch) -> None:
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: None)

    result = service_discovery.discover_waterwall_services()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["read_only"] is True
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
        manager_main,
        "discover_manager_core_service",
        lambda: payload,
    )

    response = client.get("/api/runtime/services")

    assert response.status_code == 200
    response_payload = response.json()
    assert all(response_payload.get(key) == value for key, value in payload.items())


def test_systemd_hardening_summary_projects_only_known_properties() -> None:
    result = _systemd_hardening_summary(
        {
            "NoNewPrivileges": "yes",
            "PrivateTmp": "yes",
            "PrivateDevices": "no",
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ProtectKernelTunables": "yes",
            "ProtectKernelModules": "yes",
            "ProtectControlGroups": "yes",
            "RestrictSUIDSGID": "yes",
            "LockPersonality": "yes",
            "MemoryDenyWriteExecute": "yes",
            "PrivateNetwork": "no",
            "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
            "ExecStart": "--password=never-return-this",
        }
    )

    assert result["available"] is True
    assert result["checks"]["no_new_privileges"] is True
    assert result["checks"]["private_tmp"] is True
    assert result["checks"]["private_devices"] is False
    assert result["protect_system"] == "strict"
    assert result["protect_home"] == "read-only"
    assert result["restrict_address_families"] == ["AF_INET", "AF_INET6", "AF_UNIX"]
    assert result["checked_count"] == 10
    assert result["enabled_count"] == 8
    assert result["disabled_count"] == 2
    assert "never-return-this" not in str(result)


def test_systemd_hardening_summary_marks_unknown_values_without_guessing() -> None:
    result = _systemd_hardening_summary(
        {
            "NoNewPrivileges": "unknown-value",
            "ProtectSystem": "unexpected",
            "ProtectHome": "unexpected",
            "RestrictAddressFamilies": "AF_INET ; /bin/sh",
        }
    )

    assert result["available"] is False
    assert result["checks"]["no_new_privileges"] is None
    assert result["protect_system"] is None
    assert result["protect_home"] is None
    assert result["restrict_address_families"] is None



def test_systemd_service_diagnostics_projects_safe_dependencies_and_exit_state() -> None:
    result = service_discovery._systemd_service_diagnostics(
        {
            "Requires": "network-online.target waterwall.slice",
            "Wants": "network.target bad;unit.service",
            "After": "network-online.target",
            "Before": "shutdown.target",
            "PartOf": "waterwall.target",
            "Restart": "always",
            "RestartUSec": "250ms",
            "Result": "exit-code",
            "ExecMainStatus": "23",
            "NRestarts": "12",
            "ExecStart": "--password=never-return-this",
        }
    )

    assert result["dependencies"] == {
        "requires": ["network-online.target", "waterwall.slice"],
        "wants": ["network.target"],
        "after": ["network-online.target"],
        "before": ["shutdown.target"],
        "part_of": ["waterwall.target"],
        "complete": False,
    }
    assert result["restart_policy"] == {"mode": "always", "delay": "250ms"}
    assert result["last_exit"] == {"result": "exit-code", "status": 23}
    assert result["restart_count"] == 12
    assert "never-return-this" not in str(result)
    assert "bad;unit.service" not in str(result)


def test_systemd_service_diagnostics_fails_closed_for_unknown_and_malformed_values() -> None:
    result = service_discovery._systemd_service_diagnostics(
        {
            "Requires": "/etc/shadow suspicious\nunit",
            "Wants": "",
            "After": "network.target",
            "Before": "",
            "PartOf": "",
            "Restart": "always;rm -rf /",
            "RestartUSec": "250ms;unexpected",
            "Result": "password=secret",
            "ExecMainStatus": "7;secret",
            "NRestarts": "7;secret",
        }
    )

    assert result["dependencies"]["requires"] == []
    assert result["dependencies"]["complete"] is False
    assert result["dependencies"]["wants"] == []
    assert result["restart_policy"] == {"mode": None, "delay": None}
    assert result["last_exit"] == {"result": None, "status": None}
    assert result["restart_count"] is None
    assert "secret" not in str(result)


def test_systemd_service_diagnostics_bounds_dependency_lists() -> None:
    many_units = " ".join(f"dependency-{index}.service" for index in range(70))
    result = service_discovery._systemd_service_diagnostics(
        {
            "Requires": many_units,
            "Wants": "",
            "After": "",
            "Before": "",
            "PartOf": "",
        }
    )

    assert len(result["dependencies"]["requires"] or []) == 64
    assert result["dependencies"]["complete"] is False


def test_systemd_service_discovery_allowlists_dependency_and_exit_properties() -> None:
    for property_name in (
        "Requires", "Wants", "After", "Before", "PartOf",
        "Restart", "RestartUSec", "Result", "ExecMainStatus",
    ):
        assert property_name in service_discovery.PROPERTY_NAMES

def test_custom_service_discovery_continues_beyond_first_64_units(monkeypatch) -> None:
    unit_names = [f"service-{index:03d}.service" for index in range(70)]
    show_pages: list[list[str]] = []

    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        if args[0] == "list-units":
            return completed(
                "".join(
                    f"{unit} loaded inactive dead Generic service\n"
                    for unit in unit_names
                )
            )
        if args[0] == "list-unit-files":
            return completed("")
        if args[0] == "show":
            names = [name for name in args if name.endswith(".service")]
            show_pages.append(names)
            return completed(
                "\n".join(
                    service_properties(
                        unit,
                        description="Generic service",
                        active_state="inactive",
                        exec_start=(
                            "{ path=/opt/waterwall/bin/core ; "
                            "argv[]=/opt/waterwall/bin/core --config:/etc/core/nodes.json ; "
                            "ignore_errors=no }"
                            if unit == "service-069.service"
                            else "{ path=/usr/sbin/example ; argv[]=/usr/sbin/example ; ignore_errors=no }"
                        ),
                    )
                    for unit in names
                )
            )
        raise AssertionError(f"Unexpected systemctl operation: {args}")

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    first_page = service_discovery.discover_waterwall_services()
    second_page = service_discovery.discover_waterwall_services(custom_offset=64)

    assert first_page["status"] == "partial"
    assert first_page["services"] == []
    assert first_page["scan"]["custom_units_offset"] == 0
    assert first_page["scan"]["custom_units_scanned"] == 64
    assert first_page["scan"]["custom_units_scanned_total"] == 64
    assert first_page["scan"]["custom_units_next_offset"] == 64
    assert first_page["scan"]["custom_units_has_more"] is True
    assert first_page["scan"]["complete"] is False

    assert second_page["status"] == "found"
    assert len(second_page["services"]) == 1
    assert second_page["services"][0]["unit"] == "service-069.service"
    assert second_page["services"][0]["match_reason"] == "executable_path"
    assert second_page["scan"]["custom_units_offset"] == 64
    assert second_page["scan"]["custom_units_scanned"] == 6
    assert second_page["scan"]["custom_units_scanned_total"] == 70
    assert second_page["scan"]["custom_units_next_offset"] is None
    assert second_page["scan"]["custom_units_has_more"] is False
    assert second_page["scan"]["complete"] is True
    assert [len(page) for page in show_pages] == [64, 6]


def test_discovery_reports_systemd_template_metadata_for_escaped_instance(monkeypatch) -> None:
    instance = r"waterwall@edge\x2dwest.service"

    def fake_run(
        _systemctl: Path,
        args: list[str],
    ) -> subprocess.CompletedProcess[str]:
        if args[0] == "list-units":
            return completed(f"{instance} loaded active running WaterWall edge instance\n")
        if args[0] == "list-unit-files":
            return completed(f"{instance} enabled enabled\n")
        if args[0] == "show":
            return completed(
                service_properties(
                    instance,
                    description="WaterWall edge instance",
                    exec_start="{ path=/usr/local/bin/Waterwall ; argv[]=/usr/local/bin/Waterwall ; ignore_errors=no }",
                    fragment_path="/etc/systemd/system/waterwall@.service",
                )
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
    assert result["services"][0]["unit"] == instance
    assert result["services"][0]["template"] == {
        "kind": "instance",
        "template_unit": "waterwall@.service",
        "instance_name": r"edge\x2dwest",
        "fragment_is_template": True,
    }


def test_template_definition_is_reported_without_instance_name() -> None:
    metadata = service_discovery._systemd_template_metadata(
        "waterwall@.service",
        "/etc/systemd/system/waterwall@.service",
    )

    assert metadata == {
        "kind": "template",
        "template_unit": "waterwall@.service",
        "instance_name": None,
        "fragment_is_template": True,
    }


def test_service_discovery_api_ignores_legacy_pagination_and_stays_owner_scoped(
    monkeypatch,
) -> None:
    calls: list[bool] = []
    payload = {
        "status": "not_found",
        "available": True,
        "services": [],
        "read_only": True,
    }
    monkeypatch.setattr(
        manager_main,
        "discover_manager_core_service",
        lambda: calls.append(True) or payload,
    )

    responses = [
        client.get("/api/runtime/services"),
        client.get("/api/runtime/services", params={"custom_offset": 64}),
        client.get("/api/runtime/services", params={"custom_offset": 100_001}),
    ]

    assert all(response.status_code == 200 for response in responses)
    assert all(response.json() == payload for response in responses)
    assert calls == [True, True, True]

