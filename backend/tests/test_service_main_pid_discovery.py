from __future__ import annotations

import subprocess
from pathlib import Path

from waterwall_manager import service_discovery


def completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["systemctl"],
        returncode=returncode,
        stdout=stdout,
        stderr="",
    )


def main_pid_properties(
    unit: str,
    *,
    description: str = "WaterWall custom service",
    executable: str = "/opt/waterwall/bin/core",
    main_pid: str = "4321",
) -> str:
    return (
        f"Id={unit}\n"
        f"Description={description}\n"
        f"ExecStart={{ path={executable} ; argv[]={executable} "
        "--config=/etc/core/nodes.json ; ignore_errors=no }\n"
        f"MainPID={main_pid}\n"
    )


def test_resolve_main_pid_only_for_verified_waterwall_service(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(systemctl: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
        captured["systemctl"] = systemctl
        captured["args"] = args
        return completed(main_pid_properties("gateway.service"))

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_run)

    pid, reason, verified = service_discovery.resolve_waterwall_service_main_pid(
        "gateway.service"
    )

    assert pid == 4321
    assert reason is None
    assert verified is True
    assert captured["systemctl"] == Path("/usr/bin/systemctl")
    assert captured["args"] == [
        "show",
        "--no-pager",
        "--property=Id,Description,ExecStart,MainPID",
        "gateway.service",
    ]


def test_resolve_main_pid_rejects_non_waterwall_service(monkeypatch) -> None:
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda *_: completed(
            main_pid_properties(
                "sshd.service",
                description="OpenSSH server",
                executable="/usr/sbin/sshd",
            )
        ),
    )

    pid, reason, verified = service_discovery.resolve_waterwall_service_main_pid(
        "sshd.service"
    )

    assert pid is None
    assert reason == "The requested service is not identifiable as WaterWall."
    assert verified is False


def test_resolve_main_pid_reports_stopped_waterwall_service_without_pid(monkeypatch) -> None:
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda *_: completed(main_pid_properties("waterwall.service", main_pid="0")),
    )

    pid, reason, verified = service_discovery.resolve_waterwall_service_main_pid(
        "waterwall.service"
    )

    assert pid is None
    assert reason == "The WaterWall service has no active main process."
    assert verified is True


def test_resolve_main_pid_rejects_invalid_unit_before_systemctl(monkeypatch) -> None:
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda *_: (_ for _ in ()).throw(AssertionError("systemctl must not run")),
    )

    pid, reason, verified = service_discovery.resolve_waterwall_service_main_pid(
        "../../etc/shadow"
    )

    assert pid is None
    assert reason == "A valid systemd service unit is required."
    assert verified is False


def test_resolve_main_pid_fails_closed_when_systemctl_metadata_is_unavailable(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda *_: completed("", returncode=1),
    )

    pid, reason, verified = service_discovery.resolve_waterwall_service_main_pid(
        "waterwall.service"
    )

    assert pid is None
    assert reason == "systemd service metadata is unavailable."
    assert verified is False
