from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from waterwall_manager import service_discovery

UNIT = "waterwall-manager-core.service"
OWNED_STATUS = {
    "installed": True,
    "ownership": "manager_owned",
    "architecture": "amd64",
    "version": "v1.6.2",
    "install_path": "/opt/waterwall-manager-core/current/Waterwall",
    "service": {"unit": UNIT, "active_state": "active"},
}


def properties(binary: str = "/opt/waterwall-manager-core/current/Waterwall") -> dict[str, str]:
    return {
        "Id": UNIT,
        "Names": UNIT,
        "Description": "WaterWall Core managed by WaterWall Manager",
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "running",
        "UnitFileState": "enabled",
        "FragmentPath": "/etc/systemd/system/" + UNIT,
        "DropInPaths": "",
        "ExecStart": (
            "{ path=" + binary + " ; argv[]=" + binary
            + " --config:/etc/waterwall-manager-core/core.json ; ignore_errors=no }"
        ),
        "WorkingDirectory": "/var/lib/waterwall-manager-core/runtime",
        "User": "root",
        "Group": "root",
        "ControlGroup": "/system.slice/" + UNIT,
        "MainPID": "1234",
    }


def test_discovery_returns_empty_without_manager_owned_install(monkeypatch) -> None:
    monkeypatch.setattr(
        service_discovery,
        "get_core_status",
        lambda: {"installed": False, "ownership": "not_installed"},
    )
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: (_ for _ in ()).throw(AssertionError("systemd must not be queried")),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["available"] is True
    assert result["scope"] == "manager_owned_only"
    assert result["services"] == []
    assert result["total"] == 0


def test_discovery_queries_only_the_fixed_manager_owned_unit(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(service_discovery, "get_core_status", lambda: OWNED_STATUS)
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: Path("/usr/bin/systemctl"))
    monkeypatch.setattr(service_discovery, "_parse_multi_properties", lambda _stdout: {UNIT: properties()})

    def fake_systemctl(_path: Path, args: list[str]):
        calls.append(args)
        return subprocess.CompletedProcess(["systemctl", *args], 0, "fixed unit metadata", "")

    monkeypatch.setattr(service_discovery, "_run_systemctl", fake_systemctl)

    result = service_discovery.discover_manager_core_service()

    assert result["status"] == "found"
    assert result["scope"] == "manager_owned_only"
    assert result["total"] == 1
    assert result["services"][0]["unit"] == UNIT
    assert len(calls) == 1
    assert calls[0][0] == "show"
    assert calls[0][-1] == UNIT
    assert "list-units" not in calls[0]
    assert "list-unit-files" not in calls[0]


def test_discovery_refuses_an_unexpected_service_name(monkeypatch) -> None:
    monkeypatch.setattr(
        service_discovery,
        "get_core_status",
        lambda: {**OWNED_STATUS, "service": {"unit": "waterwall-udp7589.service"}},
    )
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: (_ for _ in ()).throw(AssertionError("unexpected unit must not be queried")),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["available"] is False
    assert result["services"] == []
    assert result["scope"] == "manager_owned_only"


def test_discovery_does_not_adopt_unexpected_execstart(monkeypatch) -> None:
    monkeypatch.setattr(service_discovery, "get_core_status", lambda: OWNED_STATUS)
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: Path("/usr/bin/systemctl"))
    monkeypatch.setattr(
        service_discovery,
        "_parse_multi_properties",
        lambda _stdout: {UNIT: properties(binary="/opt/waterwall-udp7589/Waterwall")},
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda *_args, **_kwargs: subprocess.CompletedProcess(["systemctl"], 0, "fixed metadata", ""),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["available"] is False
    assert result["services"] == []



def test_discovery_fails_closed_when_ownership_record_cannot_be_verified(monkeypatch) -> None:
    def unavailable_status():
        raise service_discovery.CoreLifecycleError(
            "private ownership marker details must not be exposed"
        )

    monkeypatch.setattr(service_discovery, "get_core_status", unavailable_status)
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: (_ for _ in ()).throw(AssertionError("systemd must not be queried")),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["services"] == []
    assert result["total"] == 0
    assert "private ownership marker details" not in repr(result)


def test_discovery_fails_closed_when_no_trusted_systemctl_exists(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(service_discovery, "get_core_status", lambda: OWNED_STATUS)
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: None)
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda _path, args: calls.append(list(args)),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["services"] == []
    assert calls == []


@pytest.mark.parametrize(
    ("changed_property", "changed_value"),
    [
        ("FragmentPath", "/etc/systemd/system/foreign-waterwall.service"),
        (
            "ExecStart",
            properties()["ExecStart"].replace(
                "/etc/waterwall-manager-core/core.json",
                "/etc/foreign-waterwall/core.json",
            ),
        ),
    ],
)
def test_discovery_rejects_manager_unit_metadata_outside_owned_contract(
    monkeypatch,
    changed_property: str,
    changed_value: str,
) -> None:
    metadata = properties()
    metadata[changed_property] = changed_value
    calls: list[list[str]] = []
    monkeypatch.setattr(service_discovery, "get_core_status", lambda: OWNED_STATUS)
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: Path("/usr/bin/systemctl"))
    monkeypatch.setattr(
        service_discovery,
        "_parse_multi_properties",
        lambda _stdout: {UNIT: metadata},
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda _path, args: calls.append(list(args))
        or subprocess.CompletedProcess(["systemctl", *args], 0, "metadata", ""),
    )

    result = service_discovery.discover_manager_core_service()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["services"] == []
    assert len(calls) == 1
    assert calls[0][-1] == UNIT
    assert changed_value not in repr(result)


def test_discovery_fails_closed_when_systemctl_query_times_out(monkeypatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(service_discovery, "get_core_status", lambda: OWNED_STATUS)
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: Path("/usr/bin/systemctl"))

    def timeout(_path: Path, args: list[str]):
        calls.append(list(args))
        raise subprocess.TimeoutExpired(["systemctl", *args], timeout=4)

    monkeypatch.setattr(service_discovery, "_run_systemctl", timeout)

    result = service_discovery.discover_manager_core_service()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["services"] == []
    assert len(calls) == 1
    assert calls[0][-1] == UNIT
