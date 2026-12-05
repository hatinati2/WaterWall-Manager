from __future__ import annotations

from pathlib import Path

from waterwall_manager import core_lifecycle, runtime_probe


def test_runtime_probe_does_not_inspect_any_binary_without_manager_ownership(monkeypatch) -> None:
    seen: list[tuple[object, object]] = []
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": False,
        "ownership": "not_installed",
    })
    monkeypatch.setattr(
        runtime_probe,
        "probe_waterwall_binary",
        lambda *, environ, candidates: seen.append((environ, candidates)) or {"status": "not_found"},
    )

    result = runtime_probe.probe_manager_owned_waterwall_binary()

    assert result == {"status": "not_found"}
    assert seen == [({}, ())]


def test_runtime_probe_uses_only_the_reserved_manager_owned_binary_path(monkeypatch) -> None:
    seen: list[tuple[object, object]] = []
    expected = "/opt/waterwall-manager-core/current/Waterwall"
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "install_path": expected,
    })
    monkeypatch.setattr(
        runtime_probe,
        "probe_waterwall_binary",
        lambda *, environ, candidates: seen.append((environ, candidates)) or {"status": "ok"},
    )

    result = runtime_probe.probe_manager_owned_waterwall_binary()

    assert result == {"status": "ok"}
    assert seen == [({}, (Path(expected),))]


def test_runtime_probe_refuses_non_reserved_install_path(monkeypatch) -> None:
    seen: list[tuple[object, object]] = []
    monkeypatch.setattr(core_lifecycle, "get_core_status", lambda: {
        "installed": True,
        "ownership": "manager_owned",
        "install_path": "/opt/other-waterwall/Waterwall",
    })
    monkeypatch.setattr(
        runtime_probe,
        "probe_waterwall_binary",
        lambda *, environ, candidates: seen.append((environ, candidates)) or {"status": "not_found"},
    )

    runtime_probe.probe_manager_owned_waterwall_binary()

    assert seen == [({}, ())]
