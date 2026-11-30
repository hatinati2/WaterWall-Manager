from __future__ import annotations

from pathlib import Path

from waterwall_manager.service_cgroup_metrics import (
    _read_cgroup_file,
    _resolve_service_cgroup,
    collect_service_cgroup_metrics,
)


def write(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="ascii")


def service_group(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "cgroup"
    service = root / "system.slice" / "waterwall.service"
    write(service / "cpu.max", "200000 100000\n")
    write(
        service / "cpu.stat",
        "usage_usec 1200000\nuser_usec 900000\nsystem_usec 300000\nnr_periods 100\nnr_throttled 5\nthrottled_usec 50000\n",
    )
    write(service / "memory.max", "1073741824\n")
    write(service / "memory.current", "268435456\n")
    write(service / "memory.peak", "536870912\n")
    write(service / "memory.events", "low 0\nhigh 0\nmax 2\noom 0\noom_kill 0\n")
    write(service / "pids.max", "256\n")
    write(service / "pids.current", "7\n")
    return root, service


def test_collect_service_cgroup_metrics_reads_only_fixed_accounting_files(tmp_path) -> None:
    root, _service = service_group(tmp_path)

    result = collect_service_cgroup_metrics(
        "/system.slice/waterwall.service",
        root,
    )

    assert result["status"] == "complete"
    assert result["available"] is True
    assert result["read_only"] is True
    assert result["cgroup_version"] == "v2"
    assert result["cpu"]["quota_cores"] == 2.0
    assert result["cpu"]["usage_usec"] == 1200000
    assert result["cpu"]["nr_throttled"] == 5
    assert result["memory"]["limit_bytes"] == 1073741824
    assert result["memory"]["current_bytes"] == 268435456
    assert result["memory"]["peak_bytes"] == 536870912
    assert result["memory"]["usage_percent"] == 25.0
    assert result["memory"]["events"]["max"] == 2
    assert result["processes"]["current"] == 7
    assert result["processes"]["limit"] == 256
    assert result["processes"]["limit_available"] is True
    assert "system.slice" not in str(result)


def test_service_cgroup_unlimited_limits_are_explicit(tmp_path) -> None:
    root, service = service_group(tmp_path)
    write(service / "cpu.max", "max 100000\n")
    write(service / "memory.max", "max\n")
    write(service / "pids.max", "max\n")

    result = collect_service_cgroup_metrics(
        "/system.slice/waterwall.service",
        root,
    )

    assert result["status"] == "complete"
    assert result["cpu"]["quota_cores"] is None
    assert result["memory"]["limit_bytes"] is None
    assert result["memory"]["usage_percent"] is None
    assert result["processes"]["limit"] is None
    assert result["processes"]["limit_unlimited"] is True


def test_service_cgroup_traversal_is_rejected(tmp_path) -> None:
    root, _ = service_group(tmp_path)

    assert _resolve_service_cgroup("/../../etc", root) is None
    result = collect_service_cgroup_metrics("/../../etc", root)

    assert result["status"] == "unavailable"
    assert result["available"] is False


def test_service_cgroup_symlink_escape_is_rejected(tmp_path) -> None:
    root, _ = service_group(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir(parents=True)
    (root / "system.slice" / "escape.service").symlink_to(
        outside,
        target_is_directory=True,
    )

    result = collect_service_cgroup_metrics("/system.slice/escape.service", root)

    assert result["status"] == "unavailable"
    assert result["available"] is False


def test_missing_controllers_produce_partial_not_zero_values(tmp_path) -> None:
    root = tmp_path / "cgroup"
    service = root / "system.slice" / "waterwall.service"
    service.mkdir(parents=True)
    write(service / "memory.current", "1048576\n")

    result = collect_service_cgroup_metrics(
        "/system.slice/waterwall.service",
        root,
    )

    assert result["status"] == "partial"
    assert result["memory"]["current_bytes"] == 1048576
    assert result["cpu"]["usage_usec"] is None
    assert result["processes"]["current"] is None


def test_missing_or_untrusted_control_group_is_rejected(tmp_path) -> None:
    root, _ = service_group(tmp_path)

    assert collect_service_cgroup_metrics(None, root)["status"] == "unavailable"
    assert collect_service_cgroup_metrics("relative/path", root)["status"] == "unavailable"


def test_root_cgroup_path_is_not_accepted_as_a_service_group(tmp_path) -> None:
    root, _ = service_group(tmp_path)

    assert _resolve_service_cgroup("/", root) is None
    assert collect_service_cgroup_metrics("/", root)["status"] == "unavailable"


def test_zero_pids_limit_is_valid_cgroup_limit(tmp_path) -> None:
    root, service = service_group(tmp_path)
    write(service / "pids.max", "0\n")
    write(service / "pids.current", "0\n")

    result = collect_service_cgroup_metrics(
        "/system.slice/waterwall.service",
        root,
    )

    assert result["processes"]["limit_available"] is True
    assert result["processes"]["limit"] == 0
    assert result["processes"]["current"] == 0
    assert result["status"] == "complete"


def test_cgroup_accounting_reader_does_not_follow_file_symlinks(tmp_path) -> None:
    _root, service = service_group(tmp_path)
    outside = tmp_path / "outside-memory-current"
    write(outside, "999999999\n")
    (service / "memory.current").unlink()
    (service / "memory.current").symlink_to(outside)

    assert _read_cgroup_file(service, "memory.current") is None


def test_cgroup_accounting_reader_bounds_file_size(tmp_path) -> None:
    _root, service = service_group(tmp_path)
    write(service / "cpu.stat", "usage_usec 1\n" + ("x" * 17000))

    assert _read_cgroup_file(service, "cpu.stat") is None
