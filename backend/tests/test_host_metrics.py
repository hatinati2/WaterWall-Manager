from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from waterwall_manager import host_metrics
from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app)


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def fake_proc_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    proc = tmp_path / "proc"
    cgroup = tmp_path / "sys" / "fs" / "cgroup"
    service_group = cgroup / "system.slice" / "waterwall-manager.service"
    write(
        proc / "meminfo",
        "MemTotal:       16384000 kB\nMemFree:         4096000 kB\nMemAvailable:    8192000 kB\n",
    )
    write(proc / "loadavg", "0.12 0.30 0.25 1/200 1234\n")
    write(proc / "uptime", "86400.50 100000.00\n")
    write(
        proc / "self" / "status",
        "Name:\tpython\nVmSize:\t120000 kB\nVmRSS:\t42000 kB\nThreads:\t6\n",
    )
    write(proc / "self" / "cgroup", "0::/system.slice/waterwall-manager.service\n")
    (proc / "self" / "fd").mkdir(parents=True)
    write(service_group / "cpu.max", "200000 100000\n")
    write(service_group / "memory.max", "1073741824\n")
    write(service_group / "memory.current", "268435456\n")
    return proc, cgroup, service_group


def test_collect_host_metrics_parses_proc_and_cgroup_v2(tmp_path, monkeypatch) -> None:
    proc, cgroup, _service_group = fake_proc_tree(tmp_path)
    monkeypatch.setattr(host_metrics.os, "cpu_count", lambda: 8)
    monkeypatch.setattr(host_metrics.os, "listdir", lambda path: ["0", "1", "2"])
    monkeypatch.setattr(host_metrics.resource, "getrlimit", lambda _: (4096, 4096))

    result = host_metrics.collect_host_metrics(proc, cgroup)

    assert result["status"] == "complete"
    assert result["available"] is True
    assert result["read_only"] is True
    assert result["host"]["cpu_logical_count"] == 8
    assert result["host"]["load_average_1m_5m_15m"] == [0.12, 0.30, 0.25]
    assert result["host"]["uptime_seconds"] == 86400.5
    assert result["host"]["memory_total_bytes"] == 16384000 * 1024
    assert result["host"]["memory_available_bytes"] == 8192000 * 1024
    assert result["cgroup"]["cpu_quota_cores"] == 2.0
    assert result["cgroup"]["effective_cpu_cores"] == 2.0
    assert result["cgroup"]["memory_limit_bytes"] == 1073741824
    assert result["cgroup"]["memory_current_bytes"] == 268435456
    assert result["cgroup"]["memory_usage_percent"] == 25.0
    assert result["manager_process"]["vmrss_bytes"] == 42000 * 1024
    assert result["manager_process"]["threads"] == 6
    assert result["manager_process"]["open_file_descriptors"] == 3
    assert result["manager_process"]["open_file_limit"] == 4096
    assert "system.slice" not in str(result)


def test_cgroup_path_traversal_is_rejected(tmp_path) -> None:
    proc = tmp_path / "proc"
    cgroup = tmp_path / "cgroup"
    write(proc / "self" / "cgroup", "0::/../../etc\n")

    assert host_metrics._find_own_cgroup_v2_dir(proc, cgroup) is None


def test_cgroup_path_symlink_cannot_escape_mount(tmp_path) -> None:
    proc = tmp_path / "proc"
    cgroup = tmp_path / "cgroup"
    outside = tmp_path / "outside"
    outside.mkdir(parents=True)
    (cgroup / "system.slice").mkdir(parents=True)
    (cgroup / "system.slice" / "waterwall-manager.service").symlink_to(outside, target_is_directory=True)
    write(proc / "self" / "cgroup", "0::/system.slice/waterwall-manager.service\n")

    assert host_metrics._find_own_cgroup_v2_dir(proc, cgroup) is None


def test_cgroup_unlimited_cpu_and_memory_are_reported_as_unlimited(tmp_path, monkeypatch) -> None:
    proc, cgroup, service_group = fake_proc_tree(tmp_path)
    write(service_group / "cpu.max", "max 100000\n")
    write(service_group / "memory.max", "max\n")
    monkeypatch.setattr(host_metrics.os, "cpu_count", lambda: 4)

    result = host_metrics.collect_host_metrics(proc, cgroup)

    assert result["cgroup"]["cpu_quota_cores"] is None
    assert result["cgroup"]["effective_cpu_cores"] == 4.0
    assert result["cgroup"]["memory_limit_bytes"] is None
    assert result["cgroup"]["memory_usage_percent"] is None


def test_missing_proc_fields_return_partial_snapshot(tmp_path, monkeypatch) -> None:
    proc = tmp_path / "proc"
    cgroup = tmp_path / "cgroup"
    write(proc / "meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n")
    monkeypatch.setattr(host_metrics.sys, "platform", "linux")
    monkeypatch.setattr(host_metrics.os, "cpu_count", lambda: 2)

    result = host_metrics.collect_host_metrics(proc, cgroup)

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["read_only"] is True
    assert result["host"]["load_average_1m_5m_15m"] is None


def test_non_linux_is_explicitly_unavailable(monkeypatch) -> None:
    monkeypatch.setattr(host_metrics.sys, "platform", "win32")

    result = host_metrics.collect_host_metrics()

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert result["read_only"] is True


def test_metrics_api_returns_only_read_only_snapshot(monkeypatch) -> None:
    payload = {
        "status": "partial",
        "available": True,
        "read_only": True,
        "host": {"cpu_logical_count": 4, "memory_total_bytes": 1024},
        "cgroup": {"available": False},
        "manager_process": {},
        "limitations": ["snapshot only"],
    }
    monkeypatch.setattr(manager_main, "collect_host_metrics", lambda: payload)

    response = client.get("/api/runtime/host-metrics")

    assert response.status_code == 200
    assert response.json() == payload


def test_process_limits_are_unavailable_without_resource_module(monkeypatch) -> None:
    monkeypatch.setattr(host_metrics, "resource", None)

    assert host_metrics._process_limits() == {
        "open_file_limit": None,
        "open_file_limit_unlimited": None,
    }


def test_missing_cgroup_controller_files_produce_partial_snapshot(tmp_path, monkeypatch) -> None:
    proc, cgroup, service_group = fake_proc_tree(tmp_path)
    for name in ("cpu.max", "memory.max", "memory.current"):
        (service_group / name).unlink()
    monkeypatch.setattr(host_metrics.os, "cpu_count", lambda: 4)

    result = host_metrics.collect_host_metrics(proc, cgroup)

    assert result["status"] == "partial"
    assert result["available"] is True
    assert result["cgroup"]["available"] is False
    assert result["manager_process"]["available"] is True


def test_non_finite_load_and_uptime_values_are_rejected() -> None:
    assert host_metrics._parse_loadavg("nan 0.2 0.3") is None
    assert host_metrics._parse_loadavg("0.1 inf 0.3") is None
    assert host_metrics._parse_uptime("nan 0") is None
    assert host_metrics._parse_uptime("inf 0") is None


def test_cgroup_cpu_controller_can_be_reported_unlimited(tmp_path, monkeypatch) -> None:
    proc, cgroup, service_group = fake_proc_tree(tmp_path)
    write(service_group / "cpu.max", "max 100000\n")
    monkeypatch.setattr(host_metrics.os, "cpu_count", lambda: 6)

    result = host_metrics.collect_host_metrics(proc, cgroup)

    assert result["cgroup"]["cpu_quota_available"] is True
    assert result["cgroup"]["cpu_quota_cores"] is None
    assert result["cgroup"]["effective_cpu_cores"] == 6.0
