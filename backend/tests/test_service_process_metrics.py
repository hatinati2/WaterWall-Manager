from __future__ import annotations

from pathlib import Path

from waterwall_manager import service_process_metrics as process_metrics
from waterwall_manager.service_process_metrics import collect_service_process_metrics


def write_process(
    root: Path,
    pid: int = 1234,
    *,
    start_ticks: int = 999,
    include_io: bool = True,
    status_content: str | None = None,
) -> Path:
    process_dir = root / str(pid)
    process_dir.mkdir(parents=True, exist_ok=True)
    fields = [
        "S",
        "1",
        "2",
        "3",
        "0",
        "0",
        "0",
        "1",
        "0",
        "2",
        "0",
        "100",
        "50",
        "0",
        "0",
        "20",
        "0",
        "4",
        "0",
        str(start_ticks),
        "1073741824",
        "1024",
        "0",
    ]
    (process_dir / "stat").write_text(
        f"{pid} (waterwall worker with spaces) {' '.join(fields)}\n",
        encoding="utf-8",
    )
    (process_dir / "status").write_text(
        status_content
        if status_content is not None
        else "Name:\twaterwall\nVmHWM:\t8192 kB\nThreads:\t4\n",
        encoding="utf-8",
    )
    if include_io:
        (process_dir / "io").write_text(
            "rchar: 1000\n"
            "wchar: 500\n"
            "read_bytes: 100\n"
            "write_bytes: 50\n"
            "syscr: 3\n"
            "syscw: 2\n"
            "cancelled_write_bytes: 7\n",
            encoding="ascii",
        )
    return process_dir


def test_collect_service_process_metrics_reads_only_allowlisted_proc_files(
    tmp_path,
    monkeypatch,
) -> None:
    proc_root = tmp_path / "proc"
    write_process(proc_root)
    monkeypatch.setattr(
        process_metrics.os,
        "sysconf",
        lambda name: 100 if name == "SC_CLK_TCK" else 4096,
    )
    read_filenames: list[str] = []
    real_read = process_metrics._read_proc_file

    def track_read(pid: int, filename: str, root: Path) -> str | None:
        read_filenames.append(filename)
        return real_read(pid, filename, root)

    monkeypatch.setattr(process_metrics, "_read_proc_file", track_read)

    result = collect_service_process_metrics(1234, proc_root=proc_root)

    assert result["status"] == "complete"
    assert result["available"] is True
    assert result["read_only"] is True
    assert result["scope"] == "systemd MainPID only"
    assert result["cpu"] == {
        "available": True,
        "user_seconds": 1.0,
        "system_seconds": 0.5,
        "total_seconds": 1.5,
    }
    assert result["memory"] == {
        "available": True,
        "rss_bytes": 4_194_304,
        "peak_rss_bytes": 8_388_608,
        "virtual_bytes": 1_073_741_824,
    }
    assert result["threads"] == {"available": True, "current": 4}
    assert result["io"] == {
        "available": True,
        "read_bytes": 100,
        "write_bytes": 50,
        "read_chars": 1000,
        "write_chars": 500,
        "read_calls": 3,
        "write_calls": 2,
    }
    serialized = str(result)
    assert "1234" not in serialized
    assert "waterwall worker" not in serialized
    assert "cancelled_write_bytes" not in serialized
    assert read_filenames == ["stat", "status", "io", "stat"]
    assert "command lines" in serialized
    assert "environments" in serialized


def test_missing_io_permissions_produce_partial_metrics(tmp_path, monkeypatch) -> None:
    proc_root = tmp_path / "proc"
    write_process(proc_root, include_io=False)
    monkeypatch.setattr(
        process_metrics.os,
        "sysconf",
        lambda name: 100 if name == "SC_CLK_TCK" else 4096,
    )

    result = collect_service_process_metrics(1234, proc_root=proc_root)

    assert result["status"] == "partial"
    assert result["available"] is True
    assert result["cpu"]["total_seconds"] == 1.5
    assert result["io"]["available"] is False
    assert result["io"]["read_bytes"] is None


def test_process_exit_or_pid_reuse_during_read_is_rejected(tmp_path, monkeypatch) -> None:
    stat_reads = 0

    def fake_read(_pid: int, filename: str, _root: Path) -> str | None:
        nonlocal stat_reads
        if filename == "stat":
            stat_reads += 1
            start_ticks = 999 if stat_reads == 1 else 1000
            process_root = tmp_path / "fake-proc"
            write_process(process_root, start_ticks=start_ticks)
            return (process_root / "1234" / "stat").read_text(encoding="utf-8")
        if filename == "status":
            return "VmHWM:\t8192 kB\n"
        return "rchar: 100\nwchar: 100\n"

    monkeypatch.setattr(process_metrics, "_read_proc_file", fake_read)

    result = collect_service_process_metrics(1234)

    assert result["status"] == "unavailable"
    assert result["available"] is False
    assert "exited or changed" in result["reason"]
    assert stat_reads == 2


def test_procfs_reader_rejects_pid_directory_and_file_symlinks(tmp_path) -> None:
    proc_root = tmp_path / "proc"
    proc_root.mkdir()
    outside = tmp_path / "outside"
    write_process(outside)

    (proc_root / "1234").symlink_to(outside / "1234", target_is_directory=True)
    assert process_metrics._read_proc_file(1234, "stat", proc_root) is None

    (proc_root / "1234").unlink()
    proc_dir = proc_root / "1234"
    proc_dir.mkdir()
    (proc_dir / "stat").symlink_to(outside / "1234" / "stat")
    assert process_metrics._read_proc_file(1234, "stat", proc_root) is None


def test_procfs_reader_rejects_unlisted_files_and_untrusted_pids(tmp_path) -> None:
    proc_root = tmp_path / "proc"
    write_process(proc_root)

    assert process_metrics._read_proc_file(1234, "cmdline", proc_root) is None
    assert process_metrics._read_proc_file(0, "stat", proc_root) is None
    assert process_metrics._read_proc_file(-1, "stat", proc_root) is None
    assert process_metrics._read_proc_file(True, "stat", proc_root) is None
    assert collect_service_process_metrics(None)["status"] == "unavailable"
    assert collect_service_process_metrics(0)["status"] == "unavailable"


def test_procfs_reader_bounds_each_file(tmp_path) -> None:
    proc_root = tmp_path / "proc"
    process_dir = write_process(proc_root)
    (process_dir / "status").write_text("x" * (process_metrics.MAX_PROC_FILE_BYTES + 1))

    assert process_metrics._read_proc_file(1234, "status", proc_root) is None


def test_process_stat_parser_rejects_pid_mismatch_and_malformed_counters() -> None:
    content = "9999 (worker) S 1 2 3 0 0 0 1 0 2 0 100 50 0 0 20 0 4 0 999 1073741824 1024 0"
    assert process_metrics._parse_process_stat(content, 1234) is None
    assert process_metrics._parse_process_stat("not a proc stat", 1234) is None


def test_missing_peak_rss_is_reported_as_partial_without_guessing(tmp_path, monkeypatch) -> None:
    proc_root = tmp_path / "proc"
    write_process(proc_root, status_content="Name:\twaterwall\nThreads:\t4\n")
    monkeypatch.setattr(
        process_metrics.os,
        "sysconf",
        lambda name: 100 if name == "SC_CLK_TCK" else 4096,
    )

    result = collect_service_process_metrics(1234, proc_root=proc_root)

    assert result["status"] == "partial"
    assert result["available"] is True
    assert result["memory"]["rss_bytes"] == 4_194_304
    assert result["memory"]["peak_rss_bytes"] is None

