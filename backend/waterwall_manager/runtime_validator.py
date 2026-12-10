"""Run disposable WaterWall startup checks inside a network/filesystem sandbox.

This is Linux-only and fails closed. It requires bubblewrap with user, PID,
mount and network namespaces. No configuration is launched directly on host.
"""
from __future__ import annotations

import json
import hmac
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from waterwall_manager.graph_validator import validate_config_graph
from waterwall_manager.runtime_probe import probe_manager_owned_waterwall_binary

BWRAP_CANDIDATES = (Path("/usr/bin/bwrap"), Path("/bin/bwrap"))
MAX_CONFIG_BYTES = 1024 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
MAX_REPORTED_NODE_TYPES = 256
NODE_TYPE_PATTERN = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}\Z")
SANDBOX_CHECK_TIMEOUT = 3.0
SANDBOX_PREFLIGHT_TIMEOUT = 3.0
WATERWALL_VERSION_PATTERN = re.compile(r"\bwaterwall\s+version\s+[0-9][a-z0-9.+_-]*\b", re.IGNORECASE)
STARTUP_TIMEOUT = 8.0
POST_STARTUP_GRACE = 1.0
STARTUP_MARKER = b"Core: starting workers"
SYSTEM_MOUNT_POINTS = ("/usr", "/bin", "/sbin", "/lib", "/lib64")
HIDDEN_BINARY_PREFIXES = ("/tmp", "/var", "/run", "/home", "/root")


def _safe_executable(path: Path) -> Path | None:
    try:
        resolved = path.resolve(strict=True)
        info = resolved.stat()
    except (OSError, RuntimeError):
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    if not os.access(resolved, os.X_OK):
        return None
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return None
    effective_uid = os.geteuid() if hasattr(os, "geteuid") else info.st_uid
    if info.st_uid not in {0, effective_uid}:
        return None
    return resolved


def _find_bwrap() -> Path | None:
    for candidate in BWRAP_CANDIDATES:
        if candidate.is_file():
            executable = _safe_executable(candidate)
            if executable is not None:
                return executable
    return None


def _system_mount_args() -> list[str]:
    """Expose standard system trees while preserving merged-/usr symlink layout."""
    args: list[str] = []
    for mount_point in SYSTEM_MOUNT_POINTS:
        source = Path(mount_point)
        try:
            info = source.lstat()
        except OSError:
            continue

        if stat.S_ISLNK(info.st_mode):
            try:
                link_target = os.readlink(source)
                resolved = source.resolve(strict=True)
            except (OSError, RuntimeError):
                continue
            if not resolved.is_dir():
                continue
            # Recreate the host symlink inside the sandbox instead of bind
            # mounting its resolved target over the symlink path. This keeps
            # loader paths such as /lib64 and /bin coherent on merged-/usr hosts.
            args.extend(["--symlink", link_target, mount_point])
            continue

        if not stat.S_ISDIR(info.st_mode):
            continue
        args.extend(["--ro-bind", mount_point, mount_point])
    return args


def _bwrap_prefix(
    bwrap: Path,
    binary: Path,
    work_dir: Path | None = None,
    sandbox_etc: Path | None = None,
) -> list[str]:
    args = [
        str(bwrap),
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--cap-drop",
        "ALL",
        *_system_mount_args(),
    ]

    # Bind the temporary input first: it usually lives under host /tmp, which
    # is replaced by a private tmpfs later in this command.
    if work_dir is not None:
        args.extend(["--dir", "/work", "--ro-bind", str(work_dir), "/work"])

    # Custom binaries outside /usr are mounted as a single file. Files under
    # transient directories are refused because those directories are hidden.
    if not binary.is_relative_to(Path("/usr")):
        if any(binary.is_relative_to(Path(prefix)) for prefix in HIDDEN_BINARY_PREFIXES):
            raise ValueError("Install the WaterWall binary under /opt or /usr/local; transient/home paths are not mounted.")
        for parent in reversed(binary.parent.parents):
            if str(parent) != "/":
                args.extend(["--dir", str(parent)])
        args.extend(["--ro-bind", str(binary), str(binary)])

    args.extend(
        [
            "--proc",
            "/proc",
            "--ro-bind",
            "/proc/sys",
            "/proc/sys",
            "--dev",
            "/dev",
            "--size",
            "33554432",
            "--tmpfs",
            "/tmp",
            "--size",
            "4194304",
            "--tmpfs",
            "/run",
            "--size",
            "4194304",
            "--tmpfs",
            "/var",
            "--size",
            "4194304",
            "--tmpfs",
            "/sys",
            "--size",
            "4194304",
            "--tmpfs",
            "/etc",
        ]
    )

    # The sandbox gets only small synthetic name-service and identity files.
    if sandbox_etc is not None:
        for name in ("passwd", "group", "nsswitch.conf", "hosts", "resolv.conf"):
            args.extend(["--ro-bind", f"/work/sandbox-etc/{name}", f"/etc/{name}"])

    return args


def _sandbox_smoke_test(bwrap: Path, binary: Path) -> bool:
    if not Path("/usr/bin/true").is_file():
        return False
    try:
        command = [*_bwrap_prefix(bwrap, binary), "--", "/usr/bin/true"]
        completed = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            shell=False,
            check=False,
            timeout=SANDBOX_CHECK_TIMEOUT,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return False
    return completed.returncode == 0


def _safe_startup_diagnostic(output: bytes, status: str) -> dict[str, str]:
    """Return bounded, non-sensitive failure metadata; never return WaterWall output."""
    text = output.decode("utf-8", errors="replace")
    lowered = text.casefold()

    if STARTUP_MARKER.decode("ascii") in text:
        stage = "socket_manager_startup"
    elif "Core: parsing config file" in text and "complete" in text:
        stage = "node_graph_build_or_start"
    elif "Core: begin parsing config file" in text:
        stage = "node_config_parse"
    elif "Parsing core settings complete" in text:
        stage = "node_config_load"
    elif "Starting Waterwall version" in text:
        stage = "core_runtime_initialization"
    else:
        stage = "binary_or_core_settings_initialization"

    if status == "startup_window_passed":
        code = "none"
        message = "WaterWall reached the startup marker and passed the isolated observation window."
    elif status == "output_limit":
        code = "runtime_output_limit"
        message = "WaterWall produced more diagnostic output than the validator allows; raw output was discarded."
    elif status == "sandbox_execution_failed":
        code = "sandbox_process_launch_failed"
        message = "The WaterWall process could not be started inside the isolated sandbox."
    elif status == "startup_not_confirmed":
        code = "startup_marker_timeout"
        message = "WaterWall stayed alive, but the startup marker was not observed before the time limit."
    elif "error while loading shared libraries" in lowered or "cannot open shared object file" in lowered:
        code = "missing_shared_library"
        message = "The isolated process could not load a required shared library. Check the installed Core binary and its runtime libraries."
    elif "coresettings:" in lowered or ('core json' in lowered and "Parsing core settings complete" not in text):
        stage = "core_settings_parse"
        code = "core_settings_rejected"
        message = "WaterWall rejected the temporary core settings used by the isolated validator."
    elif "failed to initialize the operating-system secure random provider" in lowered:
        stage = "global_state_initialization"
        code = "core_secure_random_init_failed"
        message = "WaterWall could not initialize its operating-system secure random provider inside the sandbox."
    elif "failed to initialize process fast-random state" in lowered:
        stage = "global_state_initialization"
        code = "core_fast_random_init_failed"
        message = "WaterWall could not initialize its process-wide fast random generator."
    elif "failed to initialize cryptography:" in lowered:
        stage = "global_state_initialization"
        code = "core_crypto_backend_init_failed"
        message = "WaterWall could not initialize its cryptographic backend. The backend's raw error detail is intentionally withheld."
    elif "failed to initialize c-ares:" in lowered:
        stage = "global_state_initialization"
        code = "core_dns_library_init_failed"
        message = "WaterWall could not initialize its DNS support library inside the sandbox."
    elif any(
        phrase in lowered
        for phrase in (
            "failed to construct internal logger",
            "failed to construct core logger",
            "failed to construct network logger",
            "failed to construct dns logger",
        )
    ):
        stage = "global_state_initialization"
        code = "core_logger_init_failed"
        message = "WaterWall could not initialize one of its process-wide loggers."
    elif any(
        phrase in lowered
        for phrase in (
            "failed to allocate worker registry",
            "failed to construct master-pool metadata",
            "failed to allocate worker shortcut registry",
            "failed to create worker ",
            "failed to construct mandatory manager metadata",
        )
    ):
        stage = "global_state_initialization"
        code = "core_worker_or_manager_init_failed"
        message = "WaterWall could not initialize its worker, pool, or mandatory manager resources."
    elif any(
        phrase in lowered
        for phrase in (
            "failed to construct wio/context/message/timer pool metadata",
            "failed to construct buffer-pool metadata",
            "failed to allocate worker registry",
            "failed to allocate worker shortcut registry",
            "failed to construct mandatory manager metadata",
            "failed to construct master-pool metadata",
            "worker registry size overflow",
            "message admission could not be opened",
        )
    ):
        stage = "global_state_initialization"
        code = "core_worker_or_manager_init_failed"
        message = "WaterWall could not initialize one of its worker, pool, or manager resources inside the sandbox."
    elif "failed to initialize async dns resolver" in lowered:
        stage = "global_state_initialization"
        code = "core_dns_resolver_init_failed"
        message = "WaterWall could not initialize a worker's asynchronous DNS resolver inside the sandbox."
    elif any(
        phrase in lowered
        for phrase in (
            "error setting ",
            "failed to create shutdown self-pipe",
            "failed to register shutdown self-pipe",
            "error double signalmanagerstart",
        )
    ):
        stage = "global_state_initialization"
        code = "core_signal_manager_init_failed"
        message = "WaterWall could not initialize its operating-system signal manager inside the sandbox."
    elif (
        "this waterwall binary was built for a newer x86-64 cpu" in lowered
        or "this waterwall binary was built for a newer x86_64 cpu" in lowered
    ):
        stage = "cpu_feature_check"
        code = "cpu_instruction_set_unavailable"
        message = "The installed WaterWall binary requires CPU or operating-system instruction support that is not exposed to this process."
    elif any(
        phrase in lowered
        for phrase in (
            "invalid process arguments supplied to waterwall",
            "invalid command-line argument",
            "the core json input option",
            "a version argument cannot be combined",
        )
    ):
        stage = "command_line_parse"
        code = "core_cli_arguments_rejected"
        message = "WaterWall rejected the command-line arguments assembled by the isolated runtime validator."
    elif "lwip" in lowered and any(term in lowered for term in ("failed", "error", "unable", "could not")):
        stage = "global_state_initialization"
        code = "core_network_stack_init_failed"
        message = "WaterWall could not initialize its shared TCP/IP stack inside the isolated sandbox."
    elif "json error:" in lowered or "could not parse config" in lowered or "config file" in lowered and "could not be parsed" in lowered:
        code = "node_config_parse_failed"
        message = "WaterWall rejected the generated node configuration while parsing it."
    elif (
        "unknown node type" in lowered
        or "unsupported node type" in lowered
        or re.search(r"node type.{0,80}(not found|unknown|unsupported)", lowered)
        or re.search(r"(not found|unknown|unsupported).{0,80}node type", lowered)
    ):
        code = "node_type_unavailable"
        message = "This installed WaterWall build did not recognize one of the node types in the generated graph."
    elif any(term in lowered for term in ("invalid setting", "unknown setting", "required setting", "settings error")):
        code = "node_settings_rejected"
        message = "WaterWall rejected a setting in the generated node graph."
    elif "layer" in lowered and any(term in lowered for term in ("incompatible", "invalid", "mismatch", "not allowed")):
        code = "node_layer_validation_failed"
        message = "WaterWall rejected the layer arrangement of the generated node graph."
    elif "Core: parsing config file" in text and "complete" in text:
        code = "node_graph_start_failed"
        message = "WaterWall parsed the node file but failed while constructing or starting its node graph."
    elif "Parsing core settings complete" not in text and ("core json" in lowered or "core settings" in lowered):
        code = "core_settings_rejected"
        message = "WaterWall rejected the temporary core settings used by the isolated validator."
    elif not text.strip():
        code = "startup_early_exit_unclassified"
        message = "WaterWall exited before emitting a recognized startup diagnostic. This alone does not establish that the generated node config is invalid."
    else:
        code = "runtime_startup_failed"
        message = "WaterWall exited before the startup marker. The failure occurred during startup; raw logs are intentionally not exposed."

    return {
        "startup_stage": stage,
        "diagnostic_code": code,
        "diagnostic_message": message,
    }

def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=1.0)
    except (OSError, subprocess.TimeoutExpired):
        pass


def _monitor_startup(command: list[str]) -> dict[str, Any]:
    """Wait for WaterWall's pre-socket startup marker, then stop the sandbox."""
    started = time.monotonic()
    process: subprocess.Popen[bytes] | None = None
    selector = selectors.DefaultSelector()
    captured = bytearray()
    truncated = False
    marker_at: float | None = None

    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd="/",
            env={"PATH": "/usr/bin:/bin", "HOME": "/tmp", "TMPDIR": "/tmp", "LANG": "C", "LC_ALL": "C"},
            shell=False,
            close_fds=True,
            start_new_session=True,
        )
        assert process.stdout is not None
        os.set_blocking(process.stdout.fileno(), False)
        selector.register(process.stdout, selectors.EVENT_READ)

        deadline = started + STARTUP_TIMEOUT
        status = "startup_not_confirmed"
        while time.monotonic() < deadline:
            now = time.monotonic()
            wait_for = min(0.1, max(0.0, deadline - now))
            if marker_at is not None:
                wait_for = min(wait_for, max(0.0, POST_STARTUP_GRACE - (now - marker_at)))

            for key, _ in selector.select(wait_for):
                try:
                    chunk = os.read(key.fileobj.fileno(), 8192)
                except OSError:
                    chunk = b""
                if not chunk:
                    try:
                        selector.unregister(key.fileobj)
                    except (KeyError, ValueError):
                        pass
                    continue
                remaining = MAX_OUTPUT_BYTES - len(captured)
                if len(chunk) > remaining:
                    captured.extend(chunk[: max(remaining, 0)])
                    truncated = True
                    status = "output_limit"
                    _kill_process_group(process)
                    break
                captured.extend(chunk)
                if marker_at is None and STARTUP_MARKER in captured:
                    marker_at = time.monotonic()

            if status == "output_limit":
                break

            return_code = process.poll()
            if return_code is not None and not selector.get_map():
                status = "runtime_exited_before_startup"
                break

            if (
                marker_at is not None
                and process.poll() is None
                and time.monotonic() - marker_at >= POST_STARTUP_GRACE
            ):
                status = "startup_window_passed"
                _kill_process_group(process)
                break

        if process.poll() is None:
            _kill_process_group(process)
        elif status == "startup_not_confirmed":
            status = "runtime_exited_before_startup"

        return {
            "status": status,
            "exit_code": process.returncode if status == "runtime_exited_before_startup" else None,
            "startup_marker_seen": marker_at is not None,
            "duration_ms": round((time.monotonic() - started) * 1000),
            "output_truncated": truncated,
            **_safe_startup_diagnostic(bytes(captured), status),
            "message": {
                "startup_window_passed": (
                    "WaterWall reached the node-start marker and remained alive "
                    "through the isolated observation window. The CLI exposes no separate readiness signal."
                ),
                "runtime_exited_before_startup": (
                    "WaterWall exited before the expected node/socket startup marker. "
                    "The config was not accepted as runtime-valid."
                ),
                "startup_not_confirmed": (
                    "The startup marker was not observed before the time limit. "
                    "This result is inconclusive."
                ),
                "output_limit": (
                    "The process exceeded the diagnostic output limit and was stopped."
                ),
            }.get(status, "The isolated runtime check did not complete."),
        }
    except OSError:
        if process is not None and process.poll() is None:
            _kill_process_group(process)
        return {
            "status": "sandbox_execution_failed",
            "exit_code": None,
            "startup_marker_seen": False,
            "duration_ms": round((time.monotonic() - started) * 1000),
            "output_truncated": False,
            "startup_stage": "sandbox_process_launch",
            "diagnostic_code": "sandbox_process_launch_failed",
            "diagnostic_message": "The WaterWall process could not be started inside the isolated sandbox.",
            "message": "The isolated WaterWall process could not be started.",
        }
    finally:
        selector.close()
        if process is not None and process.stdout is not None:
            process.stdout.close()


def _write_stage(work_dir: Path, config: dict[str, Any]) -> Path:
    (work_dir / "libs").mkdir(mode=0o700)
    etc = work_dir / "sandbox-etc"
    etc.mkdir(mode=0o700)
    (etc / "passwd").write_text("root:x:0:0:Sandbox:/tmp:/bin/sh\n", encoding="utf-8")
    (etc / "group").write_text("root:x:0:\n", encoding="utf-8")
    (etc / "nsswitch.conf").write_text("hosts: files\npasswd: files\ngroup: files\n", encoding="utf-8")
    (etc / "hosts").write_text("127.0.0.1 localhost\n::1 localhost\n", encoding="utf-8")
    (etc / "resolv.conf").write_text("nameserver 127.0.0.1\n", encoding="utf-8")

    node_path = work_dir / "nodes.json"
    node_path.write_text(
        json.dumps(config, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
        encoding="utf-8",
    )
    core = {
        "configs": ["nodes.json"],
        "log": {
            "path": "/tmp/ww-manager-logs/",
            "core": {"loglevel": "DEBUG", "file": "core.log", "console": True},
            "network": {"loglevel": "DEBUG", "file": "network.log", "console": True},
            "dns": {"loglevel": "WARN", "file": "dns.log", "console": True},
            "internal": {"loglevel": "WARN", "file": "internal.log", "console": True},
        },
        "misc": {
            "workers": 1,
            "ram-profile": "minimal",
            "splice": False,
            "tcp-tune": False,
            "try-enabling-bbr": False,
            "libs-path": "/work/libs/",
        },
    }
    core_path = work_dir / "core.json"
    core_path.write_text(
        json.dumps(core, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
        encoding="utf-8",
    )
    private_files = [
        node_path,
        core_path,
        *(etc / name for name in ("passwd", "group", "nsswitch.conf", "hosts", "resolv.conf")),
    ]
    for path in private_files:
        path.chmod(0o600)
    return etc


def _sandbox_preflight_failure(
    *,
    stage: str,
    code: str,
    message: str,
    started: float,
    exit_code: int | None,
) -> dict[str, Any]:
    """Build a safe, non-passing result for a failed staged sandbox preflight."""
    return {
        "status": "sandbox_execution_failed",
        "exit_code": exit_code,
        "startup_marker_seen": False,
        "duration_ms": round((time.monotonic() - started) * 1000),
        "output_truncated": False,
        "startup_stage": stage,
        "diagnostic_code": code,
        "diagnostic_message": message,
        "message": message,
    }


def _safe_bwrap_preflight_diagnostic(output: bytes) -> tuple[str, str]:
    """Classify Bubblewrap setup errors without returning its raw stderr."""
    lowered = output[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").casefold()
    if "operation not permitted" in lowered:
        return (
            "sandbox_namespace_or_mount_denied",
            "Bubblewrap could not create a required namespace or mount the staged filesystem under the current system policy.",
        )
    if "permission denied" in lowered:
        return (
            "sandbox_path_permission_denied",
            "Bubblewrap was denied access to a required path while preparing the staged sandbox.",
        )
    if "no such file or directory" in lowered:
        return (
            "sandbox_staged_path_missing",
            "A required executable or staged path was unavailable inside the sandbox setup.",
        )
    if "invalid argument" in lowered:
        return (
            "sandbox_namespace_or_mount_invalid",
            "The kernel rejected an argument used to prepare the staged sandbox namespaces or mounts.",
        )
    return (
        "sandbox_staged_mount_setup_failed",
        "Bubblewrap could not prepare the staged filesystem used by runtime validation.",
    )


def _run_staged_sandbox_preflight(
    binary: Path,
    bwrap: Path,
    work_dir: Path,
    sandbox_etc: Path,
) -> dict[str, Any] | None:
    """Verify the exact staged mounts and executable inside Bubblewrap before config startup.

    The first probe runs only /usr/bin/true with the same /work and synthetic /etc
    mounts as the real validator. The second runs the ownership-verified WaterWall
    binary's documented --version command in that same sandbox. Neither probe
    loads a tunnel config or starts a listener.
    """
    prefix = [
        *_bwrap_prefix(bwrap, binary, work_dir, sandbox_etc),
        "--chdir",
        "/work",
    ]
    environment = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "LANG": "C",
        "LC_ALL": "C",
    }

    filesystem_started = time.monotonic()
    filesystem_command = [*prefix, "--", "/usr/bin/true"]
    try:
        filesystem = subprocess.run(
            filesystem_command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd="/",
            env=environment,
            shell=False,
            check=False,
            timeout=SANDBOX_PREFLIGHT_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return _sandbox_preflight_failure(
            stage="sandbox_filesystem_preflight",
            code="sandbox_filesystem_preflight_timeout",
            message="Bubblewrap did not finish preparing the staged filesystem within the preflight time limit.",
            started=filesystem_started,
            exit_code=None,
        )
    except (OSError, ValueError):
        return _sandbox_preflight_failure(
            stage="sandbox_process_launch",
            code="sandbox_process_launch_failed",
            message="The Bubblewrap preflight process could not be started.",
            started=filesystem_started,
            exit_code=None,
        )

    if filesystem.returncode != 0:
        code, message = _safe_bwrap_preflight_diagnostic(filesystem.stderr or b"")
        return _sandbox_preflight_failure(
            stage="sandbox_filesystem_preflight",
            code=code,
            message=message,
            started=filesystem_started,
            exit_code=filesystem.returncode,
        )

    binary_started = time.monotonic()
    version_command = [*prefix, "--", str(binary), "--version"]
    try:
        version = subprocess.run(
            version_command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            cwd="/",
            env=environment,
            shell=False,
            check=False,
            timeout=SANDBOX_PREFLIGHT_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return _sandbox_preflight_failure(
            stage="sandbox_binary_preflight",
            code="sandbox_binary_preflight_timeout",
            message="The WaterWall binary did not complete its isolated version probe within the time limit.",
            started=binary_started,
            exit_code=None,
        )
    except (OSError, ValueError):
        return _sandbox_preflight_failure(
            stage="sandbox_binary_preflight",
            code="sandbox_binary_preflight_failed",
            message="The WaterWall binary could not be started after the staged Bubblewrap filesystem preflight passed.",
            started=binary_started,
            exit_code=None,
        )

    version_output = (version.stdout or b"")[:MAX_OUTPUT_BYTES] + b"\n" + (version.stderr or b"")[:MAX_OUTPUT_BYTES]
    if version.returncode != 0 or WATERWALL_VERSION_PATTERN.search(
        version_output.decode("utf-8", errors="replace")
    ) is None:
        lowered = version_output.decode("utf-8", errors="replace").casefold()
        code = (
            "sandbox_binary_dependency_missing"
            if "error while loading shared libraries" in lowered or "cannot open shared object file" in lowered
            else "sandbox_binary_preflight_failed"
        )
        message = (
            "The staged Bubblewrap filesystem mounted successfully, but the WaterWall binary could not load a required shared library."
            if code == "sandbox_binary_dependency_missing"
            else "The staged Bubblewrap filesystem mounted successfully, but the WaterWall binary did not return a valid version inside the sandbox."
        )
        return _sandbox_preflight_failure(
            stage="sandbox_binary_preflight",
            code=code,
            message=message,
            started=binary_started,
            exit_code=version.returncode,
        )

    return None


def _run_one_config(binary: Path, bwrap: Path, config: dict[str, Any]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="ww-manager-runtime-") as directory:
        work_dir = Path(directory)
        work_dir.chmod(0o700)
        sandbox_etc = _write_stage(work_dir, config)
        preflight_failure = _run_staged_sandbox_preflight(binary, bwrap, work_dir, sandbox_etc)
        if preflight_failure is not None:
            return preflight_failure

        command = [
            *_bwrap_prefix(bwrap, binary, work_dir, sandbox_etc),
            "--chdir",
            "/work",
            "--",
            str(binary),
            "--verbose",
            "--config:/work/core.json",
        ]
        return _monitor_startup(command)


def _sandbox_bootstrap_graph() -> dict[str, Any]:
    """Build a harmless loopback-only graph to diagnose WaterWall inside bwrap.

    This probe reuses _run_one_config, so it gets the same staged core.json,
    filesystem mounts, namespaces, dropped capabilities, and startup monitor
    as the submitted endpoint graphs. Its listener exists only in the private
    network namespace and is never exposed on the host.
    """
    return {
        "name": "manager-runtime-bootstrap-probe",
        "author": "waterwall-manager",
        "config-version": 1,
        "core-minimum-version": 0,
        "nodes": [
            {
                "name": "probe-listener",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 29999},
                "next": "probe-connector",
            },
            {
                "name": "probe-connector",
                "type": "TcpConnector",
                "settings": {"address": "127.0.0.1", "port": 29998},
            },
        ],
    }


def _safe_node_type_labels(config: dict[str, Any]) -> tuple[list[str], bool]:
    """Return bounded, non-sensitive node type labels from one validated graph."""
    types: set[str] = set()
    nodes = config.get("nodes")
    if isinstance(nodes, list):
        for node in nodes:
            if not isinstance(node, dict):
                continue
            node_type = node.get("type")
            if isinstance(node_type, str) and NODE_TYPE_PATTERN.fullmatch(node_type):
                types.add(node_type)
    ordered = sorted(types)
    return ordered[:MAX_REPORTED_NODE_TYPES], len(ordered) > MAX_REPORTED_NODE_TYPES



MAX_MULTI_TUNNEL_RUNTIME_COUNT = 32
MAX_MULTI_TUNNEL_RUNTIME_BYTES = 16 * 1024 * 1024
MAX_MULTI_TUNNEL_GRAPH_BYTES = 1024 * 1024
TUNNEL_ID_PATTERN = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)


def _write_multi_tunnel_stage(work_dir: Path, tunnels: list[dict[str, Any]]) -> Path:
    """Stage private graphs and a multi-config wrapper for one isolated Core process."""
    if not tunnels:
        raise ValueError("At least one tunnel graph is required")
    sandbox_etc = _write_stage(work_dir, tunnels[0]["config"])
    (work_dir / "nodes.json").unlink(missing_ok=True)
    tunnel_root = work_dir / "tunnels"
    tunnel_root.mkdir(mode=0o700)
    config_paths: list[str] = []
    for item in sorted(tunnels, key=lambda value: value["tunnel_id"]):
        relative_path = f"tunnels/{item['tunnel_id']}.json"
        graph_path = work_dir / relative_path
        graph_payload = json.dumps(
            item["config"],
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
        graph_path.write_bytes(graph_payload)
        graph_path.chmod(0o600)
        config_paths.append(relative_path)

    core = {
        "configs": config_paths,
        "log": {
            "path": "/tmp/ww-manager-logs/",
            "core": {"loglevel": "INFO", "file": "core.log", "console": True},
            "network": {"loglevel": "INFO", "file": "network.log", "console": True},
            "dns": {"loglevel": "WARN", "file": "dns.log", "console": True},
            "internal": {"loglevel": "WARN", "file": "internal.log", "console": True},
        },
        "misc": {
            "workers": 1,
            "ram-profile": "minimal",
            "splice": False,
            "tcp-tune": False,
            "try-enabling-bbr": False,
        },
    }
    core_path = work_dir / "core.json"
    core_path.write_text(
        json.dumps(core, ensure_ascii=False, allow_nan=False, separators=(",", ":")),
        encoding="utf-8",
    )
    core_path.chmod(0o600)
    return sandbox_etc


def _run_multi_tunnel_generation(
    binary: Path,
    bwrap: Path,
    tunnels: list[dict[str, Any]],
) -> dict[str, Any]:
    """Start the exact multi-config Core wrapper in a disposable networkless sandbox."""
    with tempfile.TemporaryDirectory(prefix="ww-manager-multi-runtime-") as directory:
        work_dir = Path(directory)
        work_dir.chmod(0o700)
        sandbox_etc = _write_multi_tunnel_stage(work_dir, tunnels)
        preflight_failure = _run_staged_sandbox_preflight(binary, bwrap, work_dir, sandbox_etc)
        if preflight_failure is not None:
            return preflight_failure
        command = [
            *_bwrap_prefix(bwrap, binary, work_dir, sandbox_etc),
            "--chdir",
            "/work",
            "--",
            str(binary),
            "--verbose",
            "--config:/work/core.json",
        ]
        return _monitor_startup(command)


def validate_runtime_multi_tunnel(
    tunnels: object,
    *,
    expected_waterwall_version: str,
    expected_binary_sha256: str,
) -> dict[str, Any]:
    """Validate all exact local graphs together against one build-bound Core binary.

    The wrapper and graph files exist only in a private temporary directory and
    are mounted read-only in a fresh Bubblewrap namespace. No host network,
    listener, service, firewall or active Core config is changed.
    """
    base = {
        "status": "invalid_request",
        "available": False,
        "runtime_validation_attempted": False,
        "runtime_validation_performed": False,
        "runtime_validation_passed": False,
        "waterwall_version": None,
        "core_build_fingerprint": None,
        "tunnel_count": 0,
        "tunnels": [],
        "startup_result": None,
    }
    if sys.platform != "linux":
        return {
            **base,
            "status": "unavailable",
            "reason": "Isolated multi-tunnel runtime validation is supported on Linux only.",
        }
    if (
        not isinstance(expected_waterwall_version, str)
        or not 1 <= len(expected_waterwall_version) <= 64
        or not isinstance(expected_binary_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_binary_sha256) is None
    ):
        return {**base, "reason": "The staged candidate build fingerprint is invalid."}
    if not isinstance(tunnels, list) or not 1 <= len(tunnels) <= MAX_MULTI_TUNNEL_RUNTIME_COUNT:
        return {
            **base,
            "reason": "A runtime validation batch must contain between 1 and 32 tunnel graphs.",
        }

    normalized: list[dict[str, Any]] = []
    tunnel_ids: set[str] = set()
    tunnel_names: set[str] = set()
    aggregate_bytes = 0
    safe_errors: list[str] = []
    for item in tunnels:
        if not isinstance(item, dict) or set(item) != {"name", "tunnel_id", "config"}:
            return {**base, "reason": "A runtime validation graph entry is invalid."}
        name = item.get("name")
        tunnel_id = item.get("tunnel_id")
        config = item.get("config")
        if (
            not isinstance(name, str)
            or not name
            or name != name.strip()
            or len(name) > 80
            or any(ord(character) < 32 or ord(character) == 127 for character in name)
            or not isinstance(tunnel_id, str)
            or TUNNEL_ID_PATTERN.fullmatch(tunnel_id) is None
            or tunnel_id in tunnel_ids
            or name.casefold() in tunnel_names
            or not isinstance(config, dict)
        ):
            return {**base, "reason": "Runtime validation graph identifiers or names are invalid."}
        try:
            graph_payload = json.dumps(
                config,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            return {**base, "reason": "A runtime validation graph is not finite JSON."}
        if len(graph_payload) > MAX_MULTI_TUNNEL_GRAPH_BYTES:
            return {
                **base,
                "status": "invalid_request",
                "reason": "One tunnel graph exceeds the 1 MiB runtime validation limit.",
            }
        aggregate_bytes += len(graph_payload)
        if aggregate_bytes > MAX_MULTI_TUNNEL_RUNTIME_BYTES:
            return {
                **base,
                "status": "invalid_request",
                "reason": "The multi-tunnel runtime validation batch exceeds the 16 MiB limit.",
            }
        graph_report = validate_config_graph(config)
        if not graph_report.get("valid", False):
            return {
                **base,
                "status": "graph_validation_failed",
                "reason": "A tunnel graph did not pass Manager-side graph validation.",
            }
        tunnel_ids.add(tunnel_id)
        tunnel_names.add(name.casefold())
        labels, truncated = _safe_node_type_labels(config)
        normalized.append({
            "name": name,
            "tunnel_id": tunnel_id,
            "config": config,
            "node_types": labels,
            "node_types_truncated": truncated,
        })

    runtime = probe_manager_owned_waterwall_binary()
    if runtime.get("status") != "ready" or not isinstance(runtime.get("binary"), dict):
        return {
            **base,
            "status": "runtime_unavailable",
            "reason": "A Manager-owned WaterWall Core binary is not installed or its ownership could not be verified.",
            "binary_probe_status": runtime.get("status"),
        }
    binary_data = runtime["binary"]
    binary_sha256 = binary_data.get("sha256")
    version = runtime.get("probe", {}).get("version")
    platform_info = runtime.get("platform")
    platform_fields = ("system", "machine", "python_platform")
    valid_platform = isinstance(platform_info, dict) and all(
        isinstance(platform_info.get(field), str)
        and 0 < len(platform_info[field]) <= 64
        for field in platform_fields
    )
    if (
        not isinstance(binary_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", binary_sha256) is None
        or not isinstance(version, str)
        or not version
        or len(version) > 64
        or not valid_platform
    ):
        return {
            **base,
            "status": "runtime_fingerprint_unavailable",
            "reason": "The installed WaterWall executable does not have a complete build fingerprint.",
        }
    fingerprint = {
        "algorithm": "sha256",
        "binary_sha256": binary_sha256,
        "waterwall_version": version,
        "platform": {field: platform_info[field] for field in platform_fields},
    }
    if (
        version != expected_waterwall_version
        or not hmac.compare_digest(binary_sha256, expected_binary_sha256)
    ):
        return {
            **base,
            "status": "runtime_fingerprint_mismatch",
            "available": True,
            "waterwall_version": version,
            "core_build_fingerprint": fingerprint,
            "reason": "The installed Core build no longer matches the exact candidate version and SHA-256.",
        }

    binary = Path(binary_data.get("path", ""))
    if not binary.is_absolute() or _safe_executable(binary) is None:
        return {
            **base,
            "status": "runtime_unavailable",
            "available": False,
            "waterwall_version": version,
            "core_build_fingerprint": fingerprint,
            "reason": "The exact Manager-owned WaterWall executable is no longer available as a safe executable.",
        }
    bwrap = _find_bwrap()
    if bwrap is None or not _sandbox_smoke_test(bwrap, binary):
        return {
            **base,
            "status": "sandbox_unavailable",
            "available": False,
            "waterwall_version": version,
            "core_build_fingerprint": fingerprint,
            "reason": "The required Bubblewrap namespaces are unavailable. No tunnel graph was executed.",
        }

    runtime_attempted = True
    startup_result = _run_multi_tunnel_generation(binary, bwrap, normalized)
    runtime_performed = startup_result.get("status") in {
        "startup_window_passed",
        "runtime_exited_before_startup",
        "startup_not_confirmed",
        "output_limit",
    }

    # Re-probe after startup so a concurrent binary replacement cannot receive
    # a positive result under the fingerprint captured before execution.
    after = probe_manager_owned_waterwall_binary()
    after_sha256 = after.get("binary", {}).get("sha256") if isinstance(after.get("binary"), dict) else None
    after_version = after.get("probe", {}).get("version") if isinstance(after.get("probe"), dict) else None
    build_unchanged = (
        after.get("status") == "ready"
        and after_version == expected_waterwall_version
        and isinstance(after_sha256, str)
        and hmac.compare_digest(after_sha256, expected_binary_sha256)
    )
    passed = runtime_performed and startup_result.get("status") == "startup_window_passed" and build_unchanged
    final_status = (
        "startup_window_passed" if passed
        else "runtime_fingerprint_changed" if not build_unchanged
        else "rejected" if runtime_performed and startup_result.get("status") in {"runtime_exited_before_startup", "output_limit"}
        else "inconclusive"
    )
    tunnel_evidence = [
        {
            "name": item["name"],
            "startup_status": "observed_in_combined_generation_startup" if passed else "not_confirmed",
            "node_types_in_graph": item["node_types"],
            "node_types_truncated": item["node_types_truncated"],
            "independently_validated": False,
        }
        for item in normalized
    ]
    return {
        "status": final_status,
        "available": True,
        "runtime_validation_attempted": runtime_attempted,
        "runtime_validation_performed": runtime_performed,
        "runtime_validation_passed": passed,
        "waterwall_version": version,
        "core_build_fingerprint": fingerprint,
        "tunnel_count": len(normalized),
        "tunnels": tunnel_evidence,
        "startup_result": startup_result,
        "isolation": {
            "backend": "bubblewrap",
            "namespaces": ["user", "pid", "mount", "network", "ipc", "uts"],
            "network": "isolated; no host interfaces or routes",
            "filesystem": "read-only system mounts and candidate graph files; private tmpfs logs",
            "capabilities": "dropped",
            "host_sysctls": "read-only",
        },
        "message": (
            "The exact multi-tunnel Core wrapper loaded every graph and reached the startup marker in an isolated observation window."
            if passed
            else "The multi-tunnel generation did not receive a positive exact-build runtime acceptance result."
        ),
        "limitations": [
            "All tunnel graphs were loaded together in one isolated Core process; this is not an exhaustive independent per-node support guarantee.",
            "The fresh network namespace cannot verify real peer connectivity, public binds, host firewall rules or host port conflicts.",
            "The sandbox process is stopped after the startup observation window; no Core service is started or left running.",
            "Privileged listeners and TUN/device nodes are not validated because capabilities are dropped and /dev/net/tun is not exposed.",
        ],
    }

def validate_runtime_pair(body: dict[str, Any]) -> dict[str, Any]:
    """Validate two already-compiled graphs in independent, networkless sandboxes."""
    if sys.platform != "linux":
        return {
            "status": "unavailable",
            "available": False,
            "reason": "Isolated WaterWall runtime validation is currently supported on Linux only.",
            "client": None,
            "server": None,
        }

    try:
        payload_size = len(
            json.dumps(body, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
        )
    except (TypeError, ValueError):
        return {
            "status": "invalid_request",
            "available": False,
            "reason": "The request must contain JSON-compatible config objects.",
            "client": None,
            "server": None,
        }
    if payload_size > MAX_CONFIG_BYTES:
        return {
            "status": "invalid_request",
            "available": False,
            "reason": f"The combined request exceeds the {MAX_CONFIG_BYTES}-byte limit.",
            "client": None,
            "server": None,
        }

    configs: dict[str, Any] = {}
    for role in ("client", "server"):
        value = body.get(f"{role}_config")
        if not isinstance(value, dict):
            return {
                "status": "invalid_request",
                "available": False,
                "reason": f"{role}_config must be a JSON object.",
                "client": None,
                "server": None,
            }
        graph = validate_config_graph(value)
        if not graph.get("valid", False):
            return {
                "status": "graph_validation_failed",
                "available": False,
                "reason": f"The {role} graph did not pass manager-side validation.",
                "errors": graph.get("errors", []),
                "client": None,
                "server": None,
            }
        configs[role] = value

    node_type_labels = {
        role: _safe_node_type_labels(configs[role])
        for role in ("client", "server")
    }

    runtime = probe_manager_owned_waterwall_binary()
    if runtime.get("status") != "ready" or not runtime.get("binary", {}).get("path"):
        return {
            "status": "runtime_unavailable",
            "available": False,
            "reason": "A Manager-owned WaterWall Core binary is not installed or its ownership could not be verified. Install it through this Manager first.",
            "binary_probe_status": runtime.get("status"),
            "client": None,
            "server": None,
        }

    binary_sha256 = runtime.get("binary", {}).get("sha256")
    version = runtime.get("probe", {}).get("version")
    platform_info = runtime.get("platform")
    platform_fields = ("system", "machine", "python_platform")
    valid_platform = isinstance(platform_info, dict) and all(
        isinstance(platform_info.get(field), str)
        and 0 < len(platform_info[field]) <= 64
        for field in platform_fields
    )
    if (
        not isinstance(binary_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", binary_sha256) is None
        or not isinstance(version, str)
        or not version
        or len(version) > 64
        or not valid_platform
    ):
        return {
            "status": "runtime_fingerprint_unavailable",
            "available": False,
            "reason": "The Manager-owned WaterWall executable does not have a complete, stable SHA-256 build identity. No config was passed to WaterWall.",
            "binary_probe_status": runtime.get("status"),
            "client": None,
            "server": None,
        }

    core_build_fingerprint = {
        "algorithm": "sha256",
        "binary_sha256": binary_sha256,
        "waterwall_version": version,
        "platform": {field: platform_info[field] for field in platform_fields},
    }

    binary = Path(runtime["binary"]["path"])
    bwrap = _find_bwrap()
    if bwrap is None:
        return {
            "status": "sandbox_unavailable",
            "available": False,
            "reason": "bubblewrap is not installed at a trusted system path. No unsandboxed fallback is permitted.",
            "waterwall_version": version,
            "core_build_fingerprint": core_build_fingerprint,
            "client": None,
            "server": None,
        }

    if not _sandbox_smoke_test(bwrap, binary):
        return {
            "status": "sandbox_unavailable",
            "available": False,
            "reason": "The required user, PID, mount and network namespaces could not be created. No WaterWall config was run.",
            "waterwall_version": version,
            "core_build_fingerprint": core_build_fingerprint,
            "client": None,
            "server": None,
        }

    results = {
        role: _run_one_config(binary, bwrap, configs[role])
        for role in ("client", "server")
    }
    passed = all(result["status"] == "startup_window_passed" for result in results.values())

    # If either submitted graph fails, run a small loopback-only graph through
    # the exact same WaterWall + bubblewrap path. This distinguishes a general
    # sandbox/runtime bootstrap failure from a failure specific to the endpoint
    # graphs without weakening isolation or exposing raw WaterWall logs.
    sandbox_runtime_probe = None
    if not passed:
        sandbox_runtime_probe = _run_one_config(binary, bwrap, _sandbox_bootstrap_graph())

    endpoint_evidence = {}
    for role in ("client", "server"):
        graph_observed = results[role]["status"] == "startup_window_passed"
        endpoint_evidence[role] = {
            "startup_status": results[role]["status"],
            "graph_startup_observed": graph_observed,
            "node_types_in_graph": node_type_labels[role][0],
            "node_types_truncated": node_type_labels[role][1],
            "node_type_evidence": [
                {
                    "node_type": node_type,
                    "status": "observed_in_combined_graph_startup" if graph_observed else "not_confirmed",
                    "method": "combined_graph_startup",
                    "independently_validated": False,
                }
                for node_type in node_type_labels[role][0]
            ],
        }

    capability_probe = {
        "status": "graph_startup_observed" if passed else "not_confirmed",
        "method": "isolated_graph_startup",
        "waterwall_version": version,
        "core_build_fingerprint": core_build_fingerprint,
        "endpoints": endpoint_evidence,
        "scope": (
            "Lists only sanitized type labels present in the exact submitted endpoint graphs. "
            "An observed type means only that the combined endpoint graph containing it reached "
            "the startup marker and survived the isolated observation window. Each entry sets "
            "independently_validated=false: it is not an isolated per-node test or a general "
            "support guarantee. The evidence is bound to the exact SHA-256 executable fingerprint."
        ),
    }
    inconclusive = any(
        result["status"] in {"startup_not_confirmed", "sandbox_execution_failed"}
        for result in results.values()
    )
    return {
        "status": "startup_window_passed" if passed else "inconclusive" if inconclusive else "rejected",
        "available": True,
        "isolation": {
            "backend": "bubblewrap",
            "namespaces": ["user", "pid", "mount", "network", "ipc", "uts"],
            "network": "isolated; no host interfaces or routes",
            "filesystem": "minimal read-only system mounts; read-only staged configs; tmpfs logs",
            "capabilities": "dropped",
            "host_sysctls": "read-only",
        },
        "waterwall_version": version,
        "core_build_fingerprint": core_build_fingerprint,
        "capability_probe": capability_probe,
        "sandbox_runtime_probe": sandbox_runtime_probe,
        "client": results["client"],
        "server": results["server"],
        "message": (
            "Both endpoint configs reached the node-start marker and survived the isolated observation window. This is not an end-to-end connectivity test."
            if passed
            else "At least one endpoint did not pass the isolated startup window. Review the per-endpoint status before proceeding."
        ),
        "limitations": [
            "The endpoint runs each config in a fresh network namespace and cannot verify real peer connectivity, public bind addresses, firewall rules or host port conflicts.",
            "The config is stopped automatically after the startup window; it is not deployed or left running.",
            "This is startup/runtime validation, not a production end-to-end tunnel test.",
            "Capabilities are dropped and /dev/net/tun is not exposed; privileged listeners and TUN/device nodes are not validated by this profile.",
            "Node-type evidence is limited to the combined graphs that reached the startup marker; it is not an exhaustive or per-node capability guarantee.",
        ],
    }
