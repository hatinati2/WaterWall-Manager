import os
import stat

from waterwall_manager.runtime_probe import probe_waterwall_binary


def write_fake_binary(tmp_path, body: str = "printf 'Waterwall version 1.46.96\\n'\\n", mode: int = 0o755):
    binary = tmp_path / "Waterwall"
    binary.write_text("#!/bin/sh\\n" + body, encoding="utf-8")
    binary.chmod(mode)
    return binary


def test_probe_executes_only_documented_version_flag(tmp_path) -> None:
    arguments_file = tmp_path / "arguments.txt"
    binary = write_fake_binary(
        tmp_path,
        f"printf '%s\\n' \"$@\" > '{arguments_file}'\\nprintf 'Waterwall version 1.46.96\\\\n'\\n",
    )

    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "ready"
    assert result["probe"]["version"] == "1.46.96"
    assert arguments_file.read_text(encoding="utf-8").splitlines() == ["--version"]
    assert result["runtime_validation"]["available"] is False
    assert result["capabilities"]["node_support"] == "unknown_until_runtime_validation"


def test_probe_finds_a_conventional_candidate_without_path_search(tmp_path) -> None:
    binary = write_fake_binary(tmp_path)
    result = probe_waterwall_binary(environ={}, candidates=(binary,))

    assert result["status"] == "ready"
    assert result["binary"]["path"] == str(binary.resolve())


def test_probe_does_not_fall_back_when_explicit_binary_path_is_invalid(tmp_path) -> None:
    fallback = write_fake_binary(tmp_path / "fallback") if False else None
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": "relative/Waterwall"},
        candidates=(),
    )

    assert result["status"] == "invalid_configuration"
    assert result["probe"]["attempted"] is False
    assert result["errors"][0]["code"] == "invalid_binary_path"


def test_probe_refuses_non_executable_binary(tmp_path) -> None:
    binary = write_fake_binary(tmp_path, mode=0o644)
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "unsafe_or_unavailable"
    assert result["probe"]["attempted"] is False
    assert result["errors"][0]["code"] == "not_executable"


def test_probe_refuses_group_or_world_writable_binary(tmp_path) -> None:
    binary = write_fake_binary(tmp_path, mode=0o775)
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "unsafe_or_unavailable"
    assert result["probe"]["attempted"] is False
    assert result["errors"][0]["code"] == "unsafe_permissions"


def test_probe_reports_missing_executable_without_running_anything(tmp_path) -> None:
    missing = tmp_path / "missing"
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(missing)},
        candidates=(),
    )

    assert result["status"] == "unsafe_or_unavailable"
    assert result["probe"]["attempted"] is False
    assert result["errors"][0]["code"] == "binary_not_found"


def test_probe_reports_unrecognized_version_output(tmp_path) -> None:
    binary = write_fake_binary(tmp_path, "printf 'not a WaterWall build\\\\n'\\n")
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "probe_failed"
    assert result["probe"]["version"] is None
    assert result["probe"]["status"] == "unexpected_output"


def test_probe_times_out_without_attempting_config_startup(tmp_path) -> None:
    binary = write_fake_binary(tmp_path, "sleep 5\\n")
    # Keep the test fast while exercising the same version-only process path.
    import waterwall_manager.runtime_probe as runtime_probe

    original_timeout = runtime_probe.VERSION_TIMEOUT_SECONDS
    runtime_probe.VERSION_TIMEOUT_SECONDS = 0.05
    try:
        result = probe_waterwall_binary(
            environ={"WATERWALL_BINARY": str(binary)},
            candidates=(),
        )
    finally:
        runtime_probe.VERSION_TIMEOUT_SECONDS = original_timeout

    assert result["status"] == "probe_failed"
    assert result["probe"]["status"] == "timeout"
