import hashlib

from fastapi.testclient import TestClient

from waterwall_manager import runtime_probe
from waterwall_manager.main import app
from waterwall_manager.runtime_probe import probe_waterwall_binary

client = TestClient(app)
def write_fake_binary(
    tmp_path,
    body: str = "printf 'Waterwall version 1.46.96\\n'\n",
    mode: int = 0o755,
):
    binary = tmp_path / "Waterwall"
    binary.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    binary.chmod(mode)
    return binary


def test_probe_executes_only_documented_version_flag(tmp_path) -> None:
    arguments_file = tmp_path / "arguments.txt"
    binary = write_fake_binary(
        tmp_path,
        f"""printf '%s\\n' "$@" > '{arguments_file}'
printf 'Waterwall version 1.46.96\\n'
""",
    )

    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "ready"
    assert result["probe"]["version"] == "1.46.96"
    expected_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
    assert result["binary"]["sha256"] == expected_sha256
    assert result["build_fingerprint"] == {
        "algorithm": "sha256",
        "sha256": expected_sha256,
        "version": "1.46.96",
        "platform": result["platform"],
    }
    assert result["capabilities"]["binary_fingerprint"] == "sha256_computed"
    assert arguments_file.read_text(encoding="utf-8").splitlines() == ["--version"]
    assert result["runtime_validation"]["available"] is False
    assert result["capabilities"]["node_support"] == "unknown_until_runtime_validation"


def test_probe_invalidates_fingerprint_when_binary_changes_during_version_check(tmp_path, monkeypatch) -> None:
    binary = write_fake_binary(tmp_path)
    original_probe = runtime_probe._probe_version

    def replace_binary_after_version_check(path):
        result = original_probe(path)
        path.write_text("#!/bin/sh\\nprintf 'Waterwall version 1.46.97\\n'\\n", encoding="utf-8")
        path.chmod(0o755)
        return result

    monkeypatch.setattr(runtime_probe, "_probe_version", replace_binary_after_version_check)
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "probe_failed"
    assert result["probe"]["status"] == "binary_changed_during_probe"
    assert result["errors"][0]["code"] == "binary_changed_during_probe"
    assert "sha256" not in result["binary"]
    assert "build_fingerprint" not in result


def test_probe_fails_closed_when_binary_cannot_be_fingerprinted(tmp_path, monkeypatch) -> None:
    binary = write_fake_binary(tmp_path)
    monkeypatch.setattr(
        runtime_probe,
        "_fingerprint_binary",
        lambda _path: (_ for _ in ()).throw(OSError("private filesystem detail")),
    )
    monkeypatch.setattr(
        runtime_probe,
        "_probe_version",
        lambda *_: (_ for _ in ()).throw(AssertionError("version command must not run")),
    )

    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "fingerprint_failed"
    assert result["errors"][0]["code"] == "binary_fingerprint_failed"
    assert result["probe"]["attempted"] is False
    assert "private filesystem detail" not in str(result)


def test_probe_finds_a_conventional_candidate_without_path_search(tmp_path) -> None:
    binary = write_fake_binary(tmp_path)
    result = probe_waterwall_binary(environ={}, candidates=(binary,))

    assert result["status"] == "ready"
    assert result["binary"]["path"] == str(binary.resolve())


def test_probe_does_not_fall_back_when_explicit_binary_path_is_invalid(tmp_path) -> None:
    fallback = write_fake_binary(tmp_path)
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": "relative/Waterwall"},
        candidates=(fallback,),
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
    binary = write_fake_binary(tmp_path, "printf 'not a WaterWall build\\n'\n")
    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "probe_failed"
    assert result["probe"]["version"] is None
    assert result["probe"]["status"] == "unexpected_output"


def test_probe_times_out_and_kills_the_probe_process_group(tmp_path, monkeypatch) -> None:
    binary = write_fake_binary(tmp_path, "sleep 5\n")
    monkeypatch.setattr(runtime_probe, "VERSION_TIMEOUT_SECONDS", 0.05)

    result = probe_waterwall_binary(
        environ={"WATERWALL_BINARY": str(binary)},
        candidates=(),
    )

    assert result["status"] == "probe_failed"
    assert result["probe"]["status"] == "timeout"


def test_runtime_probe_http_endpoint_uses_only_server_configuration(monkeypatch) -> None:
    monkeypatch.delenv("WATERWALL_BINARY", raising=False)
    monkeypatch.setattr(runtime_probe, "DEFAULT_BINARY_CANDIDATES", ())

    response = client.post(
        "/api/runtime/probe",
        json={"binary_path": "/tmp/untrusted-user-binary", "command": "anything"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "not_found"
    assert response.json()["probe"]["attempted"] is False

