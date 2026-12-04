from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import struct
import zipfile
from pathlib import Path

import pytest

HELPER_PATH = Path(__file__).parents[1] / "libexec" / "waterwall-manager-core"
loader = importlib.machinery.SourceFileLoader("waterwall_manager_core_helper", str(HELPER_PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec is not None
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


@pytest.mark.parametrize(
    ("machine", "expected"),
    [
        ("x86_64", "amd64"),
        ("amd64", "amd64"),
        ("aarch64", "arm64"),
        ("arm64", "arm64"),
    ],
)
def test_supported_machine_aliases(monkeypatch, machine: str, expected: str) -> None:
    monkeypatch.setattr(helper.platform, "machine", lambda: machine)
    assert helper._arch() == expected


def test_unsupported_machine_is_rejected(monkeypatch) -> None:
    monkeypatch.setattr(helper.platform, "machine", lambda: "riscv64")
    with pytest.raises(helper.HelperError) as error:
        helper._arch()
    assert error.value.code == "unsupported_architecture"


@pytest.mark.parametrize(
    ("version", "expected"),
    [("1.6.2", "v1.6.2"), ("v1.6.2", "v1.6.2"), ("v2.0.0-rc.1", "v2.0.0-rc.1")],
)
def test_release_version_normalization(version: str, expected: str) -> None:
    assert helper._normalise_version(version) == expected


@pytest.mark.parametrize("version", ["latest", "../v1.6.2", "v1", "v1.6.2/Waterwall", ""])
def test_invalid_release_version_is_rejected(version: str) -> None:
    with pytest.raises(helper.HelperError):
        helper._normalise_version(version)


def make_elf(machine: int) -> bytes:
    binary = bytearray(128)
    binary[:4] = b"\x7fELF"
    binary[4] = 2
    binary[5] = 1
    struct.pack_into("<H", binary, 18, machine)
    return bytes(binary)


def make_archive(entries: dict[str, bytes]) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, value in entries.items():
            zipped.writestr(name, value)
    return stream.getvalue()


@pytest.mark.parametrize(("arch", "machine"), [("amd64", 62), ("arm64", 183)])
def test_extracts_only_the_expected_elf_binary(arch: str, machine: int) -> None:
    result = helper._extract_binary(make_archive({"Waterwall": make_elf(machine)}), arch)
    assert result == make_elf(machine)


def test_archive_with_extra_files_is_rejected() -> None:
    archive = make_archive({"Waterwall": make_elf(62), "readme.txt": b"unexpected"})
    with pytest.raises(helper.HelperError) as error:
        helper._extract_binary(archive, "amd64")
    assert error.value.code == "unexpected_archive_contents"


def test_archive_with_wrong_architecture_is_rejected() -> None:
    with pytest.raises(helper.HelperError) as error:
        helper._extract_binary(make_archive({"Waterwall": make_elf(183)}), "amd64")
    assert error.value.code == "architecture_mismatch"


def test_manager_preflight_refuses_preexisting_unowned_paths(tmp_path, monkeypatch) -> None:
    occupied = tmp_path / "existing-waterwall"
    occupied.mkdir()
    monkeypatch.setattr(helper, "CORE_ROOT", occupied)
    monkeypatch.setattr(helper, "CONFIG_ROOT", tmp_path / "config")
    monkeypatch.setattr(helper, "RUNTIME_ROOT", tmp_path / "runtime")
    monkeypatch.setattr(helper, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(helper, "LOG_ROOT", tmp_path / "logs")
    monkeypatch.setattr(helper, "UNIT_FILE", tmp_path / "waterwall-manager-core.service")

    with pytest.raises(helper.HelperError) as error:
        helper._preflight_new_install()

    assert error.value.code == "ownership_conflict"
    assert occupied.is_dir()


def test_log_redaction_hides_credentials() -> None:
    line = "WARN password=example-secret token: bearer-value private_key=\"hidden-key\""
    redacted = helper._redact_log_line(line)
    assert "example-secret" not in redacted
    assert "bearer-value" not in redacted
    assert "hidden-key" not in redacted
    assert redacted.count("[REDACTED]") == 3


def test_systemd_status_queries_only_the_fixed_manager_owned_unit(monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_systemctl(arguments, timeout=12):
        calls.append(arguments)
        return helper.subprocess.CompletedProcess(
            ["systemctl", *arguments],
            0,
            "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\nMainPID=0\n",
            "",
        )

    monkeypatch.setattr(helper, "_systemctl", fake_systemctl)
    result = helper._systemd_properties()

    assert result["LoadState"] == "loaded"
    assert len(calls) == 1
    assert calls[0][0:2] == ["show", helper.UNIT_NAME]
    assert "list-units" not in calls[0]
    assert "list-unit-files" not in calls[0]



def test_systemd_unit_checks_config_ownership_before_core_start() -> None:
    assert "ExecStartPre=/usr/local/libexec/waterwall-manager-core verify-config" in helper.UNIT_CONTENT
    assert "manager_config_required" in HELPER_PATH.read_text(encoding="utf-8")
