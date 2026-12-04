from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

HELPER_PATH = Path(__file__).parents[1] / "libexec" / "waterwall-manager-core"
loader = importlib.machinery.SourceFileLoader("waterwall_manager_core_helper", str(HELPER_PATH))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec is not None
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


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


class CoreLifecycleHelperTests(unittest.TestCase):
    def test_supported_machine_aliases(self) -> None:
        for machine, expected in (
            ("x86_64", "amd64"),
            ("amd64", "amd64"),
            ("aarch64", "arm64"),
            ("arm64", "arm64"),
        ):
            with self.subTest(machine=machine), patch.object(helper.platform, "machine", return_value=machine):
                self.assertEqual(helper._arch(), expected)

    def test_unsupported_machine_is_rejected(self) -> None:
        with patch.object(helper.platform, "machine", return_value="riscv64"):
            with self.assertRaises(helper.HelperError) as raised:
                helper._arch()
        self.assertEqual(raised.exception.code, "unsupported_architecture")

    def test_release_version_normalization(self) -> None:
        self.assertEqual(helper._normalise_version("1.6.2"), "v1.6.2")
        self.assertEqual(helper._normalise_version("v1.6.2"), "v1.6.2")
        self.assertEqual(helper._normalise_version("v2.0.0-rc.1"), "v2.0.0-rc.1")

    def test_invalid_release_versions_are_rejected(self) -> None:
        for version in ("latest", "../v1.6.2", "v1", "v1.6.2/Waterwall", ""):
            with self.subTest(version=version), self.assertRaises(helper.HelperError):
                helper._normalise_version(version)

    def test_arch_asset_selection_avoids_optimized_x86_builds(self) -> None:
        assets = [
            {"name": "Waterwall-linux-clang-avx512f-x64.zip"},
            {"name": "Waterwall-linux-clang-x64.zip"},
            {"name": "Waterwall-linux-gcc-arm64.zip"},
        ]
        self.assertEqual(helper._select_arch_asset(assets, "amd64"), "Waterwall-linux-clang-x64.zip")
        self.assertEqual(helper._select_arch_asset(assets, "arm64"), "Waterwall-linux-gcc-arm64.zip")

    def test_arm_asset_selection_accepts_aarch64_alias(self) -> None:
        assets = [{"name": "Waterwall-linux-clang-aarch64.zip"}]
        self.assertEqual(helper._select_arch_asset(assets, "arm64"), "Waterwall-linux-clang-aarch64.zip")

    def test_extracts_only_expected_elf_binary(self) -> None:
        for arch, machine in (("amd64", 62), ("arm64", 183)):
            with self.subTest(arch=arch):
                binary = make_elf(machine)
                self.assertEqual(helper._extract_binary(make_archive({"Waterwall": binary}), arch), binary)

    def test_archive_with_extra_files_is_rejected(self) -> None:
        archive = make_archive({"Waterwall": make_elf(62), "readme.txt": b"unexpected"})
        with self.assertRaises(helper.HelperError) as raised:
            helper._extract_binary(archive, "amd64")
        self.assertEqual(raised.exception.code, "unexpected_archive_contents")

    def test_archive_with_wrong_architecture_is_rejected(self) -> None:
        with self.assertRaises(helper.HelperError) as raised:
            helper._extract_binary(make_archive({"Waterwall": make_elf(183)}), "amd64")
        self.assertEqual(raised.exception.code, "architecture_mismatch")

    def test_manager_preflight_refuses_preexisting_unowned_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            occupied = root / "existing-waterwall"
            occupied.mkdir()
            with (
                patch.object(helper, "CORE_ROOT", occupied),
                patch.object(helper, "CONFIG_ROOT", root / "config"),
                patch.object(helper, "RUNTIME_ROOT", root / "runtime"),
                patch.object(helper, "STATE_ROOT", root / "state"),
                patch.object(helper, "LOG_ROOT", root / "logs"),
                patch.object(helper, "UNIT_FILE", root / "waterwall-manager-core.service"),
                self.assertRaises(helper.HelperError) as raised,
            ):
                helper._preflight_new_install()
            self.assertEqual(raised.exception.code, "ownership_conflict")
            self.assertTrue(occupied.is_dir())

    def test_log_redaction_hides_credentials(self) -> None:
        line = 'WARN password=example-secret token: bearer-value private_key="hidden-key"'
        redacted = helper._redact_log_line(line)
        self.assertNotIn("example-secret", redacted)
        self.assertNotIn("bearer-value", redacted)
        self.assertNotIn("hidden-key", redacted)
        self.assertEqual(redacted.count("[REDACTED]"), 3)

    def test_systemd_status_queries_only_fixed_manager_unit(self) -> None:
        calls: list[list[str]] = []

        def fake_systemctl(arguments, timeout=12):
            calls.append(arguments)
            return subprocess.CompletedProcess(
                ["systemctl", *arguments],
                0,
                "LoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=enabled\nMainPID=0\n",
                "",
            )

        with patch.object(helper, "_systemctl", side_effect=fake_systemctl):
            result = helper._systemd_properties()

        self.assertEqual(result["LoadState"], "loaded")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0:2], ["show", helper.UNIT_NAME])
        self.assertNotIn("list-units", calls[0])
        self.assertNotIn("list-unit-files", calls[0])

    def test_systemd_unit_checks_config_ownership_before_core_start(self) -> None:
        self.assertIn(
            "ExecStartPre=/usr/local/libexec/waterwall-manager-core verify-config",
            helper.UNIT_CONTENT,
        )
        self.assertIn('action == "verify-config"', HELPER_PATH.read_text(encoding="utf-8"))
        self.assertIn("manager_config_required", HELPER_PATH.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
