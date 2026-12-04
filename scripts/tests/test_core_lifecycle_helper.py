from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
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


    def test_register_config_writes_only_fixed_manager_paths_and_records_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root = root / "etc"
            runtime_root = root / "runtime"
            logs_root = root / "logs"
            config_root.mkdir()
            runtime_root.mkdir()
            logs_root.mkdir()
            core_path = config_root / "core.json"
            nodes_path = runtime_root / "nodes.json"
            marker = helper._new_installation_marker()
            persisted: dict = {}

            def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
                path.write_bytes(payload)
                path.chmod(mode)

            with (
                patch.object(helper, "CONFIG_FILE", core_path),
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(helper, "LOG_ROOT", logs_root),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
                patch.object(helper, "_atomic_write", side_effect=fake_atomic_write),
                patch.object(helper, "_save_owner", side_effect=lambda value: persisted.update(value)),
                patch.object(helper, "_status_result", return_value={"service": {"config_ready": True}}),
            ):
                result = helper._register_config(
                    {
                        "name": "waterwall-topology-client",
                        "author": "waterwall-manager",
                        "config-version": 1,
                        "nodes": [
                            {"name": "entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080}},
                            {"name": "exit", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443}},
                        ],
                    },
                    "client",
                )

            core_doc = json.loads(core_path.read_text(encoding="utf-8"))
            self.assertEqual(core_doc["configs"], ["nodes.json"])
            self.assertEqual(core_doc["log"]["path"], str(logs_root) + "/")
            self.assertEqual(json.loads(nodes_path.read_text(encoding="utf-8"))["name"], "waterwall-topology-client")
            self.assertEqual(persisted["config_sha256"], helper._sha256(core_path.read_bytes()))
            self.assertEqual(persisted["nodes_sha256"], helper._sha256(nodes_path.read_bytes()))
            self.assertEqual(persisted["config_role"], "client")
            self.assertEqual(persisted["config_source"], "manager_topology_builder")
            self.assertEqual(result["config_id"], persisted["config_id"])
            self.assertEqual(result["node_count"], 2)

    def test_register_config_refuses_running_service_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root = root / "etc"
            runtime_root = root / "runtime"
            config_root.mkdir()
            runtime_root.mkdir()
            marker = helper._new_installation_marker()
            with (
                patch.object(helper, "CONFIG_FILE", config_root / "core.json"),
                patch.object(helper, "NODES_FILE", runtime_root / "nodes.json"),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._register_config(
                        {
                            "name": "waterwall-topology-client",
                            "author": "waterwall-manager",
                            "config-version": 1,
                            "nodes": [{"name": "entry", "type": "TcpListener", "settings": {}}],
                        },
                        "client",
                    )
            self.assertEqual(raised.exception.code, "core_running")
            self.assertFalse((config_root / "core.json").exists())
            self.assertFalse((runtime_root / "nodes.json").exists())

    def test_register_config_never_adopts_an_existing_unowned_config(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root = root / "etc"
            runtime_root = root / "runtime"
            config_root.mkdir()
            runtime_root.mkdir()
            core_path = config_root / "core.json"
            core_path.write_text("existing", encoding="utf-8")
            marker = helper._new_installation_marker()
            with (
                patch.object(helper, "CONFIG_FILE", core_path),
                patch.object(helper, "NODES_FILE", runtime_root / "nodes.json"),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._register_config(
                        {
                            "name": "waterwall-topology-client",
                            "author": "waterwall-manager",
                            "config-version": 1,
                            "nodes": [{"name": "entry", "type": "TcpListener", "settings": {}}],
                        },
                        "client",
                    )
            self.assertEqual(raised.exception.code, "ownership_conflict")
            self.assertEqual(core_path.read_text(encoding="utf-8"), "existing")

    def test_register_config_rejects_graph_not_created_by_manager_topology_builder(self) -> None:
        with self.assertRaises(helper.HelperError) as raised:
            helper._validate_manager_generated_graph(
                {
                    "name": "manual-import",
                    "author": "other-tool",
                    "config-version": 1,
                    "nodes": [{"name": "entry", "type": "TcpListener", "settings": {}}],
                },
                "client",
            )
        self.assertEqual(raised.exception.code, "config_provenance_required")
