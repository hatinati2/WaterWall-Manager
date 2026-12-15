from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import struct
import subprocess
import tempfile
import unittest
import zipfile
from contextlib import ExitStack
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
    def test_manager_core_log_names_accept_daily_rotation_but_reject_unknown_entries(self) -> None:
        for name in (
            "core.log",
            "network.log",
            "dns.log",
            "internal.log",
            "core.20261211.log",
            "internal.20261215.log",
            "network.20261215.log",
            "dns.20260101.log",
        ):
            with self.subTest(name=name):
                self.assertTrue(helper._is_manager_core_log_name(name))

        for name in (
            "manual.log",
            "core.20261340.log",
            "core.2026121.log",
            "other.20261215.log",
            "core.20261215.log.gz",
            "../core.log",
        ):
            with self.subTest(name=name):
                self.assertFalse(helper._is_manager_core_log_name(name))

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
        self.assertEqual(
            helper._select_arch_asset([{"name": "Waterwall-linux-gcc-x64-old-cpu.zip"}], "amd64"),
            "Waterwall-linux-gcc-x64-old-cpu.zip",
        )
        self.assertEqual(
            helper._select_arch_asset([{"name": "Waterwall-linux-gcc-arm64-old-cpu.zip"}], "arm64"),
            "Waterwall-linux-gcc-arm64-old-cpu.zip",
        )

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

    def test_core_unit_migration_skips_incomplete_core_but_preserves_integrity_errors(self) -> None:
        marker = {"schema_version": 1, "install_id": "fixture"}
        for code in ("managed_layout_unavailable", "managed_binary_unavailable"):
            with (
                self.subTest(code=code),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(
                    helper,
                    "_verify_layout",
                    side_effect=helper.HelperError("incomplete fixture", 409, code),
                ),
            ):
                self.assertEqual(
                    helper._migrate_core_unit(),
                    {
                        "migrated": False,
                        "reason": "incomplete_manager_owned_core_preserved",
                    },
                )

        with (
            patch.object(helper, "_load_owner", return_value=marker),
            patch.object(
                helper,
                "_verify_layout",
                side_effect=helper.HelperError("ownership conflict fixture", 409, "ownership_conflict"),
            ),
            self.assertRaises(helper.HelperError) as raised,
        ):
            helper._migrate_core_unit()
        self.assertEqual(raised.exception.code, "ownership_conflict")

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
                patch.object(helper, "_check_listener_conflicts", return_value={"status": "clear", "conflicts": []}),
                patch.object(helper, "HISTORY_ROOT", root / "history"),
                patch.object(helper, "HISTORY_CORE_FILE", root / "history" / "previous-core.json"),
                patch.object(helper, "HISTORY_NODES_FILE", root / "history" / "previous-nodes.json"),
                patch.object(helper, "_atomic_write", side_effect=fake_atomic_write),
                patch.object(helper, "_save_owner", side_effect=lambda value: persisted.update(value)),
                patch.object(helper, "_status_result", return_value={"service": {"config_ready": True}}),
            ):
                result = helper._register_config(
                    {
                        "name": "waterwall-topology-client",
                        "author": "waterwall-manager",
                        "config-version": 1,
                        "core-minimum-version": 0,
                        "nodes": [
                            {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True}, "next": "remote-transport"},
                            {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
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

    def test_register_config_preserves_verified_previous_history_when_current_config_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root, runtime_root, logs_root = root / "etc", root / "runtime", root / "logs"
            history_root = root / "history"
            for directory in (config_root, runtime_root, logs_root, history_root):
                directory.mkdir()
            core_path = config_root / "core.json"
            nodes_path = runtime_root / "nodes.json"
            previous_core_path = history_root / "previous-core.json"
            previous_nodes_path = history_root / "previous-nodes.json"
            previous_core = b'{"configs":["nodes.json"]}\n'
            previous_nodes = b'{"name":"previous-manager-config","nodes":[]}\n'
            previous_core_path.write_bytes(previous_core)
            previous_nodes_path.write_bytes(previous_nodes)
            previous_descriptor = {
                "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
                "config_role": "server",
                "config_source": "manager_topology_builder",
                "config_registered_at": 100,
                "config_sha256": helper._sha256(previous_core),
                "nodes_sha256": helper._sha256(previous_nodes),
            }
            marker = helper._new_installation_marker()
            marker["previous_config"] = previous_descriptor
            persisted: dict = {}

            def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
                path.write_bytes(payload)
                path.chmod(mode)

            with (
                patch.object(helper, "CONFIG_FILE", core_path),
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(helper, "LOG_ROOT", logs_root),
                patch.object(helper, "HISTORY_ROOT", history_root),
                patch.object(helper, "HISTORY_CORE_FILE", previous_core_path),
                patch.object(helper, "HISTORY_NODES_FILE", previous_nodes_path),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
                patch.object(helper, "_history_available", return_value=True) as history_available,
                patch.object(helper, "_check_listener_conflicts", return_value={"status": "clear", "conflicts": []}),
                patch.object(helper, "_atomic_write", side_effect=fake_atomic_write),
                patch.object(helper, "_save_owner", side_effect=lambda value: persisted.update(value)),
                patch.object(helper, "_status_result", return_value={"service": {"config_ready": True}}),
            ):
                result = helper._register_config(
                    {
                        "name": "waterwall-topology-client",
                        "author": "waterwall-manager",
                        "config-version": 1,
                        "core-minimum-version": 0,
                        "nodes": [
                            {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True}, "next": "remote-transport"},
                            {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
                        ],
                    },
                    "client",
                )

            self.assertTrue(history_available.called)
            self.assertEqual(previous_core_path.read_bytes(), previous_core)
            self.assertEqual(previous_nodes_path.read_bytes(), previous_nodes)
            self.assertEqual(persisted["previous_config"], previous_descriptor)
            self.assertEqual(persisted["config_role"], "client")
            self.assertEqual(result["config_id"], persisted["config_id"])
            self.assertTrue(core_path.exists())
            self.assertTrue(nodes_path.exists())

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
                            "core-minimum-version": 0,
                            "nodes": [
                                {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True}, "next": "remote-transport"},
                                {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
                            ],
                        },
                        "client",
                    )
            self.assertEqual(raised.exception.code, "ownership_conflict")
            self.assertEqual(core_path.read_text(encoding="utf-8"), "existing")

    def test_single_tunnel_manager_ownership_rejects_mismatched_config_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path = root / "core.json"
            nodes_path = root / "nodes.json"
            config_path.write_bytes(b'{"configs":["nodes.json"]}\\n')
            nodes_path.write_bytes(b'{"name":"owned-client","nodes":[]}\\n')
            config_path.chmod(0o600)
            nodes_path.chmod(0o600)

            marker = helper._new_installation_marker()
            marker.update({
                "config_sha256": helper._sha256(config_path.read_bytes()),
                "nodes_sha256": helper._sha256(nodes_path.read_bytes()),
                "config_id": "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44",
                "config_role": "client",
                "config_source": "manager_topology_builder",
                "config_registered_at": 1_800_000_000,
            })
            original_lstat = Path.lstat

            def root_owned_lstat(path: Path):
                info = original_lstat(path)
                return type("OwnedStat", (), {
                    "st_mode": info.st_mode,
                    "st_uid": 0,
                })()

            with (
                patch.object(helper, "CONFIG_FILE", config_path),
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat),
            ):
                self.assertTrue(helper._config_is_manager_owned(marker))

                original_nodes = nodes_path.read_bytes()
                nodes_path.write_bytes(original_nodes + b" ")
                self.assertFalse(helper._config_is_manager_owned(marker))

                nodes_path.write_bytes(original_nodes)
                original_config = config_path.read_bytes()
                config_path.write_bytes(original_config + b" ")
                self.assertFalse(helper._config_is_manager_owned(marker))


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


    def test_targeted_port_check_reports_only_matching_manager_listener_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "tcp").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                "0: 0100007F:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 11\n"
                "1: 0100007F:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12\n",
                encoding="ascii",
            )
            (proc / "tcp6").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n",
                encoding="ascii",
            )
            graph = {"nodes": [
                {"name": "selected", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)

        self.assertEqual(report["status"], "conflict")
        self.assertEqual(report["listeners_checked"], 1)
        self.assertEqual(report["conflicts"], [{
            "listener_index": 0,
            "port": 18080,
            "bind_address": "127.0.0.1",
            "transport": "tcp",
            "conflict_type": "existing_tcp_listener",
            "overlap": "same_address_or_wildcard",
        }])
        self.assertNotIn("pid", str(report).lower())

    def test_targeted_port_check_ignores_non_overlapping_address_and_other_ports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "tcp").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                "0: 0200000A:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 11\n"
                "1: 0100007F:270F 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 12\n",
                encoding="ascii",
            )
            (proc / "tcp6").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n",
                encoding="ascii",
            )
            graph = {"nodes": [
                {"name": "selected", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)
        self.assertEqual(report["status"], "clear")
        self.assertEqual(report["conflicts"], [])

    def test_targeted_port_check_fails_closed_for_hostname_bind(self) -> None:
        report = helper._check_listener_conflicts({"nodes": [
            {"name": "selected", "type": "TcpListener", "settings": {"address": "localhost", "port": 18080}},
        ]})
        self.assertEqual(report["status"], "inconclusive")
        self.assertEqual(report["conflicts"], [])

    def test_targeted_port_check_detects_duplicate_graph_listeners(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "tcp").write_text("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n", encoding="ascii")
            (proc / "tcp6").write_text("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n", encoding="ascii")
            graph = {"nodes": [
                {"name": "one", "type": "TcpListener", "settings": {"address": "0.0.0.0", "port": 18080}},
                {"name": "two", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)
        self.assertEqual(report["status"], "conflict")
        self.assertEqual(report["conflicts"][0]["conflict_type"], "duplicate_manager_listener")

    def test_manager_registry_accepts_normalized_udp_over_tcp_graph(self) -> None:
        graph = {
            "name": "udp-over-tcp-client",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [
                {
                    "name": "udp-application",
                    "type": "UdpListener",
                    "settings": {"address": "127.0.0.1", "port": 7589},
                    "next": "udp-over-tcp",
                },
                {"name": "udp-over-tcp", "type": "UdpOverTcpClient", "settings": {}, "next": "tcp-carrier"},
                {
                    "name": "tcp-carrier",
                    "type": "TcpConnector",
                    "settings": {"address": "203.0.113.20", "port": 4433},
                },
            ],
        }
        payload, node_count = helper._validate_manager_tunnel_graph(graph, "client")
        normalized = json.loads(payload)

        self.assertEqual(node_count, 3)
        self.assertEqual(normalized["nodes"][1]["settings"], {})
        self.assertEqual(normalized["author"], "waterwall-manager")

    def test_config_port_preflight_accepts_normalized_advanced_udp_graph(self) -> None:
        graph = {
            "name": "udp-over-tcp-client",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [
                {
                    "name": "udp-application",
                    "type": "UdpListener",
                    "settings": {"address": "127.0.0.1", "port": 7589},
                    "next": "udp-over-tcp",
                },
                {"name": "udp-over-tcp", "type": "UdpOverTcpClient", "settings": {}, "next": "tcp-carrier"},
                {
                    "name": "tcp-carrier",
                    "type": "TcpConnector",
                    "settings": {"address": "203.0.113.20", "port": 4433},
                },
            ],
        }
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            for table in ("tcp", "tcp6", "udp", "udp6"):
                (proc / table).write_text(header, encoding="ascii")
            with (
                patch.object(helper, "_load_owner", return_value={"manager": True}),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_validate_manager_generated_graph", side_effect=AssertionError("legacy-only validator must not be used")),
                patch.object(helper, "PROC_NET_ROOT", proc),
            ):
                report = helper._config_port_preflight(graph, "client")

        self.assertEqual(report["status"], "clear")
        self.assertEqual(report["listeners_checked"], 1)
        self.assertEqual(report["transport_checks"], 1)


    def test_targeted_udp_port_check_detects_bound_udp_socket(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            (proc / "udp").write_text(
                header + "0: 0100007F:46A0 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 21\n",
                encoding="ascii",
            )
            (proc / "udp6").write_text(header, encoding="ascii")
            graph = {"nodes": [
                {"name": "selected", "type": "UdpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)

        self.assertEqual(report["status"], "conflict")
        self.assertEqual(report["listeners_checked"], 1)
        self.assertEqual(report["conflicts"][0]["transport"], "udp")
        self.assertEqual(report["conflicts"][0]["conflict_type"], "existing_udp_listener")

    def test_udp_port_check_does_not_conflict_with_tcp_socket_on_same_port(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            (proc / "tcp").write_text(
                header + "0: 0100007F:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 31\n",
                encoding="ascii",
            )
            (proc / "tcp6").write_text(header, encoding="ascii")
            (proc / "udp").write_text(header, encoding="ascii")
            (proc / "udp6").write_text(header, encoding="ascii")
            graph = {"nodes": [
                {"name": "selected", "type": "UdpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)

        self.assertEqual(report["status"], "clear")
        self.assertEqual(report["conflicts"], [])

    def test_tcp_udp_listener_checks_both_protocol_socket_tables(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            (proc / "tcp").write_text(header, encoding="ascii")
            (proc / "tcp6").write_text(header, encoding="ascii")
            (proc / "udp").write_text(
                header + "0: 0100007F:46A0 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 41\n",
                encoding="ascii",
            )
            (proc / "udp6").write_text(header, encoding="ascii")
            graph = {"nodes": [
                {"name": "selected", "type": "TcpUdpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)

        self.assertEqual(report["status"], "conflict")
        self.assertEqual(report["listeners_checked"], 1)
        self.assertEqual(report["transport_checks"], 2)
        self.assertEqual(len(report["conflicts"]), 1)
        self.assertEqual(report["conflicts"][0]["transport"], "udp")


    def test_tcp_and_udp_listeners_can_share_the_same_numeric_port(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            header = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
            for table in ("tcp", "tcp6", "udp", "udp6"):
                (proc / table).write_text(header, encoding="ascii")
            graph = {"nodes": [
                {"name": "tcp-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
                {"name": "udp-entry", "type": "UdpListener", "settings": {"address": "127.0.0.1", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)

        self.assertEqual(report["status"], "clear")
        self.assertEqual(report["listeners_checked"], 2)
        self.assertEqual(report["conflicts"], [])

    def test_rollback_restores_previous_hash_bound_generation_and_keeps_current_for_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root, runtime_root = root / "etc", root / "runtime"
            history_root, state_root = root / "history", root / "state"
            config_root.mkdir()
            runtime_root.mkdir()
            history_root.mkdir()
            state_root.mkdir()
            core_path, nodes_path = config_root / "core.json", runtime_root / "nodes.json"
            previous_core_path = history_root / "previous-core.json"
            previous_nodes_path = history_root / "previous-nodes.json"
            current_graph = {
                "name": "waterwall-topology-server", "author": "waterwall-manager",
                "config-version": 1, "core-minimum-version": 0,
                "nodes": [
                    {"name": "remote-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18081, "nodelay": True}, "next": "local-service"},
                    {"name": "local-service", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
                ],
            }
            previous_graph = {
                "name": "waterwall-topology-client", "author": "waterwall-manager",
                "config-version": 1, "core-minimum-version": 0,
                "nodes": [
                    {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18082, "nodelay": True}, "next": "remote-transport"},
                    {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 9443, "nodelay": True}},
                ],
            }
            wrapper = {"configs": ["nodes.json"], "log": {"path": "/var/log/waterwall-manager-core/"}}
            current_core = json.dumps(wrapper, sort_keys=True).encode()
            previous_core = json.dumps(wrapper, sort_keys=True).encode()
            current_nodes = json.dumps(current_graph, sort_keys=True).encode()
            previous_nodes = json.dumps(previous_graph, sort_keys=True).encode()
            core_path.write_bytes(current_core)
            nodes_path.write_bytes(current_nodes)
            previous_core_path.write_bytes(previous_core)
            previous_nodes_path.write_bytes(previous_nodes)

            current_id = "d85f5a46-f4e2-42d2-8d85-5f5c2a665c44"
            previous_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            marker = helper._new_installation_marker()
            marker.update({
                "current_version": "v1.6.96",
                "config_id": current_id, "config_role": "server",
                "config_source": "manager_topology_builder", "config_registered_at": 200,
                "config_sha256": helper._sha256(current_core), "nodes_sha256": helper._sha256(current_nodes),
                "previous_config": {
                    "config_id": previous_id, "config_role": "client",
                    "config_source": "manager_topology_builder", "config_registered_at": 100,
                    "config_sha256": helper._sha256(previous_core), "nodes_sha256": helper._sha256(previous_nodes),
                },
            })
            saved: dict = {}
            with (
                patch.object(helper, "CONFIG_FILE", core_path),
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(helper, "HISTORY_ROOT", history_root),
                patch.object(helper, "HISTORY_CORE_FILE", previous_core_path),
                patch.object(helper, "HISTORY_NODES_FILE", previous_nodes_path),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_config_is_manager_owned", return_value=True),
                patch.object(helper, "_history_available", return_value=True),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_check_listener_conflicts", return_value={"status": "clear", "conflicts": []}),
                patch.object(helper, "_save_owner", side_effect=lambda value: saved.update(value)),
                patch.object(helper.os, "chown", return_value=None),
                patch.object(helper, "_status_result", return_value={"service": {"config_ready": True}}),
            ):
                result = helper._rollback_config()

            self.assertEqual(json.loads(nodes_path.read_text(encoding="utf-8"))["name"], "waterwall-topology-client")
            self.assertEqual(json.loads(previous_nodes_path.read_text(encoding="utf-8"))["name"], "waterwall-topology-server")
            self.assertEqual(result["config_id"], previous_id)
            self.assertEqual(saved["config_id"], previous_id)
            self.assertEqual(saved["previous_config"]["config_id"], current_id)

    def test_rollback_is_blocked_while_manager_core_is_active(self) -> None:
        marker = helper._new_installation_marker()
        with (
            patch.object(helper, "_load_owner", return_value=marker),
            patch.object(helper, "_verify_layout"),
            patch.object(helper, "_config_is_manager_owned", return_value=True),
            patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}),
        ):
            with self.assertRaises(helper.HelperError) as raised:
                helper._rollback_config()
        self.assertEqual(raised.exception.code, "core_running")



    def test_ipv6_listener_address_decode_and_dual_stack_overlap_are_conservative(self) -> None:
        self.assertEqual(
            str(helper._decode_proc_address("00000000000000000000000001000000", 6)),
            "::1",
        )
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            (proc / "tcp").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
                "0: 0100007F:46A0 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 11\n",
                encoding="ascii",
            )
            (proc / "tcp6").write_text(
                "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n",
                encoding="ascii",
            )
            graph = {"nodes": [
                {"name": "selected", "type": "TcpListener", "settings": {"address": "::", "port": 18080}},
            ]}
            with patch.object(helper, "PROC_NET_ROOT", proc):
                report = helper._check_listener_conflicts(graph)
        self.assertEqual(report["status"], "conflict")
        self.assertEqual(report["conflicts"][0]["overlap"], "possible_ipv4_dual_stack_overlap")

    def test_register_config_refuses_listener_conflict_before_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_root, runtime_root = root / "etc", root / "runtime"
            config_root.mkdir()
            runtime_root.mkdir()
            marker = helper._new_installation_marker()
            graph = {
                "name": "waterwall-topology-client",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [
                    {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True}, "next": "remote-transport"},
                    {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
                ],
            }
            with (
                patch.object(helper, "CONFIG_FILE", config_root / "core.json"),
                patch.object(helper, "NODES_FILE", runtime_root / "nodes.json"),
                patch.object(helper, "HISTORY_ROOT", root / "history"),
                patch.object(helper, "HISTORY_CORE_FILE", root / "history" / "previous-core.json"),
                patch.object(helper, "HISTORY_NODES_FILE", root / "history" / "previous-nodes.json"),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
                patch.object(helper, "_check_listener_conflicts", return_value={
                    "status": "conflict",
                    "conflicts": [{"bind_address": "127.0.0.1", "port": 18080}],
                }),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._register_config(graph, "client")
            self.assertEqual(raised.exception.code, "listener_conflict")
            self.assertFalse((config_root / "core.json").exists())
            self.assertFalse((runtime_root / "nodes.json").exists())


    def test_core_capability_report_fails_closed_without_an_exact_audited_build_profile(self) -> None:
        marker = {
            "current_version": "v1.6.96",
            "versions": {
                "v1.6.96": {
                    "asset": "Waterwall-linux-clang-x64.zip",
                    "archive_sha256": "a" * 64,
                    "binary_sha256": "b" * 64,
                }
            },
        }
        with (
            patch.object(helper, "AUDITED_CORE_BUILD_PROFILES", {}),
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            report = helper._core_build_capability_report(marker, [self._prepare_graph("client")])
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["reason"], "no_exact_audited_build_profile")
        self.assertEqual(report["unknown_node_types"], ["TcpConnector", "TcpListener"])
        self.assertEqual(report["supported_node_types"], [])

    def test_core_capability_profile_must_match_every_build_identity_field(self) -> None:
        marker = {
            "current_version": "v1.6.96",
            "versions": {
                "v1.6.96": {
                    "asset": "Waterwall-linux-clang-x64.zip",
                    "archive_sha256": "a" * 64,
                    "binary_sha256": "b" * 64,
                }
            },
        }
        key = (
            "v1.6.96", "amd64", "Waterwall-linux-clang-x64.zip",
            "a" * 64,
        )
        profile = {
            "profile_id": "synthetic-ci-profile",
            "source_commit": "c" * 40,
            "build_recipe_sha256": "d" * 64,
            "supported_node_types": ["TcpListener", "TcpConnector"],
            "unsupported_node_types": [],
        }
        with (
            patch.object(helper, "AUDITED_CORE_BUILD_PROFILES", {key: profile}),
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            report = helper._core_build_capability_report(marker, [self._prepare_graph("client")])
        self.assertEqual(report["status"], "supported")
        self.assertEqual(report["profile_id"], "synthetic-ci-profile")
        self.assertEqual(report["unknown_node_types"], [])

        mismatched_key = (*key[:-1], "e" * 64)
        with (
            patch.object(helper, "AUDITED_CORE_BUILD_PROFILES", {mismatched_key: profile}),
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            mismatch = helper._core_build_capability_report(marker, [self._prepare_graph("client")])
        self.assertEqual(mismatch["status"], "unknown")

    def test_audited_v163_linux_release_profiles_match_the_exact_published_artifacts(self) -> None:
        cases = [
            (
                "amd64",
                "Waterwall-linux-clang-x64.zip",
                "e9f4e87414934b333838e0a8890c40511f08f859ba9dfb24964f86d08ab90aa7",
                "waterwall-v1.6.3-linux-clang-x64",
            ),
            (
                "amd64",
                "Waterwall-linux-gcc-x64.zip",
                "013e27df71452d04180bb6e209a63dba43cc4a9f214abea1c5baf32b1e02ff9d",
                "waterwall-v1.6.3-linux-gcc-x64",
            ),
            (
                "amd64",
                "Waterwall-linux-gcc-x64-old-cpu.zip",
                "62d6252a255f4431dc3dd43baa3a6b80559db44eadac94d3ad9028293933372d",
                "waterwall-v1.6.3-linux-gcc-x64-old-cpu",
            ),
            (
                "arm64",
                "Waterwall-linux-gcc-arm64.zip",
                "d8cea094b2ddf9dd1789cd2ac60fbd7b6e7033260b296f5531297fe6711894d1",
                "waterwall-v1.6.3-linux-gcc-arm64",
            ),
            (
                "arm64",
                "Waterwall-linux-gcc-arm64-old-cpu.zip",
                "c2f713bdf08c39473a08de9faba52b528ac8b2d1497e3d59a36c8833607fdc31",
                "waterwall-v1.6.3-linux-gcc-arm64-old-cpu",
            ),
        ]
        for architecture, asset, archive_sha256, profile_id in cases:
            marker = {
                "current_version": "v1.6.3",
                "versions": {
                    "v1.6.3": {
                        "asset": asset,
                        "archive_sha256": archive_sha256,
                        "binary_sha256": "b" * 64,
                    }
                },
            }
            with (
                patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
                patch.object(helper, "_arch", return_value=architecture),
            ):
                report = helper._core_build_capability_report(marker, [self._prepare_graph("client")])
            self.assertEqual(report["status"], "supported")
            self.assertEqual(report["profile_id"], profile_id)
            self.assertEqual(report["source_commit"], "68c1046a994925e2dd80c6b7c481aa53867e3316")
            self.assertEqual(
                report["build_recipe_sha256"],
                "469379dd5f9da3222ebdcf41e3ccf6fdbe239ae3eaf7d35eedb6c0e3290ab9cf",
            )
            self.assertEqual(report["build"]["binary_sha256"], "b" * 64)
            self.assertEqual(report["unknown_node_types"], [])

    def test_v163_profile_manifest_digest_and_artifact_matrix_match_runtime_profiles(self) -> None:
        manifest_path = Path(__file__).parents[2] / "docs" / "CORE-BUILD-PROFILE-MANIFEST-v1.6.3.json"
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        self.assertEqual(
            manifest_sha256,
            "469379dd5f9da3222ebdcf41e3ccf6fdbe239ae3eaf7d35eedb6c0e3290ab9cf",
        )

        expected = {}
        for artifact in manifest["release_artifacts"]:
            key = (
                manifest["release_tag"],
                artifact["architecture"],
                artifact["asset"],
                artifact["archive_sha256"],
            )
            expected[key] = artifact["configure_preset"]
        actual = {
            key: profile["configure_preset"]
            for key, profile in helper.AUDITED_CORE_BUILD_PROFILES.items()
            if key[0] == manifest["release_tag"]
        }
        self.assertEqual(actual, expected)
        for key in expected:
            self.assertEqual(
                helper.AUDITED_CORE_BUILD_PROFILES[key]["build_recipe_sha256"],
                manifest_sha256,
            )

    def test_v164_profile_manifest_digest_and_artifact_matrix_match_runtime_profiles(self) -> None:
        manifest_path = Path(__file__).parents[2] / "docs" / "CORE-BUILD-PROFILE-MANIFEST-v1.6.4.json"
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes)
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        self.assertEqual(
            manifest_sha256,
            "968336ef27d7e3a4dc266f4ffc42b01cadfce8001606d6adce56e7b0804f823c",
        )

        expected = {}
        for artifact in manifest["release_artifacts"]:
            key = (
                manifest["release_tag"],
                artifact["architecture"],
                artifact["asset"],
                artifact["archive_sha256"],
            )
            expected[key] = artifact["configure_preset"]
        actual = {
            key: profile["configure_preset"]
            for key, profile in helper.AUDITED_CORE_BUILD_PROFILES.items()
            if key[0] == manifest["release_tag"]
        }
        self.assertEqual(actual, expected)
        for key in expected:
            self.assertEqual(
                helper.AUDITED_CORE_BUILD_PROFILES[key]["build_recipe_sha256"],
                manifest_sha256,
            )

    def test_audited_v164_profile_supports_reviewed_tcp_tls_mux_and_halfduplex_nodes(self) -> None:
        marker = {
            "current_version": "v1.6.4",
            "versions": {
                "v1.6.4": {
                    "asset": "Waterwall-linux-clang-x64.zip",
                    "archive_sha256": "5a75f4c002b98b72e75f0c6ca15d8c1847799b3d8633d30b8e97fb5580a369fd",
                    "binary_sha256": "b" * 64,
                }
            },
        }
        audited_nodes = [
            "DomainResolver",
            "EncryptionClient",
            "EncryptionServer",
            "HalfDuplexClient",
            "HalfDuplexServer",
            "MuxClient",
            "MuxServer",
            "StreamFragmenter",
            "TcpConnector",
            "TcpListener",
            "TlsClient",
            "TlsServer",
        ]
        with (
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            report = helper._core_build_capability_report_from_node_types(marker, audited_nodes)
            unknown = helper._core_build_capability_report_from_node_types(marker, ["VlessServer"])

        self.assertEqual(report["status"], "supported")
        self.assertEqual(report["profile_id"], "waterwall-v1.6.4-linux-clang-x64")
        self.assertEqual(report["source_commit"], "4f9b32653b1aaa7630e86bcb542a2c06dc71e4a4")
        self.assertEqual(
            report["build_recipe_sha256"],
            "968336ef27d7e3a4dc266f4ffc42b01cadfce8001606d6adce56e7b0804f823c",
        )
        self.assertEqual(report["supported_node_types"], audited_nodes)
        self.assertEqual(report["unsupported_node_types"], [])
        self.assertEqual(report["unknown_node_types"], [])
        self.assertEqual(unknown["status"], "unknown")
        self.assertEqual(unknown["unknown_node_types"], ["VlessServer"])

    def test_audited_v164_profile_rejects_an_archive_digest_or_asset_mismatch(self) -> None:
        for asset, digest in (
            (
                "Waterwall-linux-clang-x64.zip",
                "f" * 64,
            ),
            (
                "Waterwall-linux-gcc-x64.zip",
                "5a75f4c002b98b72e75f0c6ca15d8c1847799b3d8633d30b8e97fb5580a369fd",
            ),
        ):
            marker = {
                "current_version": "v1.6.4",
                "versions": {
                    "v1.6.4": {
                        "asset": asset,
                        "archive_sha256": digest,
                        "binary_sha256": "b" * 64,
                    }
                },
            }
            with (
                self.subTest(asset=asset, digest=digest),
                patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
                patch.object(helper, "_arch", return_value="amd64"),
            ):
                report = helper._core_build_capability_report_from_node_types(marker, ["TcpListener"])
            self.assertEqual(report["status"], "unknown")
            self.assertEqual(report["reason"], "no_exact_audited_build_profile")

    def test_audited_v163_profile_blocks_disabled_removed_and_placeholder_nodes(self) -> None:
        marker = {
            "current_version": "v1.6.3",
            "versions": {
                "v1.6.3": {
                    "asset": "Waterwall-linux-clang-x64.zip",
                    "archive_sha256": "e9f4e87414934b333838e0a8890c40511f08f859ba9dfb24964f86d08ab90aa7",
                    "binary_sha256": "b" * 64,
                }
            },
        }
        graph = {
            "nodes": [
                {"type": "UdpStatelessSocket"},
                {"type": "HintPacketIN"},
                {"type": "Layer3IpRoutingTable"},
                {"type": "ProtoBufClient"},
                {"type": "ProtoBufServer"},
            ]
        }
        with (
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            report = helper._core_build_capability_report(marker, [graph])
        self.assertEqual(report["status"], "unsupported")
        self.assertEqual(
            report["unsupported_node_types"],
            ["HintPacketIN", "Layer3IpRoutingTable", "ProtoBufClient", "ProtoBufServer", "UdpStatelessSocket"],
        )
        self.assertEqual(report["unsupported_reasons"]["HintPacketIN"], "input_placeholder_not_runnable")
        self.assertEqual(report["unsupported_reasons"]["Layer3IpRoutingTable"], "official_cmake_option_default_off")
        self.assertEqual(report["unknown_node_types"], [])

    def test_audited_v163_profile_rejects_an_archive_digest_or_asset_mismatch(self) -> None:
        marker = {
            "current_version": "v1.6.3",
            "versions": {
                "v1.6.3": {
                    "asset": "Waterwall-linux-clang-x64.zip",
                    "archive_sha256": "f" * 64,
                    "binary_sha256": "b" * 64,
                }
            },
        }
        with (
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
            patch.object(helper, "_arch", return_value="amd64"),
        ):
            report = helper._core_build_capability_report(marker, [self._prepare_graph("client")])
        self.assertEqual(report["status"], "unknown")
        self.assertEqual(report["reason"], "no_exact_audited_build_profile")

    def test_service_start_is_blocked_when_installed_build_capabilities_are_unknown(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            nodes_path = Path(temporary) / "nodes.json"
            nodes_path.write_text(json.dumps(self._prepare_graph("client")), encoding="utf-8")
            marker = {
                "current_version": "v1.6.96",
                "versions": {
                    "v1.6.96": {
                        "asset": "Waterwall-linux-clang-x64.zip",
                        "archive_sha256": "a" * 64,
                        "binary_sha256": "b" * 64,
                    }
                },
            }
            systemctl = unittest.mock.Mock()
            with (
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_expire_staged_multi_tunnel_candidate"),
                patch.object(helper, "_config_is_manager_owned", return_value=True),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_assert_listener_ports_clear"),
                patch.object(helper, "_verified_current_core_binary_sha256", return_value="b" * 64),
                patch.object(helper, "_arch", return_value="amd64"),
                patch.object(helper, "AUDITED_CORE_BUILD_PROFILES", {}),
                patch.object(helper, "_systemctl", systemctl),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._service_action("start")
            self.assertEqual(raised.exception.code, "core_capabilities_unknown")
            systemctl.assert_not_called()

    def test_service_start_rechecks_listener_conflict_before_systemctl(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            nodes_path = Path(temporary) / "nodes.json"
            nodes_path.write_text(json.dumps({
                "name": "waterwall-topology-client",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [
                    {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 18080, "nodelay": True}, "next": "remote-transport"},
                    {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
                ],
            }), encoding="utf-8")
            marker = helper._new_installation_marker()
            systemctl_calls: list[list[str]] = []
            with (
                patch.object(helper, "NODES_FILE", nodes_path),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_config_is_manager_owned", return_value=True),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
                patch.object(helper, "_check_listener_conflicts", return_value={
                    "status": "conflict",
                    "conflicts": [{"bind_address": "127.0.0.1", "port": 18080}],
                }),
                patch.object(helper, "_systemctl", side_effect=lambda args, timeout=12: systemctl_calls.append(args)),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._service_action("start")
            self.assertEqual(raised.exception.code, "listener_conflict")
            self.assertEqual(systemctl_calls, [])



    @staticmethod
    def _prepare_graph(role: str = "client") -> dict:
        if role == "client":
            nodes = [
                {"name": "local-entry", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 1080, "nodelay": True}, "next": "remote-transport"},
                {"name": "remote-transport", "type": "TcpConnector", "settings": {"address": "203.0.113.10", "port": 9443, "nodelay": True}},
            ]
            name = "waterwall-topology-client"
        else:
            nodes = [
                {"name": "remote-entry", "type": "TcpListener", "settings": {"address": "0.0.0.0", "port": 9443, "nodelay": True}, "next": "local-service"},
                {"name": "local-service", "type": "TcpConnector", "settings": {"address": "127.0.0.1", "port": 443, "nodelay": True}},
            ]
            name = "waterwall-topology-server"
        return {
            "name": name,
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": nodes,
        }

    def _stage_candidate_fixture(self, root: Path, marker: dict):
        staged_root = root / "state" / "staged-candidate"
        staged_root.parent.mkdir()
        active_config = root / "etc" / "core.json"
        active_nodes = root / "runtime" / "nodes.json"
        active_config.parent.mkdir()
        active_nodes.parent.mkdir()
        active_config.write_text("active-core-unchanged", encoding="utf-8")
        active_nodes.write_text("active-nodes-unchanged", encoding="utf-8")

        def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
            path.write_bytes(payload)
            path.chmod(mode)

        patches = (
            patch.object(helper, "STAGED_ROOT", staged_root),
            patch.object(helper, "STAGED_CORE_FILE", staged_root / "candidate-core.json"),
            patch.object(helper, "STAGED_NODES_FILE", staged_root / "candidate-nodes.json"),
            patch.object(helper, "CONFIG_FILE", active_config),
            patch.object(helper, "NODES_FILE", active_nodes),
            patch.object(helper, "LOG_ROOT", root / "logs"),
            patch.object(helper, "_load_owner", return_value=marker),
            patch.object(helper, "_verify_layout"),
            patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
            patch.object(helper, "_assert_listener_ports_clear"),
            patch.object(helper, "_atomic_write", side_effect=fake_atomic_write),
            patch.object(helper, "_save_owner"),
            patch.object(helper, "_candidate_directory_secure", return_value=True),
            patch.object(helper, "_candidate_file_secure", return_value=True),
            patch.object(helper.os, "chown", return_value=None),
        )
        return patches, staged_root, active_config, active_nodes

    def test_prepare_config_candidate_stages_only_fixed_files_without_changing_active_config(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                result = helper._prepare_config_candidate(
                    self._prepare_graph("client"),
                    "client",
                    "5a43a2e8-faf3-4312-9ee0-8d0986134e2b",
                    "a" * 64,
                    300,
                    now_epoch=1800000000,
                )
                descriptor = helper._verify_staged_candidate(marker, candidate_id=result["candidate_id"], now_epoch=1800000001)
                self.assertEqual(descriptor["local_role"], "client")
                self.assertEqual(descriptor["waterwall_version"], "v1.6.96")
                self.assertEqual(len(result["prepare_token"]), 43)
                self.assertNotIn("prepare_token", descriptor)
                self.assertEqual(
                    {item.name for item in staged_root.iterdir()},
                    {"candidate-core.json", "candidate-nodes.json"},
                )
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")
                self.assertEqual(helper._sha256((staged_root / "candidate-nodes.json").read_bytes()), descriptor["nodes_sha256"])

    def test_prepare_config_candidate_rejects_second_live_candidate_and_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                first = helper._prepare_config_candidate(
                    self._prepare_graph(), "client",
                    "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 300,
                    now_epoch=1800000000,
                )
                with self.assertRaises(helper.HelperError) as raised:
                    helper._prepare_config_candidate(
                        self._prepare_graph(), "client",
                        "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 300,
                        now_epoch=1800000001,
                    )
                self.assertEqual(raised.exception.code, "staged_candidate_exists")
                nodes_file = staged_root / "candidate-nodes.json"
                nodes_file.write_text("tampered", encoding="utf-8")
                with self.assertRaises(helper.HelperError) as corrupt:
                    helper._verify_staged_candidate(marker, candidate_id=first["candidate_id"])
                self.assertEqual(corrupt.exception.code, "staged_candidate_unavailable")

    def test_discard_prepared_candidate_requires_one_time_token_and_removes_only_stage_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                result = helper._prepare_config_candidate(
                    self._prepare_graph(), "client",
                    "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 300,
                    now_epoch=1800000000,
                )
                deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
                with self.assertRaises(helper.HelperError) as invalid:
                    helper._discard_prepared_config(
                        result["candidate_id"], deployment_id, "B" * 43, now_epoch=1800000001
                    )
                self.assertEqual(invalid.exception.code, "invalid_prepare_token")
                with self.assertRaises(helper.HelperError) as wrong_deployment:
                    helper._discard_prepared_config(
                        result["candidate_id"], "6a43a2e8-faf3-4312-9ee0-8d0986134e2b",
                        result["prepare_token"], now_epoch=1800000001
                    )
                self.assertEqual(wrong_deployment.exception.code, "deployment_mismatch")
                discarded = helper._discard_prepared_config(
                    result["candidate_id"], deployment_id, result["prepare_token"], now_epoch=1800000001
                )
                self.assertTrue(discarded["discarded"])
                self.assertFalse(discarded["already_discarded"])
                self.assertIsNone(marker["staged_candidate"])
                self.assertFalse(staged_root.exists())
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")

    def test_discard_prepared_candidate_is_idempotent_after_response_loss(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
                first = helper._prepare_config_candidate(
                    self._prepare_graph(), "client", deployment_id, "a" * 64, 300,
                    now_epoch=1800000000,
                )
                original = helper._discard_prepared_config(
                    first["candidate_id"], deployment_id, first["prepare_token"], now_epoch=1800000001
                )
                self.assertFalse(original["already_discarded"])
                self.assertFalse(staged_root.exists())

                second = helper._prepare_config_candidate(
                    self._prepare_graph(), "client", deployment_id, "b" * 64, 300,
                    now_epoch=1800000002,
                )
                retry = helper._discard_prepared_config(
                    first["candidate_id"], deployment_id, first["prepare_token"], now_epoch=1800000003
                )

                self.assertTrue(retry["discarded"])
                self.assertTrue(retry["already_discarded"])
                self.assertEqual(marker["staged_candidate"]["candidate_id"], second["candidate_id"])
                self.assertTrue(staged_root.is_dir())
                self.assertEqual(
                    {item.name for item in staged_root.iterdir()},
                    {"candidate-core.json", "candidate-nodes.json"},
                )

    def test_cancelled_candidate_retry_rejects_wrong_token_without_touching_new_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
                first = helper._prepare_config_candidate(
                    self._prepare_graph(), "client", deployment_id, "a" * 64, 300,
                    now_epoch=1800000000,
                )
                helper._discard_prepared_config(
                    first["candidate_id"], deployment_id, first["prepare_token"], now_epoch=1800000001
                )
                second = helper._prepare_config_candidate(
                    self._prepare_graph(), "client", deployment_id, "b" * 64, 300,
                    now_epoch=1800000002,
                )

                with self.assertRaises(helper.HelperError) as invalid:
                    helper._discard_prepared_config(
                        first["candidate_id"], deployment_id, "B" * 43, now_epoch=1800000003
                    )
                self.assertEqual(invalid.exception.code, "invalid_prepare_token")
                self.assertEqual(marker["staged_candidate"]["candidate_id"], second["candidate_id"])
                self.assertTrue(staged_root.is_dir())

    def test_expired_prepared_candidate_is_hash_verified_then_replaced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_candidate_fixture(root, marker)
            with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], patches[8], patches[9], patches[10], patches[11], patches[12], patches[13], patches[14]:
                first = helper._prepare_config_candidate(
                    self._prepare_graph(), "client",
                    "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 30,
                    now_epoch=1800000000,
                )
                second = helper._prepare_config_candidate(
                    self._prepare_graph(), "client",
                    "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 30,
                    now_epoch=1800000030,
                )
                self.assertNotEqual(first["candidate_id"], second["candidate_id"])
                self.assertEqual(marker["staged_candidate"]["candidate_id"], second["candidate_id"])
                self.assertTrue(staged_root.is_dir())

    def test_prepare_candidate_refuses_active_core_or_listener_conflict_without_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staged_root = root / "staged-candidate"
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            with (
                patch.object(helper, "STAGED_ROOT", staged_root),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._prepare_config_candidate(
                        self._prepare_graph(), "client",
                        "5a43a2e8-faf3-4312-9ee0-8d0986134e2b", "a" * 64, 300,
                        now_epoch=1800000000,
                    )
            self.assertEqual(raised.exception.code, "core_running")
            self.assertFalse(staged_root.exists())


    def test_prepared_candidate_commit_is_token_bound_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_candidate_fixture(root, marker)
            extra = [
                patch.object(helper, "HISTORY_ROOT", root / "history"),
                patch.object(helper, "HISTORY_CORE_FILE", root / "history" / "previous-core.json"),
                patch.object(helper, "HISTORY_NODES_FILE", root / "history" / "previous-nodes.json"),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
            ]
            with ExitStack() as stack:
                for item in [*patches, *extra]:
                    stack.enter_context(item)
                active_config.unlink()
                active_nodes.unlink()
                deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
                prepared = helper._prepare_config_candidate(
                    self._prepare_graph("client"), "client", deployment_id, "a" * 64, 300,
                    now_epoch=1800000000,
                )
                with self.assertRaises(helper.HelperError) as invalid:
                    helper._commit_prepared_config(
                        prepared["candidate_id"], deployment_id, "client", "B" * 43,
                        now_epoch=1800000001,
                    )
                self.assertEqual(invalid.exception.code, "invalid_prepare_token")
                self.assertTrue(staged_root.is_dir())
                self.assertFalse(active_config.exists())
                self.assertFalse(active_nodes.exists())

                committed = helper._commit_prepared_config(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    now_epoch=1800000001,
                )
                self.assertTrue(committed["committed"])
                self.assertFalse(committed["already_committed"])
                self.assertFalse(committed["service_active"])
                self.assertEqual(committed["deployment_id"], deployment_id)
                self.assertEqual(marker["active_deployment"]["candidate_id"], prepared["candidate_id"])
                self.assertEqual(marker["active_deployment"]["phase"], "committed")
                self.assertIsNone(marker["staged_candidate"])
                self.assertFalse(staged_root.exists())
                self.assertEqual(helper._sha256(active_config.read_bytes()), committed["config_sha256"])
                self.assertEqual(helper._sha256(active_nodes.read_bytes()), committed["nodes_sha256"])

                retry = helper._commit_prepared_config(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    now_epoch=1800000002,
                )
                self.assertTrue(retry["committed"])
                self.assertTrue(retry["already_committed"])
                self.assertEqual(retry["config_id"], committed["config_id"])

                stack.enter_context(patch.object(helper, "_config_is_manager_owned", return_value=True))
                verified = helper._verify_config_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    phase="committed",
                )
                self.assertTrue(verified["verified"])
                self.assertFalse(verified["service_active"])

    def test_activate_health_and_automatic_rollback_are_exact_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_candidate_fixture(root, marker)
            extra = [
                patch.object(helper, "HISTORY_ROOT", root / "history"),
                patch.object(helper, "HISTORY_CORE_FILE", root / "history" / "previous-core.json"),
                patch.object(helper, "HISTORY_NODES_FILE", root / "history" / "previous-nodes.json"),
                patch.object(helper, "_config_is_manager_owned", return_value=False),
            ]
            with ExitStack() as stack:
                for item in [*patches, *extra]:
                    stack.enter_context(item)
                active_config.unlink()
                active_nodes.unlink()
                deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
                prepared = helper._prepare_config_candidate(
                    self._prepare_graph("client"), "client", deployment_id, "a" * 64, 300,
                    now_epoch=1800000000,
                )
                committed = helper._commit_prepared_config(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    now_epoch=1800000001,
                )

                # The activation command can be retried after a lost response.
                stack.enter_context(patch.object(helper, "_verify_config_deployment", return_value={"verified": True}))
                stack.enter_context(patch.object(
                    helper, "_systemd_properties",
                    side_effect=[
                        {"ActiveState": "inactive"},
                        {"ActiveState": "active", "MainPID": "123"},
                        {"ActiveState": "active", "MainPID": "123"},
                    ],
                ))
                stack.enter_context(patch.object(
                    helper, "_systemctl",
                    return_value=subprocess.CompletedProcess(["systemctl", "start", helper.UNIT_NAME], 0, "", ""),
                ))
                stack.enter_context(patch.object(helper, "_assert_listener_ports_clear"))
                stack.enter_context(patch.object(helper, "_require_core_graph_capabilities", return_value={"status": "supported"}))
                activated = helper._activate_config_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"]
                )
                self.assertTrue(activated["activated"])
                self.assertFalse(activated.get("already_activated", False))
                retry = helper._activate_config_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"]
                )
                self.assertTrue(retry["already_activated"])
                self.assertEqual(marker["active_deployment"]["phase"], "active")

                # Health-check reads only the stored Manager-owned graph and sends no application data.
                target = self._prepare_graph("client")["nodes"][1]["settings"]
                listener = self._prepare_graph("client")["nodes"][0]["settings"]
                class FakeSocket:
                    def __enter__(self):
                        return self
                    def __exit__(self, *_args):
                        return False
                probes = []
                def fake_connect(address, timeout=2.0):
                    probes.append((address, timeout))
                    return FakeSocket()
                stack.enter_context(patch.object(helper.socket, "create_connection", side_effect=fake_connect))
                health = helper._probe_config_deployment_health(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"]
                )
                self.assertTrue(health["healthy"])
                self.assertEqual(health["checks"]["manager_owned_listener"]["port"], listener["port"])
                self.assertEqual(health["checks"]["tcp_target"]["port"], target["port"])
                self.assertEqual(len(probes), 2)

                # If the second endpoint fails later, rollback stops only this fixed Manager unit,
                # removes this exact first deployment, and is safe to retry.
                stack.enter_context(patch.object(helper, "_config_is_manager_owned", return_value=True))
                stack.enter_context(patch.object(
                    helper, "_systemd_properties",
                    side_effect=[{"ActiveState": "active"}, {"ActiveState": "inactive"}],
                ))
                stop_calls = []
                stack.enter_context(patch.object(
                    helper, "_systemctl",
                    side_effect=lambda args, timeout=12: (
                        stop_calls.append(args)
                        or subprocess.CompletedProcess(["systemctl", *args], 0, "", "")
                    ),
                ))
                rolled_back = helper._rollback_config_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"]
                )
                self.assertTrue(rolled_back["rolled_back"])
                self.assertFalse(rolled_back["service_active"])
                self.assertEqual(stop_calls, [["stop", helper.UNIT_NAME]])
                self.assertFalse(active_config.exists())
                self.assertFalse(active_nodes.exists())
                self.assertEqual(marker["committed_candidates"][0]["state"], "rolled_back")

                retry_rollback = helper._rollback_config_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"]
                )
                self.assertTrue(retry_rollback["already_rolled_back"])


    def test_manager_core_uninstall_removes_only_fixed_owned_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core_root = root / "opt" / "waterwall-manager-core"
            config_root = root / "etc" / "waterwall-manager-core"
            state_root = root / "var" / "lib" / "waterwall-manager-core"
            logs_root = root / "var" / "log" / "waterwall-manager-core"
            unit_file = root / "etc" / "systemd" / "waterwall-manager-core.service"
            for directory in (core_root, config_root, state_root, logs_root):
                directory.mkdir(parents=True)
            (core_root / "marker").write_text("owned\n", encoding="utf-8")
            (config_root / "core.json").write_text("{}\n", encoding="utf-8")
            (state_root / "ownership.json").write_text("{}\n", encoding="utf-8")
            (logs_root / "core.log").write_text("log\n", encoding="utf-8")
            unit_file.parent.mkdir(parents=True)
            unit_file.write_text("manager core unit\n", encoding="utf-8")
            unrelated = root / "etc" / "systemd" / "manual-waterwall.service"
            unrelated.write_text("manual service\n", encoding="utf-8")
            backup = root / "backup" / "core.tar.gz"
            backup.parent.mkdir()
            marker = {"install_id": "test-install-id"}

            calls: list[list[str]] = []

            def fake_systemctl(arguments, timeout=12):
                calls.append(arguments)
                return subprocess.CompletedProcess(["systemctl", *arguments], 0, "", "")

            def fake_backup(_backup_root, _install_id, _current_version):
                backup.write_bytes(b"verified-core-backup")
                return backup

            with (
                patch.object(helper, "CORE_ROOT", core_root),
                patch.object(helper, "CONFIG_ROOT", config_root),
                patch.object(helper, "STATE_ROOT", state_root),
                patch.object(helper, "LOG_ROOT", logs_root),
                patch.object(helper, "UNIT_FILE", unit_file),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_manager_core_removal", return_value={"install_id": "test-install-id", "current_version": "v1.2.3"}),
                patch.object(helper, "_systemd_properties", return_value={
                    "LoadState": "loaded",
                    "FragmentPath": str(unit_file),
                    "DropInPaths": "",
                    "ActiveState": "active",
                    "UnitFileState": "enabled",
                }),
                patch.object(helper, "_create_manager_core_removal_backup", side_effect=fake_backup),
                patch.object(helper, "_systemctl", side_effect=fake_systemctl),
            ):
                result = helper._uninstall_manager_owned_core()

            self.assertTrue(result["removed"])
            self.assertTrue(result["service_was_active"])
            self.assertTrue(result["service_was_enabled"])
            self.assertTrue(backup.is_file())
            self.assertFalse(core_root.exists())
            self.assertFalse(config_root.exists())
            self.assertFalse(state_root.exists())
            self.assertFalse(logs_root.exists())
            self.assertFalse(unit_file.exists())
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "manual service\n")
            self.assertIn(["stop", helper.UNIT_NAME], calls)
            self.assertIn(["disable", helper.UNIT_NAME], calls)
            self.assertEqual(calls.count(["daemon-reload"]), 1)

    def test_manager_core_uninstall_can_skip_backup_when_explicitly_requested(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core_root = root / "opt" / "waterwall-manager-core"
            config_root = root / "etc" / "waterwall-manager-core"
            state_root = root / "var" / "lib" / "waterwall-manager-core"
            logs_root = root / "var" / "log" / "waterwall-manager-core"
            unit_file = root / "etc" / "systemd" / "waterwall-manager-core.service"
            for directory in (core_root, config_root, state_root, logs_root):
                directory.mkdir(parents=True)
            (core_root / "marker").write_text("owned\n", encoding="utf-8")
            (config_root / "core.json").write_text("{}\n", encoding="utf-8")
            (state_root / "ownership.json").write_text("{}\n", encoding="utf-8")
            (logs_root / "core.log").write_text("log\n", encoding="utf-8")
            unit_file.parent.mkdir(parents=True)
            unit_file.write_text("manager core unit\n", encoding="utf-8")
            calls: list[list[str]] = []

            def fake_systemctl(arguments, timeout=12):
                calls.append(arguments)
                return subprocess.CompletedProcess(["systemctl", *arguments], 0, "", "")

            with (
                patch.object(helper, "CORE_ROOT", core_root),
                patch.object(helper, "CONFIG_ROOT", config_root),
                patch.object(helper, "STATE_ROOT", state_root),
                patch.object(helper, "LOG_ROOT", logs_root),
                patch.object(helper, "UNIT_FILE", unit_file),
                patch.object(helper, "_load_owner", return_value={"install_id": "test-install-id"}),
                patch.object(helper, "_verify_manager_core_removal", return_value={
                    "install_id": "test-install-id", "current_version": "v1.2.3",
                }),
                patch.object(helper, "_systemd_properties", return_value={
                    "LoadState": "loaded",
                    "FragmentPath": str(unit_file),
                    "DropInPaths": "",
                    "ActiveState": "inactive",
                    "UnitFileState": "disabled",
                }),
                patch.object(helper, "_create_manager_core_removal_backup",
                            side_effect=AssertionError("backup creation must be skipped")),
                patch.object(helper, "_systemctl", side_effect=fake_systemctl),
            ):
                result = helper._uninstall_manager_owned_core(create_backup=False)

            self.assertTrue(result["removed"])
            self.assertIsNone(result["backup"])
            self.assertFalse(core_root.exists())
            self.assertFalse(config_root.exists())
            self.assertFalse(state_root.exists())
            self.assertFalse(logs_root.exists())
            self.assertFalse(unit_file.exists())
            self.assertEqual(calls, [["daemon-reload"]])

    def test_manager_core_uninstall_restores_paths_when_systemd_reload_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core_root = root / "opt" / "waterwall-manager-core"
            config_root = root / "etc" / "waterwall-manager-core"
            state_root = root / "var" / "lib" / "waterwall-manager-core"
            logs_root = root / "var" / "log" / "waterwall-manager-core"
            unit_file = root / "etc" / "systemd" / "waterwall-manager-core.service"
            for directory in (core_root, config_root, state_root, logs_root):
                directory.mkdir(parents=True)
            (core_root / "marker").write_text("owned\n", encoding="utf-8")
            (config_root / "core.json").write_text("{}\n", encoding="utf-8")
            (state_root / "ownership.json").write_text("{}\n", encoding="utf-8")
            (logs_root / "core.log").write_text("log\n", encoding="utf-8")
            unit_file.parent.mkdir(parents=True)
            unit_file.write_text("manager core unit\n", encoding="utf-8")
            backup = root / "backup" / "core.tar.gz"
            backup.parent.mkdir()
            calls: list[list[str]] = []
            reload_count = 0

            def fake_systemctl(arguments, timeout=12):
                nonlocal reload_count
                calls.append(arguments)
                if arguments == ["daemon-reload"]:
                    reload_count += 1
                    return subprocess.CompletedProcess(
                        ["systemctl", *arguments],
                        1 if reload_count == 1 else 0,
                        "",
                        "",
                    )
                return subprocess.CompletedProcess(["systemctl", *arguments], 0, "", "")

            def fake_backup(_backup_root, _install_id, _current_version):
                backup.write_bytes(b"verified-core-backup")
                return backup

            with (
                patch.object(helper, "CORE_ROOT", core_root),
                patch.object(helper, "CONFIG_ROOT", config_root),
                patch.object(helper, "STATE_ROOT", state_root),
                patch.object(helper, "LOG_ROOT", logs_root),
                patch.object(helper, "UNIT_FILE", unit_file),
                patch.object(helper, "_load_owner", return_value={"install_id": "test-install-id"}),
                patch.object(helper, "_verify_manager_core_removal", return_value={"install_id": "test-install-id", "current_version": "v1.2.3"}),
                patch.object(helper, "_systemd_properties", return_value={
                    "LoadState": "loaded",
                    "FragmentPath": str(unit_file),
                    "DropInPaths": "",
                    "ActiveState": "active",
                    "UnitFileState": "enabled",
                }),
                patch.object(helper, "_create_manager_core_removal_backup", side_effect=fake_backup),
                patch.object(helper, "_systemctl", side_effect=fake_systemctl),
                self.assertRaises(helper.HelperError) as raised,
            ):
                helper._uninstall_manager_owned_core()

            self.assertEqual(raised.exception.code, "core_uninstall_reload_failed")
            self.assertTrue(core_root.is_dir())
            self.assertTrue(config_root.is_dir())
            self.assertTrue(state_root.is_dir())
            self.assertTrue(logs_root.is_dir())
            self.assertTrue(unit_file.is_file())
            self.assertIn(["enable", helper.UNIT_NAME], calls)
            self.assertIn(["start", helper.UNIT_NAME], calls)

    def test_manager_core_uninstall_refuses_reserved_paths_without_owner_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            core_root = root / "opt" / "waterwall-manager-core"
            core_root.mkdir(parents=True)
            with (
                patch.object(helper, "CORE_ROOT", core_root),
                patch.object(helper, "CONFIG_ROOT", root / "etc" / "waterwall-manager-core"),
                patch.object(helper, "STATE_ROOT", root / "var" / "lib" / "waterwall-manager-core"),
                patch.object(helper, "LOG_ROOT", root / "var" / "log" / "waterwall-manager-core"),
                patch.object(helper, "UNIT_FILE", root / "etc" / "systemd" / "waterwall-manager-core.service"),
                patch.object(helper, "_load_owner", return_value=None),
                self.assertRaises(helper.HelperError) as raised,
            ):
                helper._uninstall_manager_owned_core()
            self.assertEqual(raised.exception.code, "ownership_conflict")
            self.assertTrue(core_root.is_dir())



    def test_multi_tunnel_core_payload_accepts_only_canonical_owned_paths(self) -> None:
        tunnel_a = "00000000-0000-4000-8000-000000000001"
        tunnel_b = "00000000-0000-4000-8000-000000000002"
        payload = helper._core_config_payload([
            f"tunnels/{tunnel_a}.json",
            f"tunnels/{tunnel_b}.json",
        ])
        self.assertEqual(
            json.loads(payload)["configs"],
            [f"tunnels/{tunnel_a}.json", f"tunnels/{tunnel_b}.json"],
        )
        invalid_lists = (
            [],
            [f"tunnels/{tunnel_b}.json", f"tunnels/{tunnel_a}.json"],
            [f"tunnels/{tunnel_a}.json", f"tunnels/{tunnel_a}.json"],
            ["../nodes.json"],
            ["nodes.json"],
        )
        for paths in invalid_lists:
            with self.subTest(paths=paths), self.assertRaises(helper.HelperError):
                helper._core_config_payload(paths)

    def test_advanced_tunnel_graph_validator_accepts_arbitrary_schema_node_families(self) -> None:
        graph = {
            "name": "advanced-router-graph",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [
                {
                    "name": "route-select",
                    "type": "Router",
                    "settings": {"rules": [{"target": "tcp-out"}]},
                    "next": "fallback",
                },
                {
                    "name": "tcp-out",
                    "type": "TcpConnector",
                    "settings": {"address": "127.0.0.1", "port": 9443, "nodelay": True},
                },
                {
                    "name": "fallback",
                    "type": "BlackHole",
                    "settings": {},
                },
            ],
        }
        payload, count = helper._validate_manager_tunnel_graph(graph, "client")
        self.assertEqual(count, 3)
        self.assertEqual(json.loads(payload)["nodes"][0]["type"], "Router")
        self.assertTrue(payload.endswith(b"\n"))

    def test_advanced_tunnel_graph_validator_rejects_bad_names_and_unbounded_nodes(self) -> None:
        graph = {
            "name": "invalid-graph",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [{"name": "../bad", "type": "TcpListener", "settings": {}}],
        }
        with self.assertRaises(helper.HelperError):
            helper._validate_manager_tunnel_graph(graph, "server")
        graph["nodes"] = [{"name": "ok", "type": "TcpListener", "settings": {}}] * 257
        with self.assertRaises(helper.HelperError):
            helper._validate_manager_tunnel_graph(graph, "server")

    def test_multi_tunnel_state_rejects_tampered_owned_generation_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_root = root / "runtime"
            config_root = root / "config"
            tunnels_root = runtime_root / "tunnels"
            runtime_root.mkdir()
            config_root.mkdir()
            tunnels_root.mkdir(mode=0o700)
            tunnels_root.chmod(0o700)

            generation_id = "00000000-0000-4000-8000-000000000101"
            tunnel_id = "00000000-0000-4000-8000-000000000102"
            graph = {
                "name": "owned-client",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [{
                    "name": "local-listener",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 14031},
                }],
            }
            graph_payload, node_count = helper._validate_manager_tunnel_graph(graph, "client")
            graph_path = tunnels_root / helper._tunnel_file_name(tunnel_id)
            graph_path.write_bytes(graph_payload)
            graph_path.chmod(0o600)

            entry = {
                "tunnel_id": tunnel_id,
                "name": "Owned client",
                "role": "client",
                "file": f"tunnels/{helper._tunnel_file_name(tunnel_id)}",
                "sha256": helper._sha256(graph_payload),
                "node_count": node_count,
            }
            marker = helper._new_installation_marker()
            manifest = {
                "schema_version": 1,
                "install_id": marker["install_id"],
                "generation_id": generation_id,
                "created_at": 1_800_000_000,
                "tunnels": [entry],
            }
            manifest_payload = json.dumps(
                manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            ).encode("utf-8") + b"\n"
            manifest_path = tunnels_root / "manifest.json"
            manifest_path.write_bytes(manifest_payload)
            manifest_path.chmod(0o600)

            core_path = config_root / "core.json"
            core_payload = helper._multi_core_payload_from_entries([entry])
            core_path.write_bytes(core_payload)
            core_path.chmod(0o600)
            marker.update({
                "config_mode": "multi",
                "tunnel_generation_id": generation_id,
                "tunnel_manifest_sha256": helper._sha256(manifest_payload),
                "nodes_sha256": helper._sha256(manifest_payload),
                "config_sha256": helper._sha256(core_payload),
                "config_id": generation_id,
                "config_role": "multi",
                "config_source": "manager_multi_tunnel",
                "config_registered_at": 1_800_000_000,
            })

            original_lstat = Path.lstat

            def root_owned_lstat(path: Path):
                info = original_lstat(path)
                return type("OwnedStat", (), {
                    "st_mode": info.st_mode,
                    "st_uid": 0,
                    "st_nlink": info.st_nlink,
                })()

            with (
                patch.object(helper, "RUNTIME_ROOT", runtime_root),
                patch.object(helper, "TUNNELS_ROOT", tunnels_root),
                patch.object(helper, "TUNNEL_MANIFEST_FILE", manifest_path),
                patch.object(helper, "CONFIG_FILE", core_path),
                patch.object(helper, "NODES_FILE", runtime_root / "nodes.json"),
                patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat),
            ):
                verified = helper._load_multi_tunnel_state(marker)
                self.assertEqual(verified["entries"], [entry])
                self.assertEqual(verified["graphs"], [graph])
                self.assertEqual(verified["manifest_sha256"], helper._sha256(manifest_payload))

                for target, label in (
                    (graph_path, "tunnel config"),
                    (manifest_path, "manifest"),
                    (core_path, "Core config"),
                ):
                    with self.subTest(file=label):
                        original_payload = target.read_bytes()
                        target.write_bytes(original_payload + b" ")
                        with self.assertRaises(helper.HelperError) as raised:
                            helper._load_multi_tunnel_state(marker)
                        self.assertEqual(raised.exception.code, "ownership_conflict")
                        target.write_bytes(original_payload)

                unexpected = tunnels_root / "unregistered.json"
                unexpected.write_bytes(b"not-manager-owned")
                unexpected.chmod(0o600)
                with self.assertRaises(helper.HelperError) as raised:
                    helper._load_multi_tunnel_state(marker)
                self.assertEqual(raised.exception.code, "ownership_conflict")


    def test_multi_tunnel_add_remove_and_generation_rollback_preserve_other_tunnels(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_root = root / "runtime"
            config_root = root / "config"
            state_root = root / "state"
            logs_root = root / "logs"
            for directory in (runtime_root, config_root, state_root, logs_root):
                directory.mkdir()
            tunnels_root = runtime_root / "tunnels"
            manifest_path = tunnels_root / "manifest.json"
            core_path = config_root / "core.json"
            legacy_nodes_path = runtime_root / "nodes.json"
            history_root = state_root / "tunnel-generations"
            marker = helper._new_installation_marker()
            first_id = "00000000-0000-4000-8000-000000000001"
            second_id = "00000000-0000-4000-8000-000000000002"
            first_graph = {
                "name": "advanced-client-one",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [{"name": "listener-one", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 14001, "nodelay": True}}],
            }
            second_graph = {
                "name": "advanced-client-two",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [{"name": "listener-two", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 14002, "nodelay": True}}],
            }

            def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(payload)
                path.chmod(mode)

            def read_private_file(path: Path, expected_sha256: str | None = None) -> bytes:
                payload = Path(path).read_bytes()
                if expected_sha256 is not None and helper._sha256(payload) != expected_sha256:
                    raise helper.HelperError("test hash mismatch", 409, "ownership_conflict")
                return payload

            def check_listener_conflicts(document: dict, *, include_host_sockets: bool = True) -> dict:
                ports = [
                    node.get("settings", {}).get("port")
                    for node in document.get("nodes", [])
                    if isinstance(node, dict) and isinstance(node.get("settings"), dict)
                    and node.get("type") == "TcpListener"
                ]
                conflicts = len(ports) != len(set(ports))
                return {
                    "status": "conflict" if conflicts else "clear",
                    "conflicts": [{"port": ports[0]}] if conflicts else [],
                }

            with ExitStack() as stack:
                stack.enter_context(patch.object(helper, "RUNTIME_ROOT", runtime_root))
                stack.enter_context(patch.object(helper, "TUNNELS_ROOT", tunnels_root))
                stack.enter_context(patch.object(helper, "TUNNEL_MANIFEST_FILE", manifest_path))
                stack.enter_context(patch.object(helper, "CONFIG_ROOT", config_root))
                stack.enter_context(patch.object(helper, "CONFIG_FILE", core_path))
                stack.enter_context(patch.object(helper, "NODES_FILE", legacy_nodes_path))
                stack.enter_context(patch.object(helper, "STATE_ROOT", state_root))
                stack.enter_context(patch.object(helper, "TUNNEL_HISTORY_ROOT", history_root))
                stack.enter_context(patch.object(helper, "LOG_ROOT", logs_root))
                stack.enter_context(patch.object(helper, "_load_owner", return_value=marker))
                stack.enter_context(patch.object(helper, "_save_owner"))
                stack.enter_context(patch.object(helper, "_status_result", return_value={"service": {"config_ready": True}}))
                stack.enter_context(patch.object(helper, "_verify_layout"))
                stack.enter_context(patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}))
                stack.enter_context(patch.object(helper, "_private_directory"))
                stack.enter_context(patch.object(helper, "_private_regular_file", side_effect=read_private_file))
                stack.enter_context(patch.object(helper, "_atomic_write", side_effect=fake_atomic_write))
                stack.enter_context(patch.object(helper.os, "chown"))
                stack.enter_context(patch.object(helper, "_check_listener_conflicts", side_effect=check_listener_conflicts))
                first = helper._put_multi_tunnel_config(first_id, "client", "Tunnel one", first_graph)
                second = helper._put_multi_tunnel_config(second_id, "client", "Tunnel two", second_graph)
                self.assertEqual(first["active_tunnel_count"], 1)
                self.assertEqual(second["active_tunnel_count"], 2)

                listed = helper._list_multi_tunnel_configs()
                self.assertEqual(listed["total"], 2)
                self.assertEqual(
                    {item["tunnel_id"] for item in listed["items"]},
                    {first_id, second_id},
                )

                conflicting_graph = {
                    **second_graph,
                    "nodes": [{"name": "listener-conflict", "type": "TcpListener", "settings": {"address": "127.0.0.1", "port": 14001, "nodelay": True}}],
                }
                with self.assertRaises(helper.HelperError) as conflict:
                    helper._put_multi_tunnel_config(
                        "00000000-0000-4000-8000-000000000003",
                        "client",
                        "Conflicting tunnel",
                        conflicting_graph,
                    )
                self.assertEqual(conflict.exception.code, "listener_conflict")
                self.assertEqual(helper._list_multi_tunnel_configs()["total"], 2)

                removed = helper._remove_multi_tunnel_config(first_id)
                self.assertEqual(removed["active_tunnel_count"], 1)
                self.assertEqual(
                    [item["tunnel_id"] for item in helper._list_multi_tunnel_configs()["items"]],
                    [second_id],
                )

                restored = helper._rollback_multi_tunnel_generation()
                self.assertTrue(restored["restored"])
                self.assertEqual(helper._list_multi_tunnel_configs()["total"], 2)
                self.assertEqual(
                    {item["tunnel_id"] for item in helper._list_multi_tunnel_configs()["items"]},
                    {first_id, second_id},
                )
                core_document = json.loads(core_path.read_text(encoding="utf-8"))
                self.assertEqual(
                    core_document["configs"],
                    [f"tunnels/{first_id}.json", f"tunnels/{second_id}.json"],
                )

    def test_legacy_single_tunnel_can_be_read_removed_and_exactly_restored(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            runtime_root = root / "runtime"
            config_root = root / "config"
            state_root = root / "state"
            logs_root = root / "logs"
            for directory in (runtime_root, config_root, state_root, logs_root):
                directory.mkdir()
            config_path = config_root / "core.json"
            nodes_path = runtime_root / "nodes.json"
            tunnels_root = runtime_root / "tunnels"
            history_root = state_root / "tunnel-generations"
            tunnel_id = "00000000-0000-4000-8000-000000000123"
            graph = {
                "name": "legacy-server",
                "author": "waterwall-manager",
                "config-version": 1,
                "core-minimum-version": 0,
                "nodes": [{
                    "name": "legacy-listener",
                    "type": "TcpListener",
                    "settings": {"address": "localhost", "port": 14021, "nodelay": True},
                }],
            }
            core_payload = json.dumps({"configs": ["nodes.json"]}, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
            nodes_payload = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
            config_path.write_bytes(core_payload)
            nodes_path.write_bytes(nodes_payload)
            config_path.chmod(0o600)
            nodes_path.chmod(0o600)
            marker_record = helper._new_installation_marker()
            marker_record.update({
                "config_sha256": helper._sha256(core_payload),
                "nodes_sha256": helper._sha256(nodes_payload),
                "config_id": tunnel_id,
                "config_role": "server",
                "config_source": "manager_topology_builder",
                "config_registered_at": 1800000000,
            })

            def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(payload)
                path.chmod(mode)

            def read_private_file(path: Path, expected_sha256: str | None = None) -> bytes:
                payload = Path(path).read_bytes()
                if expected_sha256 is not None and helper._sha256(payload) != expected_sha256:
                    raise helper.HelperError("test hash mismatch", 409, "ownership_conflict")
                return payload

            def is_manager_owned(record: dict) -> bool:
                return (
                    record.get("config_id") == tunnel_id
                    and config_path.is_file()
                    and nodes_path.is_file()
                    and helper._sha256(config_path.read_bytes()) == record.get("config_sha256")
                    and helper._sha256(nodes_path.read_bytes()) == record.get("nodes_sha256")
                )

            with ExitStack() as stack:
                stack.enter_context(patch.object(helper, "RUNTIME_ROOT", runtime_root))
                stack.enter_context(patch.object(helper, "TUNNELS_ROOT", tunnels_root))
                stack.enter_context(patch.object(helper, "CONFIG_ROOT", config_root))
                stack.enter_context(patch.object(helper, "CONFIG_FILE", config_path))
                stack.enter_context(patch.object(helper, "NODES_FILE", nodes_path))
                stack.enter_context(patch.object(helper, "STATE_ROOT", state_root))
                stack.enter_context(patch.object(helper, "TUNNEL_HISTORY_ROOT", history_root))
                stack.enter_context(patch.object(helper, "LOG_ROOT", logs_root))
                stack.enter_context(patch.object(helper, "_load_owner", return_value=marker_record))
                stack.enter_context(patch.object(helper, "_save_owner"))
                stack.enter_context(patch.object(helper, "_config_is_manager_owned", side_effect=is_manager_owned))
                stack.enter_context(patch.object(helper, "_status_result", return_value={"service": {"config_ready": False}}))
                stack.enter_context(patch.object(helper, "_verify_layout"))
                stack.enter_context(patch.object(helper, "_private_directory"))
                stack.enter_context(patch.object(helper, "_private_regular_file", side_effect=read_private_file))
                stack.enter_context(patch.object(helper, "_atomic_write", side_effect=fake_atomic_write))
                stack.enter_context(patch.object(helper.os, "chown"))
                detail = helper._get_multi_tunnel_config(tunnel_id)
                self.assertEqual(detail["tunnel"]["status"], "registered-legacy")
                self.assertEqual(detail["tunnel"]["role"], "server")
                self.assertEqual(detail["config"], graph)

                with patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}):
                    with self.assertRaises(helper.HelperError) as active:
                        helper._remove_multi_tunnel_config(tunnel_id)
                self.assertEqual(active.exception.code, "core_running")
                self.assertTrue(config_path.exists())
                self.assertTrue(nodes_path.exists())

                with patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}):
                    removed = helper._remove_multi_tunnel_config(tunnel_id)
                    self.assertTrue(removed["removed"])
                    self.assertEqual(removed["active_tunnel_count"], 0)
                    self.assertFalse(config_path.exists())
                    self.assertFalse(nodes_path.exists())

                    empty = helper._list_multi_tunnel_configs()
                    self.assertEqual(empty["mode"], "empty")
                    self.assertTrue(empty["previous_generation_available"])

                    restored = helper._rollback_multi_tunnel_generation()
                    self.assertTrue(restored["restored"])
                    self.assertTrue(config_path.exists())
                    self.assertTrue(nodes_path.exists())
                    self.assertEqual(json.loads(nodes_path.read_text(encoding="utf-8")), graph)

                    listed = helper._list_multi_tunnel_configs()
                    self.assertEqual(listed["mode"], "single")
                    self.assertEqual(listed["items"][0]["tunnel_id"], tunnel_id)
                    self.assertEqual(listed["items"][0]["status"], "registered-legacy")

    def test_multi_tunnel_mutations_are_blocked_while_core_is_active(self) -> None:
        marker = helper._new_installation_marker()
        graph = {
            "name": "advanced-graph",
            "author": "waterwall-manager",
            "config-version": 1,
            "core-minimum-version": 0,
            "nodes": [{"name": "node-one", "type": "TcpListener", "settings": {"port": 14001}}],
        }
        with (
            patch.object(helper, "_load_owner", return_value=marker),
            patch.object(helper, "_verify_layout"),
            patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}),
        ):
            with self.assertRaises(helper.HelperError) as raised:
                helper._put_multi_tunnel_config(
                    "00000000-0000-4000-8000-000000000001",
                    "client",
                    "Active service edit",
                    graph,
                )
        self.assertEqual(raised.exception.code, "core_running")


    @staticmethod
    def _multi_candidate_payload(count: int = 2, role: str = "client"):
        entries = []
        for index in range(count):
            graph = CoreLifecycleHelperTests._prepare_graph(role)
            graph["name"] = f"waterwall-topology-{role}-{index + 1}"
            listener = graph["nodes"][0]
            listener["settings"]["port"] = 15000 + index
            canonical_graph = json.dumps(
                graph, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
            entries.append({
                "name": f"Tunnel {index + 1}",
                "tunnel_id": f"00000000-0000-4000-8000-{index + 1:012d}",
                "local_role": role,
                "design_sha256": f"{index + 101:064x}",
                "config_sha256": helper._sha256(canonical_graph),
                "node_count": len(graph["nodes"]),
                "config": graph,
            })
        manifest = {
            "manifest_version": 1,
            "tunnels": [
                {"name": item["name"], "design_sha256": item["design_sha256"]}
                for item in sorted(entries, key=lambda value: (value["name"].casefold(), value["name"]))
            ],
        }
        manifest_sha256 = helper._sha256(json.dumps(
            manifest, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8"))
        generation = {
            "manifest_sha256": manifest_sha256,
            "local_role": role,
            "tunnels": [
                {
                    "name": item["name"],
                    "design_sha256": item["design_sha256"],
                    "config_sha256": item["config_sha256"],
                    "node_count": item["node_count"],
                }
                for item in sorted(entries, key=lambda value: (value["name"].casefold(), value["name"]))
            ],
        }
        generation_sha256 = helper._sha256(json.dumps(
            generation, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8"))
        return {
            "manifest_sha256": manifest_sha256,
            "generation_sha256": generation_sha256,
            "tunnels": entries,
        }

    def _stage_multi_candidate_fixture(self, root: Path, marker: dict):
        staged_root = root / "state" / "staged-multi-tunnel-candidate"
        staged_root.parent.mkdir(parents=True, exist_ok=True)
        active_config = root / "etc" / "core.json"
        active_nodes = root / "runtime" / "nodes.json"
        active_config.parent.mkdir()
        active_nodes.parent.mkdir()
        active_config.write_text("active-core-unchanged", encoding="utf-8")
        active_nodes.write_text("active-nodes-unchanged", encoding="utf-8")

        def fake_atomic_write(path: Path, payload: bytes, mode: int) -> None:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_bytes(payload)
            path.chmod(mode)

        patches = (
            patch.object(helper, "STAGED_ROOT", root / "state" / "staged-candidate"),
            patch.object(helper, "STAGED_CORE_FILE", root / "state" / "staged-candidate" / "candidate-core.json"),
            patch.object(helper, "STAGED_NODES_FILE", root / "state" / "staged-candidate" / "candidate-nodes.json"),
            patch.object(helper, "STAGED_MULTI_ROOT", staged_root),
            patch.object(helper, "STAGED_MULTI_CORE_FILE", staged_root / "candidate-core.json"),
            patch.object(helper, "STAGED_MULTI_MANIFEST_FILE", staged_root / "candidate-manifest.json"),
            patch.object(helper, "STAGED_MULTI_TUNNELS_ROOT", staged_root / "tunnels"),
            patch.object(helper, "CONFIG_FILE", active_config),
            patch.object(helper, "NODES_FILE", active_nodes),
            patch.object(helper, "TUNNELS_ROOT", root / "runtime" / "tunnels"),
            patch.object(helper, "LOG_ROOT", root / "logs"),
            patch.object(helper, "_load_owner", return_value=marker),
            patch.object(helper, "_verify_layout"),
            patch.object(helper, "_systemd_properties", return_value={"ActiveState": "inactive"}),
            patch.object(helper, "_config_is_manager_owned", return_value=True),
            patch.object(helper, "_assert_listener_ports_clear_for_graphs", return_value={"status": "clear"}),
            patch.object(helper, "_verified_current_core_binary_sha256", return_value="f" * 64),
            patch.object(helper, "_atomic_write", side_effect=fake_atomic_write),
            patch.object(helper, "_save_owner"),
            patch.object(helper, "_candidate_directory_secure", return_value=True),
            patch.object(helper, "_candidate_file_secure", return_value=True),
            patch.object(helper.os, "chown", return_value=None),
        )
        return patches, staged_root, active_config, active_nodes

    def test_multi_tunnel_candidate_stages_complete_generation_without_touching_active_files(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                prepared = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"],
                    300, now_epoch=1800000000,
                )
                descriptor = helper._verify_staged_multi_tunnel_candidate(
                    marker, candidate_id=prepared["candidate_id"], now_epoch=1800000001
                )
                self.assertEqual(prepared["tunnel_count"], 2)
                self.assertEqual(prepared["local_role"], "client")
                self.assertEqual(prepared["generation_id"], descriptor["generation_id"])
                self.assertEqual(descriptor["waterwall_version"], "v1.6.96")
                self.assertEqual(descriptor["waterwall_binary_sha256"], "f" * 64)
                self.assertNotIn("prepare_token", descriptor)
                self.assertEqual(
                    {item.name for item in staged_root.iterdir()},
                    {"candidate-core.json", "candidate-manifest.json", "tunnels"},
                )
                self.assertEqual(
                    {item.name for item in (staged_root / "tunnels").iterdir()},
                    {item["tunnel_id"] + ".json" for item in payload["tunnels"]},
                )
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")
                self.assertEqual(marker["config_sha256"], None)
                self.assertEqual(marker["config_mode"] if "config_mode" in marker else None, None)

    def test_multi_tunnel_candidate_is_bound_to_exact_core_binary_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                prepared = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                with patch.object(helper, "_verified_current_core_binary_sha256", return_value="e" * 64):
                    with self.assertRaises(helper.HelperError) as changed:
                        helper._verify_staged_multi_tunnel_candidate(
                            marker, candidate_id=prepared["candidate_id"], now_epoch=1800000001
                        )
                self.assertEqual(changed.exception.code, "managed_binary_unavailable")
                self.assertTrue(staged_root.is_dir())

    def test_multi_tunnel_candidate_rejects_live_duplicate_and_detects_file_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                first = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                with self.assertRaises(helper.HelperError) as second:
                    helper._prepare_multi_tunnel_candidate(
                        payload, "client", deployment_id,
                        payload["manifest_sha256"], payload["generation_sha256"], 300,
                        now_epoch=1800000001,
                    )
                self.assertEqual(second.exception.code, "staged_multi_tunnel_candidate_exists")
                graph_path = staged_root / "tunnels" / (payload["tunnels"][0]["tunnel_id"] + ".json")
                graph_path.write_text("tampered", encoding="utf-8")
                with self.assertRaises(helper.HelperError) as corrupt:
                    helper._verify_staged_multi_tunnel_candidate(marker, candidate_id=first["candidate_id"])
                self.assertEqual(corrupt.exception.code, "staged_candidate_unavailable")

    def test_multi_tunnel_candidate_discard_is_token_bound_and_idempotent_after_response_loss(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                first = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                with self.assertRaises(helper.HelperError) as invalid:
                    helper._discard_prepared_multi_tunnel_candidate(
                        first["candidate_id"], deployment_id, "B" * 43, now_epoch=1800000001
                    )
                self.assertEqual(invalid.exception.code, "invalid_prepare_token")
                discarded = helper._discard_prepared_multi_tunnel_candidate(
                    first["candidate_id"], deployment_id, first["prepare_token"], now_epoch=1800000001
                )
                self.assertTrue(discarded["discarded"])
                self.assertFalse(discarded["already_discarded"])
                self.assertIsNone(marker["staged_multi_tunnel_candidate"])
                self.assertFalse(staged_root.exists())
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")

                second = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000002,
                )
                retry = helper._discard_prepared_multi_tunnel_candidate(
                    first["candidate_id"], deployment_id, first["prepare_token"], now_epoch=1800000003
                )
                self.assertTrue(retry["already_discarded"])
                self.assertEqual(retry["generation_id"], first["generation_id"])
                self.assertEqual(retry["local_role"], "client")
                self.assertEqual(retry["generation_sha256"], payload["generation_sha256"])
                self.assertEqual(retry["manifest_sha256"], payload["manifest_sha256"])
                self.assertEqual(
                    marker["staged_multi_tunnel_candidate"]["candidate_id"],
                    second["candidate_id"],
                )
                self.assertTrue(staged_root.is_dir())

    def test_multi_tunnel_candidate_expiry_cleans_only_verified_stage_and_replaces_it(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                first = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 30,
                    now_epoch=1800000000,
                )
                second = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 30,
                    now_epoch=1800000030,
                )
                self.assertNotEqual(first["candidate_id"], second["candidate_id"])
                self.assertEqual(marker["staged_multi_tunnel_candidate"]["candidate_id"], second["candidate_id"])
                self.assertTrue(staged_root.is_dir())

    def test_multi_tunnel_candidate_cancellation_history_full_preserves_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                prepared = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                marker["cancelled_multi_tunnel_candidates"] = [
                    {
                        "candidate_id": f"00000000-0000-4000-8000-{index + 100:012d}",
                        "deployment_id": deployment_id,
                        "prepare_token_sha256": "a" * 64,
                        "cancelled_at": 1800000000,
                        "expires_at": 1800000000 + helper.CANCELLED_MULTI_TUNNEL_CANDIDATE_TTL_SECONDS,
                        "install_id": marker["install_id"],
                        "generation_sha256": "b" * 64,
                        "manifest_sha256": "c" * 64,
                    }
                    for index in range(helper.MAX_CANCELLED_MULTI_TUNNEL_CANDIDATES)
                ]
                with self.assertRaises(helper.HelperError) as raised:
                    helper._discard_prepared_multi_tunnel_candidate(
                        prepared["candidate_id"], deployment_id,
                        prepared["prepare_token"], now_epoch=1800000001,
                    )
                self.assertEqual(raised.exception.code, "cancel_history_full")
                self.assertEqual(
                    marker["staged_multi_tunnel_candidate"]["candidate_id"],
                    prepared["candidate_id"],
                )
                self.assertFalse(marker["staged_multi_tunnel_candidate"]["cleanup_pending"])
                self.assertTrue(staged_root.is_dir())

    def test_multi_tunnel_candidate_blocks_core_start_until_discarded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, _, _ = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            systemctl_calls: list[list[str]] = []
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                stack.enter_context(
                    patch.object(
                        helper,
                        "_systemctl",
                        side_effect=lambda args, timeout=12: systemctl_calls.append(args),
                    )
                )
                with self.assertRaises(helper.HelperError) as raised:
                    helper._service_action("start")
                self.assertEqual(raised.exception.code, "staged_multi_tunnel_candidate_exists")
                self.assertEqual(systemctl_calls, [])
                self.assertTrue(staged_root.is_dir())

    def test_multi_tunnel_candidate_combined_listener_conflict_blocks_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                stack.enter_context(
                    patch.object(
                        helper,
                        "_assert_listener_ports_clear_for_graphs",
                        side_effect=helper.HelperError("listener collision", 409, "listener_conflict"),
                    )
                )
                with self.assertRaises(helper.HelperError) as raised:
                    helper._prepare_multi_tunnel_candidate(
                        payload, "client", deployment_id,
                        payload["manifest_sha256"], payload["generation_sha256"], 300,
                        now_epoch=1800000000,
                    )
                self.assertEqual(raised.exception.code, "listener_conflict")
                self.assertFalse(staged_root.exists())
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")

    def test_multi_tunnel_candidate_rejects_active_unowned_core(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with (
                patch.object(helper, "STAGED_MULTI_ROOT", root / "staged-multi"),
                patch.object(helper, "STAGED_ROOT", root / "staged-single"),
                patch.object(helper, "_load_owner", return_value=marker),
                patch.object(helper, "_verify_layout"),
                patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"}),
            ):
                with self.assertRaises(helper.HelperError) as raised:
                    helper._prepare_multi_tunnel_candidate(
                        payload, "client", deployment_id,
                        payload["manifest_sha256"], payload["generation_sha256"], 300,
                        now_epoch=1800000000,
                    )
            self.assertEqual(raised.exception.code, "ownership_conflict")
            self.assertFalse((root / "staged-multi").exists())



    def test_multi_tunnel_candidate_can_stage_while_manager_owned_core_is_active(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                stack.enter_context(
                    patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active"})
                )
                prepared = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                self.assertEqual(prepared["tunnel_count"], 2)
                self.assertTrue(staged_root.is_dir())
                self.assertEqual(active_config.read_text(encoding="utf-8"), "active-core-unchanged")
                self.assertEqual(active_nodes.read_text(encoding="utf-8"), "active-nodes-unchanged")
                self.assertEqual(marker.get("config_sha256"), None)


    def test_multi_tunnel_v2_local_lifecycle_commit_verify_activate_health_and_rollback(self) -> None:
        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = helper._new_installation_marker()
            marker.update({"current_version": "v1.6.96", "versions": {"v1.6.96": {}}})
            patches, staged_root, active_config, active_nodes = self._stage_multi_candidate_fixture(root, marker)
            payload = self._multi_candidate_payload()
            deployment_id = "5a43a2e8-faf3-4312-9ee0-8d0986134e2b"
            snapshot = {
                "snapshot_id": "b73e8b02-7a17-4dc8-8ea9-04b4ab676a12",
                "descriptor_sha256": "e" * 64,
            }
            runtime_root = root / "runtime"
            manifest_path = runtime_root / "tunnels" / "manifest.json"
            with ExitStack() as stack:
                for item in patches:
                    stack.enter_context(item)
                stack.enter_context(patch.object(helper, "RUNTIME_ROOT", runtime_root))
                stack.enter_context(patch.object(helper, "TUNNEL_MANIFEST_FILE", manifest_path))
                stack.enter_context(patch.object(helper, "TUNNEL_HISTORY_ROOT", root / "state" / "history"))
                stack.enter_context(patch.object(helper, "_private_regular_file", side_effect=lambda path, expected_sha256=None: Path(path).read_bytes()))
                stack.enter_context(
                    patch.object(
                        helper,
                        "_ensure_owned_directory",
                        side_effect=lambda path, mode: (Path(path).mkdir(mode=mode, parents=True, exist_ok=True), Path(path).chmod(mode)),
                    )
                )
                stack.enter_context(patch.object(helper, "_create_tunnel_generation_snapshot", return_value=snapshot))
                stack.enter_context(patch.object(helper, "_cleanup_staged_multi_tunnel_candidate"))
                prepared = helper._prepare_multi_tunnel_candidate(
                    payload, "client", deployment_id,
                    payload["manifest_sha256"], payload["generation_sha256"], 300,
                    now_epoch=1800000000,
                )
                staged_descriptor = marker["staged_multi_tunnel_candidate"]
                stop_service = stack.enter_context(patch.object(helper, "_systemctl"))
                with self.assertRaises(helper.HelperError) as mismatched:
                    helper._commit_prepared_multi_tunnel_candidate(
                        prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                        generation_id=prepared["generation_id"],
                        manifest_sha256="f" * 64,
                        generation_sha256=prepared["generation_sha256"],
                        now_epoch=1800000001,
                    )
                self.assertEqual(mismatched.exception.code, "deployment_mismatch")
                stop_service.assert_not_called()
                expected_core_sha256 = staged_descriptor["config_sha256"]
                expected_manifest_file_sha256 = staged_descriptor["manifest_file_sha256"]
                state = {
                    "manifest": {"generation_id": prepared["generation_id"]},
                    "entries": staged_descriptor["tunnels"],
                    "graphs": [item["config"] for item in payload["tunnels"]],
                    "core_sha256": expected_core_sha256,
                    "manifest_sha256": expected_manifest_file_sha256,
                }
                stack.enter_context(patch.object(helper, "_load_multi_tunnel_state", side_effect=lambda _marker: state))
                expected_generation = {
                    "generation_id": prepared["generation_id"],
                    "manifest_sha256": prepared["manifest_sha256"],
                    "generation_sha256": prepared["generation_sha256"],
                }
                committed = helper._commit_prepared_multi_tunnel_candidate(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    **expected_generation,
                    now_epoch=1800000001,
                )
                self.assertTrue(committed["committed"])
                self.assertFalse(committed["service_active"])
                self.assertEqual(committed["state"], "committed")
                self.assertEqual(marker["previous_tunnel_generation"], snapshot)
                self.assertIsNone(marker["staged_multi_tunnel_candidate"])

                verified = helper._verify_multi_tunnel_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    **expected_generation,
                )
                self.assertTrue(verified["verified"])
                self.assertEqual(verified["phase"], "committed")
                self.assertFalse(verified["service_active"])

                properties = [
                    {"ActiveState": "inactive"},
                    {"ActiveState": "inactive"},
                    {"ActiveState": "active", "MainPID": "123"},
                ]
                stack.enter_context(patch.object(helper, "_systemd_properties", side_effect=properties))
                stack.enter_context(patch.object(helper, "_systemctl", return_value=type("Result", (), {"returncode": 0})()))
                stack.enter_context(patch.object(helper, "_require_core_graph_capabilities", return_value={"status": "supported"}))
                activated = helper._activate_multi_tunnel_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    **expected_generation,
                )
                self.assertTrue(activated["activated"])
                self.assertTrue(activated["service_active"])
                self.assertEqual(marker["multi_tunnel_deployments"][0]["state"], "active")

                stack.enter_context(patch.object(helper, "_systemd_properties", return_value={"ActiveState": "active", "MainPID": "123"}))
                stack.enter_context(patch.object(helper.socket, "create_connection", return_value=FakeConnection()))
                healthy = helper._probe_multi_tunnel_deployment_health(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    **expected_generation,
                )
                self.assertTrue(healthy["healthy"])
                self.assertEqual(healthy["checks"]["manager_core_service"], "active")

                state["graphs"][0]["nodes"].append({"type": "UdpListener", "settings": {}})
                with self.assertRaises(helper.HelperError) as unsupported_health:
                    helper._probe_multi_tunnel_deployment_health(
                        prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                        **expected_generation,
                    )
                self.assertEqual(unsupported_health.exception.code, "health_check_unsupported")
                state["graphs"][0]["nodes"].pop()

                properties_after_stop = iter([
                    {"ActiveState": "active", "MainPID": "123"},
                    {"ActiveState": "inactive"},
                ])
                stack.enter_context(patch.object(helper, "_systemd_properties", side_effect=lambda: next(properties_after_stop)))
                restore = stack.enter_context(patch.object(helper, "_restore_tunnel_generation"))
                rolled_back = helper._rollback_multi_tunnel_deployment(
                    prepared["candidate_id"], deployment_id, "client", prepared["prepare_token"],
                    **expected_generation,
                )
                self.assertTrue(rolled_back["rolled_back"])
                self.assertFalse(rolled_back["service_active"])
                restore.assert_called_once_with(marker, snapshot, snapshot_current=True)
                self.assertEqual(marker["multi_tunnel_deployments"][0]["state"], "rolled_back")
                self.assertTrue(active_config.exists())
                self.assertTrue(active_nodes.exists())




    def test_tunnel_generation_history_returns_only_sanitized_metadata_and_diffs(self) -> None:
        current_id = "00000000-0000-4000-8000-000000000001"
        snapshot_id = "00000000-0000-4000-8000-000000000002"
        old_payload = json.dumps({
            "name": "old-secret-config",
            "password": "do-not-export",
            "nodes": [{"type": "TcpListener", "settings": {} }],
        }).encode("utf-8")
        current_payload = json.dumps({
            "name": "current-secret-config",
            "private_key": "do-not-export-either",
            "nodes": [{"type": "TcpListener", "settings": {} }],
        }).encode("utf-8")
        pointer = {"snapshot_id": snapshot_id, "descriptor_sha256": "a" * 64}
        descriptor = {
            "schema_version": 1,
            "snapshot_id": snapshot_id,
            "install_id": "fixture-install",
            "mode": "single",
            "created_at": 100,
            "marker": {
                "config_id": current_id,
                "config_role": "client",
            },
            "files": [{
                "path": "nodes.json",
                "sha256": helper._sha256(old_payload),
            }],
        }
        marker = {
            "install_id": "fixture-install",
            "config_id": current_id,
            "config_role": "server",
            "nodes_sha256": helper._sha256(current_payload),
            "tunnel_generation_history": [pointer],
            "previous_tunnel_generation": pointer,
        }
        current_tunnels = [{
            "tunnel_id": current_id,
            "name": "Current staging tunnel",
            "role": "server",
            "node_count": 1,
            "status": "registered-legacy",
        }]

        with (
            patch.object(helper, "_private_regular_file", return_value=current_payload),
            patch.object(
                helper,
                "_read_tunnel_generation_snapshot",
                return_value=(descriptor, {"nodes.json": old_payload}),
            ),
        ):
            report = helper._tunnel_generation_history_summary(
                marker,
                current_mode="single",
                current_tunnels=current_tunnels,
                current_generation_id=current_id,
                current_created_at=200,
            )

        self.assertEqual(len(report), 2)
        self.assertTrue(report[0]["current"])
        self.assertEqual(report[0]["created_at"], 200)
        self.assertEqual(report[0]["diff_from_previous"]["changed_count"], 1)
        self.assertFalse(report[1]["current"])
        self.assertEqual(report[1]["tunnels"][0]["role"], "client")
        serialized = json.dumps(report, sort_keys=True)
        for forbidden in (
            "do-not-export",
            "old-secret-config",
            "current-secret-config",
            "private_key",
            "_content_fingerprint",
            "sha256",
            "nodes.json",
        ):
            self.assertNotIn(forbidden, serialized)

    def test_tunnel_generation_diff_detects_name_changes_without_config_changes(self) -> None:
        tunnel_id = "00000000-0000-4000-8000-000000000001"
        newer = {
            "tunnels": [{
                "tunnel_id": tunnel_id,
                "name": "Renamed tunnel",
                "role": "server",
                "node_count": 2,
                "_content_fingerprint": "a" * 64,
            }],
        }
        older = {
            "tunnels": [{
                "tunnel_id": tunnel_id,
                "name": "Original tunnel",
                "role": "server",
                "node_count": 2,
                "_content_fingerprint": "a" * 64,
            }],
        }

        diff = helper._tunnel_history_diff(newer, older)

        self.assertEqual(diff["changed_tunnel_ids"], [tunnel_id])
        self.assertEqual(diff["changed_count"], 1)

    def test_tunnel_generation_history_rejects_more_than_bounded_snapshots(self) -> None:
        pointers = [
            {
                "snapshot_id": f"00000000-0000-4000-8000-{index:012x}",
                "descriptor_sha256": "a" * 64,
            }
            for index in range(helper.MAX_TUNNEL_HISTORY_GENERATIONS + 1)
        ]
        marker = {
            "install_id": "fixture-install",
            "tunnel_generation_history": pointers,
            "previous_tunnel_generation": pointers[-1],
        }
        with self.assertRaises(helper.HelperError) as raised:
            helper._tunnel_generation_history_summary(
                marker,
                current_mode="empty",
                current_tunnels=[],
                current_generation_id=None,
                current_created_at=None,
            )
        self.assertEqual(raised.exception.code, "history_unavailable")


if __name__ == "__main__":
    unittest.main()
