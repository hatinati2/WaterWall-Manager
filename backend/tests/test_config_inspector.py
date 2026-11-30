from __future__ import annotations

import json
from pathlib import Path

from waterwall_manager.config_inspector import (
    _ConfigReadError,
    _read_regular_file_nofollow,
    _safe_host,
    _safe_settings,
    inspect_service_config,
)
from waterwall_manager.graph_validator import validate_config_graph


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def service(core: Path, working: Path | None = None) -> dict:
    return {
        "unit": "waterwall.service",
        "config_path": str(core),
        "working_directory": str(working) if working else None,
    }


def test_inspector_reads_core_and_node_files_and_returns_only_safe_fields(tmp_path) -> None:
    working = tmp_path / "work"
    config_dir = tmp_path / "etc" / "waterwall"
    core = config_dir / "core.json"
    node_file = working / "nodes.json"

    write_json(
        core,
        {
            "configs": ["nodes.json"],
            "log": {"path": "/tmp/logs", "core": {"file": "core.log"}},
            "private-token": "must-never-leave",
        },
    )
    write_json(
        node_file,
        {
            "name": "this-node-name-is-not-returned",
            "nodes": [
                {
                    "name": "listener-secret-label",
                    "type": "TcpListener",
                    "settings": {
                        "address": "0.0.0.0",
                        "port": 8443,
                        "password": "dont-return-this",
                        "secret": "also-private",
                        "uuid": "private-uuid",
                    },
                    "next": "connector-secret-label",
                },
                {
                    "name": "connector-secret-label",
                    "type": "TcpConnector",
                    "settings": {
                        "address": "https://alice:super-secret@edge.example:443",
                        "port": 443,
                        "network": "tcp",
                        "token": "private-token",
                        "private-key": "private-key-value",
                    },
                },
            ],
        },
    )

    result = inspect_service_config(service(core, working))
    serialized = json.dumps(result)

    assert result["status"] == "inspected"
    assert result["summary"]["files_referenced"] == 1
    assert result["summary"]["files_read"] == 1
    assert result["summary"]["nodes"] == 2
    assert result["summary"]["listeners"] == 1
    assert result["summary"]["connectors"] == 1
    graph = result["files"][0]["graph_validation"]
    assert graph["checked"] is True
    assert graph["complete"] is True
    direct_graph = validate_config_graph(json.loads(node_file.read_text(encoding="utf-8")))
    assert graph["valid"] is True, direct_graph["errors"]
    assert result["summary"]["graphs_valid"] == 1
    assert result["files"][0]["nodes"][0]["type"] == "TcpListener"
    assert result["files"][0]["nodes"][0]["settings"]["ports"] == [
        {"field": "port", "port": 8443}
    ]
    assert result["files"][0]["nodes"][1]["settings"]["addresses"] == [
        {"field": "address", "host": "edge.example"}
    ]
    for secret in (
        "must-never-leave",
        "dont-return-this",
        "also-private",
        "private-uuid",
        "alice",
        "super-secret",
        "private-token",
        "private-key-value",
        "this-node-name-is-not-returned",
        "listener-secret-label",
        "connector-secret-label",
        "connector-secret-label",
    ):
        assert secret not in serialized


def test_config_reference_outside_allowed_directories_is_rejected(tmp_path) -> None:
    working = tmp_path / "work"
    config_dir = tmp_path / "etc"
    core = config_dir / "core.json"
    outside = tmp_path / "secrets.json"
    write_json(core, {"configs": [str(outside)]})
    write_json(outside, {"nodes": [{"type": "TcpListener", "settings": {"port": 80}}]})

    result = inspect_service_config(service(core, working))

    assert result["status"] == "unavailable"
    assert result["files"][0]["status"] == "outside_allowed_root"
    assert result["summary"]["nodes"] == 0


def test_parent_directory_symlink_is_not_followed(tmp_path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    target = real / "core.json"
    write_json(target, {"configs": []})
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)

    try:
        _read_regular_file_nofollow(str(link / "core.json"), 1024)
    except _ConfigReadError as exc:
        assert getattr(exc, "status", None) == "unreadable_or_unsafe"
    else:
        raise AssertionError("A parent directory symlink must not be followed")


def test_final_file_symlink_is_not_followed(tmp_path) -> None:
    target = tmp_path / "target.json"
    link = tmp_path / "link.json"
    write_json(target, {"configs": []})
    link.symlink_to(target)

    try:
        _read_regular_file_nofollow(str(link), 1024)
    except _ConfigReadError as exc:
        assert getattr(exc, "status", None) == "unreadable_or_unsafe"
    else:
        raise AssertionError("A final-component symlink must not be followed")


def test_file_size_limit_is_enforced(tmp_path) -> None:
    path = tmp_path / "large.json"
    path.write_text('{"value":"' + ("x" * 100) + '"}', encoding="utf-8")

    try:
        _read_regular_file_nofollow(str(path), 32)
    except _ConfigReadError as exc:
        assert getattr(exc, "status", None) == "file_too_large"
    else:
        raise AssertionError("Oversized file must be rejected")


def test_inspector_reports_bad_core_json_without_leaking_error_details(tmp_path) -> None:
    core = tmp_path / "core.json"
    core.write_text('{"password":"never-return-this"', encoding="utf-8")

    result = inspect_service_config(service(core, tmp_path))
    serialized = json.dumps(result)

    assert result["status"] == "invalid_json"
    assert "never-return-this" not in serialized


def test_inspector_reports_missing_configs_array(tmp_path) -> None:
    core = tmp_path / "core.json"
    write_json(core, {"log": {"path": "/tmp"}})

    result = inspect_service_config(service(core, tmp_path))

    assert result["status"] == "invalid_core_config"
    assert result["files"] == []


def test_config_file_count_is_bounded(tmp_path) -> None:
    working = tmp_path / "work"
    core = tmp_path / "core.json"
    references = [f"node-{index}.json" for index in range(20)]
    write_json(core, {"configs": references})
    for reference in references:
        write_json(working / reference, {"nodes": []})

    result = inspect_service_config(service(core, working))

    assert result["status"] == "partial"
    assert result["summary"]["files_referenced"] == 20
    assert len(result["files"]) == 16
    assert result["complete"] is False


def test_safe_host_strips_credentials_and_rejects_non_host_values() -> None:
    assert _safe_host("https://user:password@example.org:443/path") == "example.org"
    assert _safe_host("user:password@example.org:443") == "example.org"
    assert _safe_host("2001:db8::1") == "2001:db8::1"
    assert _safe_host("[2001:db8::1]:443") == "2001:db8::1"
    assert _safe_host("not a host with spaces") is None
    assert _safe_host("secret=value") is None


def test_safe_settings_is_allowlist_only() -> None:
    safe = _safe_settings(
        {
            "address": "https://u:p@host.example:443",
            "port": 443,
            "password": "do-not-export",
            "private-key": "also-private",
            "uuid": "private-uuid",
            "network": "tcp",
            "enable-udp": True,
            "unknown-field": "unknown-value",
        }
    )

    assert safe == {
        "addresses": [{"field": "address", "host": "host.example"}],
        "ports": [{"field": "port", "port": 443}],
        "protocols": {"network": "tcp"},
        "flags": {"enable-udp": True},
    }
    assert "do-not-export" not in json.dumps(safe)



def test_non_json_config_targets_are_rejected_before_reading(tmp_path) -> None:
    core = tmp_path / "core.txt"
    core.write_text('{"configs":[]}', encoding="utf-8")

    result = inspect_service_config(service(core, tmp_path))

    assert result["status"] == "unsupported_config_type"
    assert result["files"] == []


def test_non_json_node_references_are_rejected(tmp_path) -> None:
    core = tmp_path / "core.json"
    write_json(core, {"configs": ["nodes.txt"]})
    write_json(tmp_path / "nodes.txt", {"nodes": [{"type": "TcpListener"}]})

    result = inspect_service_config(service(core, tmp_path))

    assert result["status"] == "unavailable"
    assert result["files"][0]["status"] == "unsupported_file_type"
    assert result["summary"]["nodes"] == 0


def test_invalid_graph_returns_only_validation_counts_not_node_labels(tmp_path) -> None:
    core = tmp_path / "core.json"
    write_json(core, {"configs": ["nodes.json"]})
    write_json(
        tmp_path / "nodes.json",
        {
            "name": "sensitive-config-name",
            "nodes": [
                {
                    "name": "private-listener-label",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 8443},
                    "next": "missing-private-node",
                },
                {
                    "name": "private-connector-label",
                    "type": "TcpConnector",
                    "settings": {"address": "edge.example", "port": 443},
                },
            ],
        },
    )

    result = inspect_service_config(service(core, tmp_path))
    serialized = json.dumps(result)
    graph = result["files"][0]["graph_validation"]

    assert result["status"] == "inspected"
    assert graph["checked"] is True
    assert graph["complete"] is True
    assert graph["valid"] is False
    assert graph["errors"] >= 1
    assert result["summary"]["graphs_invalid"] == 1
    for private_value in (
        "sensitive-config-name",
        "private-listener-label",
        "private-connector-label",
        "missing-private-node",
    ):
        assert private_value not in serialized


def test_safe_settings_retains_only_valid_listener_port_lists_and_ranges() -> None:
    safe = _safe_settings(
        {
            "ports": [53, 443, 70000, True, "8443"],
            "port-range": [8000, 8010],
            "password": "do-not-export",
        }
    )

    assert safe == {
        "ports": [
            {"field": "ports", "ports": [53, 443]},
            {"field": "port-range", "range": [8000, 8010]},
        ]
    }
