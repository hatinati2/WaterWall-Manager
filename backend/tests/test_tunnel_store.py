from __future__ import annotations

import pytest

from waterwall_manager import tunnel_store
from waterwall_manager.tunnel_store import (
    TunnelDesignNotFound,
    TunnelStoreError,
    TunnelStoreFull,
    create_tunnel_design,
    delete_tunnel_design,
    get_tunnel_design,
    list_tunnel_designs,
    tunnel_design_sha256,
    update_tunnel_design,
)


def private_database(tmp_path):
    tmp_path.chmod(0o700)
    return tmp_path / "tunnels.sqlite3"


def design(secret: str = "private-shared-secret") -> dict:
    return {
        "format": "WWM-ADVANCED-GRAPH",
        "version": 1,
        "endpoints": {
            "client": {"id": "edge-client", "label": "Client edge"},
            "server": {"id": "edge-server", "label": "Server edge"},
        },
        "client_config": {
            "name": "client-design",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [
                {
                    "name": "client-entry",
                    "type": "TcpListener",
                    "settings": {"address": "127.0.0.1", "port": 1080},
                    "next": "client-exit",
                },
                {
                    "name": "client-exit",
                    "type": "EncryptionClient",
                    "settings": {"password": secret},
                },
            ],
        },
        "server_config": {
            "name": "server-design",
            "author": "waterwall-manager",
            "config-version": 1,
            "nodes": [
                {
                    "name": "server-entry",
                    "type": "TcpListener",
                    "settings": {"address": "0.0.0.0", "port": 9443},
                    "next": "server-exit",
                },
                {
                    "name": "server-exit",
                    "type": "EncryptionServer",
                    "settings": {"password": secret},
                },
            ],
        },
        "pairs": [{"client_node": "client-exit", "server_node": "server-exit"}],
    }


def test_create_and_list_multiple_independent_drafts_without_returning_secrets(tmp_path):
    database = private_database(tmp_path)

    first = create_tunnel_design(
        database,
        name="First tunnel",
        local_role="client",
        design=design("first-secret"),
        now_epoch=1000,
    )
    second = create_tunnel_design(
        database,
        name="Second tunnel",
        local_role="server",
        design=design("second-secret"),
        now_epoch=1001,
    )

    assert first["tunnel_id"] != second["tunnel_id"]
    assert first["status"] == second["status"] == "draft"
    assert first["client_node_count"] == 2
    assert first["server_node_count"] == 2
    listing = list_tunnel_designs(database)
    assert listing["total"] == 2
    assert [item["name"] for item in listing["items"]] == ["Second tunnel", "First tunnel"]
    assert listing["items"][0]["design_sha256"] == tunnel_design_sha256(design("second-secret"))
    assert listing["items"][1]["design_sha256"] == tunnel_design_sha256(design("first-secret"))
    assert all(
        isinstance(item.get("design_sha256"), str) and len(item["design_sha256"]) == 64
        and "design" not in item and "secret" not in str(item)
        for item in listing["items"]
    )
    assert (tmp_path / "tunnels.sqlite3").stat().st_mode & 0o777 == 0o600


def test_get_returns_the_exact_saved_graph_design_and_private_secret(tmp_path):
    database = private_database(tmp_path)
    saved = create_tunnel_design(
        database,
        name="Encrypted path",
        local_role="server",
        design=design(),
        now_epoch=2000,
    )

    loaded = get_tunnel_design(database, saved["tunnel_id"])

    assert loaded["design"] == design()
    assert loaded["local_role"] == "server"
    assert loaded["design"]["client_config"]["nodes"][1]["settings"]["password"] == "private-shared-secret"


def test_update_replaces_only_the_selected_draft(tmp_path):
    database = private_database(tmp_path)
    first = create_tunnel_design(
        database, name="Before", local_role="client", design=design(), now_epoch=3000
    )
    second = create_tunnel_design(
        database, name="Untouched", local_role="server", design=design("other"), now_epoch=3000
    )

    updated = update_tunnel_design(
        database,
        first["tunnel_id"],
        name="After",
        local_role="server",
        design=design("rotated-secret"),
        now_epoch=3001,
    )

    assert updated["name"] == "After"
    assert updated["local_role"] == "server"
    assert updated["created_at"] == 3000
    assert updated["updated_at"] == 3001
    assert updated["design"] == design("rotated-secret")
    assert get_tunnel_design(database, second["tunnel_id"])["name"] == "Untouched"


def test_delete_removes_only_the_selected_design(tmp_path):
    database = private_database(tmp_path)
    first = create_tunnel_design(
        database, name="Delete me", local_role="client", design=design()
    )
    second = create_tunnel_design(
        database, name="Keep me", local_role="server", design=design("other")
    )

    delete_tunnel_design(database, first["tunnel_id"])

    assert list_tunnel_designs(database)["total"] == 1
    assert get_tunnel_design(database, second["tunnel_id"])["name"] == "Keep me"
    with pytest.raises(TunnelDesignNotFound):
        get_tunnel_design(database, first["tunnel_id"])


def test_update_and_delete_return_not_found_for_unknown_tunnel(tmp_path):
    database = private_database(tmp_path)
    unknown_id = "00000000-0000-4000-8000-000000000001"
    with pytest.raises(TunnelDesignNotFound):
        update_tunnel_design(
            database, unknown_id, name="Missing", local_role="client", design=design()
        )
    with pytest.raises(TunnelDesignNotFound):
        delete_tunnel_design(database, unknown_id)


@pytest.mark.parametrize(
    ("name", "role", "value"),
    [
        ("", "client", design()),
        ("  padded ", "client", design()),
        ("x" * 81, "client", design()),
        ("Valid", "local", design()),
        ("Valid", "client", {**design(), "unexpected": True}),
        ("Valid", "client", {**design(), "version": True}),
        ("Valid", "client", {**design(), "endpoints": {"client": {"id": "same", "label": "A"}, "server": {"id": "same", "label": "B"}}}),
    ],
)
def test_create_rejects_invalid_name_role_or_design(tmp_path, name, role, value):
    database = private_database(tmp_path)
    with pytest.raises(TunnelStoreError):
        create_tunnel_design(database, name=name, local_role=role, design=value)


def test_design_rejects_duplicate_node_names_and_non_object_settings(tmp_path):
    database = private_database(tmp_path)
    invalid = design()
    invalid["client_config"]["nodes"][1]["name"] = "client-entry"

    with pytest.raises(TunnelStoreError, match="duplicate node names"):
        create_tunnel_design(database, name="Duplicate", local_role="client", design=invalid)

    invalid = design()
    invalid["server_config"]["nodes"][0]["settings"] = []
    with pytest.raises(TunnelStoreError, match="settings must be an object"):
        create_tunnel_design(database, name="Bad settings", local_role="client", design=invalid)


def test_store_limit_is_enforced_atomically(tmp_path, monkeypatch):
    database = private_database(tmp_path)
    monkeypatch.setattr(tunnel_store, "MAX_TUNNEL_DESIGNS", 1)
    create_tunnel_design(database, name="One", local_role="client", design=design())

    with pytest.raises(TunnelStoreFull):
        create_tunnel_design(database, name="Two", local_role="server", design=design("two"))


def test_store_rejects_symlink_database_and_non_private_directory(tmp_path):
    actual = private_database(tmp_path)
    create_tunnel_design(actual, name="Valid", local_role="client", design=design())

    link = tmp_path / "linked.sqlite3"
    link.symlink_to(actual)
    with pytest.raises(TunnelStoreError, match="symlinks"):
        list_tunnel_designs(link)

    public_dir = tmp_path / "public"
    public_dir.mkdir(mode=0o755)
    public_dir.chmod(0o755)
    with pytest.raises(TunnelStoreError, match="must be private"):
        list_tunnel_designs(public_dir / "tunnels.sqlite3")


def test_store_rejects_noncanonical_tunnel_ids(tmp_path):
    database = private_database(tmp_path)
    with pytest.raises(TunnelStoreError, match="canonical lowercase UUID"):
        get_tunnel_design(database, "{" + "00000000-0000-4000-8000-000000000001" + "}")


def test_store_enforces_total_utf8_library_quota(tmp_path, monkeypatch):
    import json

    database = private_database(tmp_path)
    sample = design("secret")
    encoded = json.dumps(sample, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))
    first_size = len(encoded.encode("utf-8"))
    monkeypatch.setattr(tunnel_store, "MAX_LIBRARY_BYTES", first_size + 8)

    create_tunnel_design(
        database, name="First", local_role="client", design=sample, now_epoch=5000
    )
    with pytest.raises(TunnelStoreFull, match="32 MiB storage limit"):
        create_tunnel_design(
            database, name="Second", local_role="server", design=design("another-secret"), now_epoch=5001
        )
    assert list_tunnel_designs(database)["total"] == 1



def test_tunnel_design_sha256_is_canonical_and_secret_sensitive():
    original = design("private-secret-one")
    reordered = {
        "pairs": original["pairs"],
        "server_config": {
            "nodes": [
                {key: value for key, value in reversed(list(node.items()))}
                for node in original["server_config"]["nodes"]
            ],
            "config-version": original["server_config"]["config-version"],
            "author": original["server_config"]["author"],
            "name": original["server_config"]["name"],
        },
        "client_config": {
            "nodes": [
                {key: value for key, value in reversed(list(node.items()))}
                for node in original["client_config"]["nodes"]
            ],
            "config-version": original["client_config"]["config-version"],
            "author": original["client_config"]["author"],
            "name": original["client_config"]["name"],
        },
        "endpoints": {
            "server": original["endpoints"]["server"],
            "client": original["endpoints"]["client"],
        },
        "version": original["version"],
        "format": original["format"],
    }

    assert tunnel_design_sha256(original) == tunnel_design_sha256(reordered)
    assert tunnel_design_sha256(original) != tunnel_design_sha256(design("private-secret-two"))
    assert len(tunnel_design_sha256(original)) == 64


def test_tunnel_design_sha256_rejects_invalid_designs():
    invalid = design()
    invalid["format"] = "unknown-format"

    with pytest.raises(TunnelStoreError):
        tunnel_design_sha256(invalid)



def endpoint_config(secret: str = "imported-private-key-sentinel") -> dict:
    return {
        "name": "imported-client",
        "author": "waterwall-manager",
        "config-version": 1,
        "nodes": [
            {
                "name": "local-listener",
                "type": "TcpListener",
                "settings": {"address": "127.0.0.1", "port": 1080},
                "next": "remote-connector",
            },
            {
                "name": "remote-connector",
                "type": "EncryptionClient",
                "settings": {"password": secret},
            },
        ],
    }


def test_imported_client_endpoint_is_saved_privately_and_listing_never_exposes_secrets(tmp_path):
    from waterwall_manager.tunnel_store import create_imported_endpoint_draft, get_endpoint_draft

    database = private_database(tmp_path)
    saved = create_imported_endpoint_draft(
        database,
        name="Imported Client",
        config=endpoint_config(),
        nonce="A" * 32,
        code_sha256="b" * 64,
        expires_at=1300,
        now_epoch=1000,
    )

    assert saved["local_role"] == "client"
    assert saved["status"] == "draft"
    assert saved["config"] == endpoint_config()
    assert saved["node_count"] == 2

    listing = list_tunnel_designs(database)
    assert listing["total"] == 0
    endpoint_listing = tunnel_store.list_endpoint_drafts(database)
    assert endpoint_listing["total"] == 1
    assert endpoint_listing["items"][0]["endpoint_id"] == saved["endpoint_id"]
    assert "config" not in endpoint_listing["items"][0]
    assert "imported-private-key-sentinel" not in str(endpoint_listing)
    assert (tmp_path / "tunnels.sqlite3").stat().st_mode & 0o777 == 0o600

    loaded = get_endpoint_draft(database, saved["endpoint_id"])
    assert loaded["config"] == endpoint_config()
    assert loaded["source_code_sha256"] == "b" * 64


def test_imported_endpoint_consumes_transfer_code_once_per_receiving_manager(tmp_path):
    from waterwall_manager.tunnel_store import (
        TemplateCodeAlreadyUsed,
        create_imported_endpoint_draft,
    )

    database = private_database(tmp_path)
    arguments = {
        "name": "One use",
        "config": endpoint_config(),
        "nonce": "C" * 32,
        "code_sha256": "d" * 64,
        "expires_at": 2000,
        "now_epoch": 1500,
    }
    create_imported_endpoint_draft(database, **arguments)

    with pytest.raises(TemplateCodeAlreadyUsed, match="already been imported"):
        create_imported_endpoint_draft(database, **arguments)

    assert tunnel_store.list_endpoint_drafts(database)["total"] == 1


def test_expired_endpoint_code_cannot_be_consumed_or_saved(tmp_path):
    from waterwall_manager.tunnel_store import create_imported_endpoint_draft

    database = private_database(tmp_path)
    with pytest.raises(TunnelStoreError, match="expired"):
        create_imported_endpoint_draft(
            database,
            name="Expired",
            config=endpoint_config(),
            nonce="E" * 32,
            code_sha256="f" * 64,
            expires_at=1000,
            now_epoch=1000,
        )
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 0


def test_delete_imported_endpoint_removes_only_selected_draft(tmp_path):
    from waterwall_manager.tunnel_store import (
        EndpointDraftNotFound,
        create_imported_endpoint_draft,
        delete_endpoint_draft,
        get_endpoint_draft,
    )

    database = private_database(tmp_path)
    first = create_imported_endpoint_draft(
        database, name="First", config=endpoint_config("first-secret"),
        nonce="1" * 32, code_sha256="1" * 64, expires_at=2000, now_epoch=1000,
    )
    second = create_imported_endpoint_draft(
        database, name="Second", config=endpoint_config("second-secret"),
        nonce="2" * 32, code_sha256="2" * 64, expires_at=2000, now_epoch=1000,
    )

    delete_endpoint_draft(database, first["endpoint_id"])

    with pytest.raises(EndpointDraftNotFound):
        get_endpoint_draft(database, first["endpoint_id"])
    assert get_endpoint_draft(database, second["endpoint_id"])["name"] == "Second"
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 1


def test_concurrent_imports_consume_template_code_exactly_once(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from waterwall_manager.tunnel_store import (
        TemplateCodeAlreadyUsed,
        create_imported_endpoint_draft,
    )

    database = private_database(tmp_path)
    # Initialize the private schema before starting the competing imports.
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 0
    arguments = {
        "name": "Concurrent one use",
        "config": endpoint_config(),
        "nonce": "F" * 32,
        "code_sha256": "e" * 64,
        "expires_at": 2000,
        "now_epoch": 1500,
    }
    start = Barrier(2)

    def import_code():
        start.wait(timeout=5)
        try:
            return create_imported_endpoint_draft(database, **arguments)
        except TemplateCodeAlreadyUsed:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: import_code(), range(2)))

    assert sum(result is not None for result in results) == 1
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 1


def test_failed_endpoint_draft_insert_does_not_consume_template_code(tmp_path):
    import sqlite3

    from waterwall_manager.tunnel_store import create_imported_endpoint_draft

    database = private_database(tmp_path)
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 0
    arguments = {
        "name": "Atomic retry",
        "config": endpoint_config(),
        "nonce": "G" * 32,
        "code_sha256": "a" * 64,
        "expires_at": 2000,
        "now_epoch": 1500,
    }

    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_endpoint_draft
            BEFORE INSERT ON tunnel_endpoint_drafts
            BEGIN
                SELECT RAISE(ABORT, 'forced draft insertion failure');
            END;
            """
        )

    with pytest.raises(tunnel_store.TunnelStoreUnavailable):
        create_imported_endpoint_draft(database, **arguments)

    assert tunnel_store.list_endpoint_drafts(database)["total"] == 0

    with sqlite3.connect(database) as connection:
        connection.execute("DROP TRIGGER reject_endpoint_draft")

    # The nonce insert and the endpoint draft insert share one transaction:
    # after the failed draft write, the same code must remain redeemable.
    saved = create_imported_endpoint_draft(database, **arguments)
    assert saved["local_role"] == "client"
    assert tunnel_store.list_endpoint_drafts(database)["total"] == 1

