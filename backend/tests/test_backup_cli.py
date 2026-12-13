import copy
import hashlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import tarfile
from pathlib import Path

import pytest

from waterwall_manager import backup_cli, service_discovery
from waterwall_manager.backup_cli import (
    BackupError,
    create_backup,
    restore_backup,
    verify_backup,
)


def private_dir(path):
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def build_sources(tmp_path):
    state = private_dir(tmp_path / "state")
    ca = private_dir(state / "manager-ca")
    (ca / "manager-ca.pem").write_bytes(b"private-manager-ca-material")
    os.chmod(ca / "manager-ca.pem", 0o600)

    identities = private_dir(state / "manager-server-identity")
    (identities / "server-cert.pem").write_bytes(b"manager-agent-certificate")
    os.chmod(identities / "server-cert.pem", 0o600)
    (identities / "server-key.pem").write_bytes(b"manager-agent-private-key")
    os.chmod(identities / "server-key.pem", 0o600)

    for name in ("agents.sqlite3", "security.sqlite3"):
        database = sqlite3.connect(state / name)
        database.execute("CREATE TABLE sample (value TEXT NOT NULL)")
        database.execute("INSERT INTO sample(value) VALUES (?)", (name,))
        database.commit()
        database.close()
        os.chmod(state / name, 0o600)

    env_dir = private_dir(tmp_path / "etc")
    env_file = env_dir / "manager.env"
    env_file.write_text(
        "WATERWALL_MANAGER_ADMIN_USERNAME=admin\n"
        "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH=scrypt-hash\n"
        "WATERWALL_MANAGER_SESSION_SECRET=session-secret\n"
        "WATERWALL_MANAGER_BASE_PATH=/random-secret-path\n"
        "WATERWALL_MANAGER_PORT=18765\n"
    )
    os.chmod(env_file, 0o640)

    output_dir = private_dir(tmp_path / "backups")
    return state, env_file, output_dir


def test_create_and_verify_manager_only_backup(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    output = output_dir / "manager-state.tar.gz"

    created = create_backup(state_dir=state, env_file=env_file, output=output)
    verified = verify_backup(output)

    assert created["status"] == "created"
    assert verified["status"] == "verified"
    assert created["archive_sha256"] == verified["archive_sha256"]
    assert created["contains_waterwall_configuration"] is False
    assert (output.stat().st_mode & 0o777) == 0o600
    assert output.stat().st_nlink == 1

    with tarfile.open(output, "r:gz") as archive:
        names = {member.name.rstrip("/") for member in archive.getmembers()}
        assert "manager.env" in names
        assert "state/agents.sqlite3" in names
        assert "state/security.sqlite3" in names
        assert "state/manager-ca/manager-ca.pem" in names
        assert "state/manager-server-identity/server-key.pem" in names
        assert not any(name.startswith("waterwall/") for name in names)


def test_create_rejects_an_unexpected_manager_environment_owner(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    with pytest.raises(BackupError, match="unsafe ownership"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "wrong-owner.tar.gz",
            env_owner_uid=os.geteuid() + 1,
        )


def test_sqlite_backup_contains_database_rows(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    output = output_dir / "sqlite.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=output)

    with tarfile.open(output, "r:gz") as archive:
        member = archive.getmember("state/agents.sqlite3")
        stream = archive.extractfile(member)
        assert stream is not None
        data = stream.read()

    snapshot = sqlite3.connect(":memory:")
    snapshot.deserialize(data)
    row = snapshot.execute("SELECT value FROM sample").fetchone()
    assert row == ("agents.sqlite3",)
    snapshot.close()


def test_create_refuses_existing_archive_without_overwriting(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    output = output_dir / "existing.tar.gz"
    output.write_bytes(b"do-not-overwrite")
    with pytest.raises(BackupError, match="never overwritten"):
        create_backup(state_dir=state, env_file=env_file, output=output)
    assert output.read_bytes() == b"do-not-overwrite"


def test_create_refuses_symlink_in_manager_state(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("outside")
    os.chmod(outside, 0o600)
    (state / "unexpected-link").symlink_to(outside)

    with pytest.raises(BackupError, match="symlink"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "symlink.tar.gz",
        )


def test_create_backs_up_only_known_user_home_skeleton_files_at_state_root(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    skeleton = {
        ".bash_logout": b"logout-default",
        ".bashrc": b"bashrc-default",
        ".cloud-locale-test.skip": b"locale-default",
        ".profile": b"profile-default",
    }
    for name, content in skeleton.items():
        path = state / name
        path.write_bytes(content)
        os.chmod(path, 0o644)

    output = output_dir / "home-skeleton.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=output)
    verified = verify_backup(output)

    assert verified["status"] == "verified"
    with tarfile.open(output, "r:gz") as archive:
        members = {member.name: member for member in archive.getmembers()}
        for name, content in skeleton.items():
            member = members[f"state/{name}"]
            assert member.isfile()
            assert member.mode == 0o644
            stream = archive.extractfile(member)
            assert stream is not None
            assert stream.read() == content



def test_create_and_verify_allows_only_public_manager_ca_certificate_mode_0644(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    public_cert = state / "manager-ca" / "ca-cert.pem"
    public_cert.write_bytes(b"public-manager-ca-certificate")
    os.chmod(public_cert, 0o644)

    output = output_dir / "public-ca-cert.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=output)
    verified = verify_backup(output)

    assert verified["status"] == "verified"
    with tarfile.open(output, "r:gz") as archive:
        member = archive.getmember("state/manager-ca/ca-cert.pem")
        assert member.mode == 0o644
        assert archive.extractfile(member).read() == b"public-manager-ca-certificate"


def test_create_still_rejects_other_nested_public_state_files(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    nested = state / "manager-ca"
    exposed = nested / "unexpected-public.pem"
    exposed.write_text("not-public-ca-cert")
    os.chmod(exposed, 0o644)

    with pytest.raises(BackupError, match="unsafe ownership or permissions"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "unexpected-public.tar.gz",
        )

def test_create_still_rejects_permissive_non_skeleton_state_files(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    exposed = state / "exposed.txt"
    exposed.write_text("not-private")
    os.chmod(exposed, 0o644)

    with pytest.raises(BackupError, match="unsafe ownership or permissions"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "permissive.tar.gz",
        )


def test_create_rejects_home_skeleton_names_outside_state_root(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    nested = private_dir(state / "nested")
    exposed = nested / ".bashrc"
    exposed.write_text("not-private")
    os.chmod(exposed, 0o644)

    with pytest.raises(BackupError, match="unsafe ownership or permissions"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "nested-skeleton.tar.gz",
        )


def test_create_refuses_output_inside_manager_state(tmp_path):
    state, env_file, _ = build_sources(tmp_path)
    with pytest.raises(BackupError, match="outside Manager state"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=state / "nested.tar.gz",
        )


def test_create_refuses_public_backup_directory(tmp_path):
    state, env_file, _ = build_sources(tmp_path)
    output_dir = tmp_path / "public"
    output_dir.mkdir(mode=0o755)
    os.chmod(output_dir, 0o755)
    with pytest.raises(BackupError, match="unsafe ownership or permissions"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "unsafe.tar.gz",
        )


def test_verify_rejects_public_mode_for_unlisted_state_path(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    skeleton = state / ".bashrc"
    skeleton.write_bytes(b"known default")
    os.chmod(skeleton, 0o644)
    original = output_dir / "allowed-skeleton.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    modified = output_dir / "unlisted-public-file.tar.gz"

    with tarfile.open(original, "r:gz") as source, tarfile.open(modified, "w:gz") as target:
        manifest_member = source.getmember("manifest.json")
        manifest_stream = source.extractfile(manifest_member)
        assert manifest_stream is not None
        manifest = json.loads(manifest_stream.read())
        record = next(item for item in manifest["entries"] if item["path"] == "state/.bashrc")
        record["path"] = "state/exposed.txt"
        manifest_data = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        manifest_info = tarfile.TarInfo("manifest.json")
        manifest_info.mode = 0o600
        manifest_info.size = len(manifest_data)
        target.addfile(manifest_info, io.BytesIO(manifest_data))
        for member in source.getmembers()[1:]:
            stream = source.extractfile(member) if member.isreg() else None
            target.addfile(member, stream)
    os.chmod(modified, 0o600)

    with pytest.raises(BackupError, match="archived Manager state file has unsafe permissions"):
        verify_backup(modified)


def test_verify_rejects_modified_archive_content(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    original = output_dir / "original.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    modified = output_dir / "modified.tar.gz"

    with tarfile.open(original, "r:gz") as source, tarfile.open(modified, "w:gz") as target:
        for member in source.getmembers():
            if member.name == "manager.env":
                data = b"X" * member.size
                altered = tarfile.TarInfo(member.name)
                altered.mode = member.mode
                altered.size = len(data)
                target.addfile(altered, io.BytesIO(data))
            else:
                stream = source.extractfile(member) if member.isreg() else None
                target.addfile(member, stream)
    os.chmod(modified, 0o600)

    with pytest.raises(BackupError, match="manifest digest"):
        verify_backup(modified)


def test_verify_rejects_path_traversal_archive(tmp_path):
    output = tmp_path / "traversal.tar.gz"
    manifest = {
        "format": "waterwall-manager-state-backup",
        "version": 1,
        "created_at": "2026-12-03T00:00:00+00:00",
        "state_owner_uid": os.geteuid(),
        "entries": [
            {
                "path": "manager.env",
                "type": "file",
                "mode": 0o600,
                "size": 1,
                "sha256": hashlib.sha256(b"x").hexdigest(),
            },
            {"path": "state", "type": "directory", "mode": 0o700, "size": 0},
        ],
    }
    with tarfile.open(output, "w:gz") as archive:
        raw = (json.dumps(manifest) + "\n").encode()
        info = tarfile.TarInfo("manifest.json")
        info.mode = 0o600
        info.size = len(raw)
        archive.addfile(info, io.BytesIO(raw))
        bad = tarfile.TarInfo("../outside")
        bad.mode = 0o600
        bad.size = 1
        archive.addfile(bad, io.BytesIO(b"x"))
    os.chmod(output, 0o600)

    with pytest.raises(BackupError, match="unsafe path"):
        verify_backup(output)


def test_create_refuses_manager_environment_file_with_unsafe_mode(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    os.chmod(env_file, 0o644)
    with pytest.raises(BackupError, match="unsafe ownership or permissions"):
        create_backup(
            state_dir=state,
            env_file=env_file,
            output=output_dir / "unsafe-env.tar.gz",
        )


def test_restore_replaces_manager_state_and_environment_only(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    archive = output_dir / "restore-source.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=archive)

    ca_file = state / "manager-ca" / "manager-ca.pem"
    ca_file.write_bytes(b"locally-changed-key")
    os.chmod(ca_file, 0o600)
    env_file.write_text("WATERWALL_MANAGER_PORT=19999\n")
    os.chmod(env_file, 0o600)
    database = sqlite3.connect(state / "agents.sqlite3")
    database.execute("DELETE FROM sample")
    database.commit()
    database.close()

    result = restore_backup(
        archive=archive,
        state_dir=state,
        env_file=env_file,
        manager_stopped_confirmed=True,
    )

    assert result["status"] == "restored"
    assert result["contains_waterwall_configuration"] is False
    assert ca_file.read_bytes() == b"private-manager-ca-material"
    assert "WATERWALL_MANAGER_PORT=18765" in env_file.read_text()
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o640
    restored_db = sqlite3.connect(state / "agents.sqlite3")
    assert restored_db.execute("SELECT value FROM sample").fetchone() == ("agents.sqlite3",)
    restored_db.close()


def test_restore_requires_explicit_stopped_service_confirmation(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    archive = output_dir / "restore-confirmation.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=archive)

    with pytest.raises(BackupError, match="Stop waterwall-manager.service first"):
        restore_backup(
            archive=archive,
            state_dir=state,
            env_file=env_file,
        )


def test_restore_rolls_back_both_targets_if_second_swap_fails(tmp_path, monkeypatch):
    state, env_file, output_dir = build_sources(tmp_path)
    archive = output_dir / "restore-rollback.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=archive)
    original_env = env_file.read_bytes()
    marker = state / "pre-restore-marker.txt"
    marker.write_text("keep-old-state")
    os.chmod(marker, 0o600)

    real_rename = os.rename

    def fail_new_environment_swap(source, destination):
        if (
            os.fspath(source).startswith(os.fspath(env_file.parent / ".manager.env.restore-"))
            and Path(destination) == env_file
        ):
            raise OSError("simulated second-target rename failure")
        return real_rename(source, destination)

    monkeypatch.setattr(backup_cli.os, "rename", fail_new_environment_swap)

    with pytest.raises(BackupError, match="previous Manager state was restored"):
        restore_backup(
            archive=archive,
            state_dir=state,
            env_file=env_file,
            manager_stopped_confirmed=True,
        )

    assert marker.read_text() == "keep-old-state"
    assert env_file.read_bytes() == original_env
    assert not list(state.parent.glob(".state.rollback-*"))
    assert not list(state.parent.glob(".state.restore-*"))


def test_restore_rejects_non_private_or_non_root_owned_archive(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    archive = output_dir / "restore-private.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=archive)
    os.chmod(archive, 0o644)

    with pytest.raises(BackupError, match="unsafe ownership, permissions or size"):
        restore_backup(
            archive=archive,
            state_dir=state,
            env_file=env_file,
            manager_stopped_confirmed=True,
        )

def test_restore_cli_requires_exact_inactive_systemd_state(monkeypatch):
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda systemctl, args: subprocess.CompletedProcess(
            [str(systemctl), *args], 0, stdout="inactive\n", stderr=""
        ),
    )
    backup_cli._require_manager_service_inactive()


@pytest.mark.parametrize("active_state", ["active", "activating", "deactivating", "failed", ""])
def test_restore_cli_refuses_any_manager_state_other_than_inactive(monkeypatch, active_state):
    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda systemctl, args: subprocess.CompletedProcess(
            [str(systemctl), *args], 0, stdout=f"{active_state}\n", stderr=""
        ),
    )
    with pytest.raises(BackupError, match="must be fully inactive"):
        backup_cli._require_manager_service_inactive()


def test_restore_cli_fails_closed_when_systemctl_cannot_confirm_state(monkeypatch):
    monkeypatch.setattr(service_discovery, "_find_systemctl", lambda: None)
    with pytest.raises(BackupError, match="trusted systemctl"):
        backup_cli._require_manager_service_inactive()

    monkeypatch.setattr(
        service_discovery,
        "_find_systemctl",
        lambda: Path("/usr/bin/systemctl"),
    )
    monkeypatch.setattr(
        service_discovery,
        "_run_systemctl",
        lambda systemctl, args: subprocess.CompletedProcess(
            [str(systemctl), *args], 1, stdout="", stderr=""
        ),
    )
    with pytest.raises(BackupError, match="could not confirm"):
        backup_cli._require_manager_service_inactive()


def test_pre_restore_snapshot_is_created_and_fully_verified(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    output = output_dir / "pre-restore.tar.gz"

    verified = backup_cli._create_verified_pre_restore_backup(
        state_dir=state,
        env_file=env_file,
        output=output,
    )

    assert verified["status"] == "verified"
    assert verified["archive_sha256"] == verify_backup(output)["archive_sha256"]
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert output.stat().st_nlink == 1


def test_restore_cli_requires_pre_restore_backup_argument():
    with pytest.raises(SystemExit):
        backup_cli.build_parser().parse_args(
            [
                "restore",
                "/root/restore/selected.tar.gz",
                "--confirm-manager-stopped",
            ]
        )


def test_restore_cli_orders_state_check_snapshot_and_restore(monkeypatch, capsys):
    events = []
    monkeypatch.setattr(backup_cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        backup_cli,
        "_require_manager_service_inactive",
        lambda: events.append("service-inactive"),
    )
    monkeypatch.setattr(
        backup_cli,
        "_validate_cli_restore_archive",
        lambda archive: events.append("selected-archive-verified")
        or {"archive_sha256": "a" * 64},
    )
    monkeypatch.setattr(
        backup_cli,
        "_create_verified_pre_restore_backup",
        lambda **kwargs: events.append("pre-restore-snapshot-verified")
        or {"archive_sha256": "b" * 64},
    )
    monkeypatch.setattr(
        backup_cli,
        "restore_backup",
        lambda **kwargs: events.append("restore") or {"status": "restored"},
    )

    result = backup_cli.main(
        [
            "restore",
            "/root/restore/selected.tar.gz",
            "--confirm-manager-stopped",
            "--pre-restore-backup",
            "/root/restore/pre-restore.tar.gz",
        ]
    )

    assert result == 0
    assert events == [
        "service-inactive",
        "selected-archive-verified",
        "pre-restore-snapshot-verified",
        "service-inactive",
        "restore",
    ]
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "restored"
    assert payload["pre_restore_backup"] == "/root/restore/pre-restore.tar.gz"
    assert payload["pre_restore_backup_sha256"] == "b" * 64
    assert payload["selected_archive_sha256"] == "a" * 64

def test_restore_cli_rechecks_service_state_after_staging_before_swapping(
    tmp_path, monkeypatch
):
    state, env_file, output_dir = build_sources(tmp_path)
    archive = output_dir / "service-race.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=archive)

    marker = state / "pre-restore-marker.txt"
    marker.write_text("keep-current-state")
    os.chmod(marker, 0o600)
    env_file.write_text("WATERWALL_MANAGER_PORT=19999\n")
    os.chmod(env_file, 0o600)
    current_env = env_file.read_bytes()

    def service_became_active():
        raise BackupError("waterwall-manager.service must be fully inactive")

    monkeypatch.setattr(backup_cli, "_require_manager_service_inactive", service_became_active)

    with pytest.raises(BackupError, match="must be fully inactive"):
        restore_backup(
            archive=archive,
            state_dir=state,
            env_file=env_file,
            manager_stopped_confirmed=True,
            require_service_inactive=True,
        )

    assert marker.read_text() == "keep-current-state"
    assert env_file.read_bytes() == current_env
    assert not list(state.parent.glob(".state.restore-*"))
    assert not list(state.parent.glob(".manager.env.restore-*"))

def test_restore_cli_never_starts_restore_when_pre_restore_snapshot_fails(
    monkeypatch, capsys
):
    events = []
    monkeypatch.setattr(backup_cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        backup_cli,
        "_require_manager_service_inactive",
        lambda: events.append("service-inactive"),
    )
    monkeypatch.setattr(
        backup_cli,
        "_validate_cli_restore_archive",
        lambda archive: events.append("selected-archive-verified")
        or {"archive_sha256": "a" * 64},
    )

    def fail_snapshot(**kwargs):
        events.append("snapshot-failed")
        raise BackupError("pre-restore safety snapshot could not be verified")

    def unexpected_restore(**kwargs):
        events.append("restore")
        raise AssertionError("restore must not run when the safety snapshot fails")

    monkeypatch.setattr(backup_cli, "_create_verified_pre_restore_backup", fail_snapshot)
    monkeypatch.setattr(backup_cli, "restore_backup", unexpected_restore)

    result = backup_cli.main(
        [
            "restore",
            "/root/restore/selected.tar.gz",
            "--confirm-manager-stopped",
            "--pre-restore-backup",
            "/root/restore/pre-restore.tar.gz",
        ]
    )

    assert result == 2
    assert events == [
        "service-inactive",
        "selected-archive-verified",
        "snapshot-failed",
    ]
    assert "pre-restore safety snapshot could not be verified" in capsys.readouterr().err



def test_restore_lock_refuses_a_second_active_restore_and_releases_cleanly(tmp_path):
    parent = private_dir(tmp_path / "restore-parent")
    lock_path = parent / ".waterwall-manager-restore.lock"

    with backup_cli._restore_lock(parent, owner_uid=os.geteuid()):
        info = lock_path.stat(follow_symlinks=False)
        assert stat.S_ISREG(info.st_mode)
        assert info.st_uid == os.geteuid()
        assert info.st_nlink == 1
        assert stat.S_IMODE(info.st_mode) == 0o600

        with (
            pytest.raises(BackupError, match="Another Manager restore operation is already running"),
            backup_cli._restore_lock(parent, owner_uid=os.geteuid()),
        ):
            raise AssertionError("A second restore lock must not be granted")

    # The lock file is deliberately persistent, but its advisory lock is released.
    with backup_cli._restore_lock(parent, owner_uid=os.geteuid()):
        assert lock_path.is_file()


def test_restore_lock_rejects_a_permissive_preexisting_lock_file(tmp_path):
    parent = private_dir(tmp_path / "restore-parent")
    lock_path = parent / ".waterwall-manager-restore.lock"
    lock_path.write_bytes(b"existing lock")
    os.chmod(lock_path, 0o644)

    with (
        pytest.raises(BackupError, match="unsafe metadata"),
        backup_cli._restore_lock(parent, owner_uid=os.geteuid()),
    ):
        raise AssertionError("A permissive lock must never be accepted")

    assert lock_path.read_bytes() == b"existing lock"
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o644


def test_restore_lock_rejects_a_hardlinked_lock_file(tmp_path):
    parent = private_dir(tmp_path / "restore-parent")
    lock_path = parent / ".waterwall-manager-restore.lock"
    linked_path = parent / "second-name"
    lock_path.write_bytes(b"single-owner lock")
    os.chmod(lock_path, 0o600)
    os.link(lock_path, linked_path)

    with (
        pytest.raises(BackupError, match="unsafe metadata"),
        backup_cli._restore_lock(parent, owner_uid=os.geteuid()),
    ):
        raise AssertionError("A hardlinked lock must never be accepted")

    assert lock_path.stat().st_nlink == 2
    assert lock_path.read_bytes() == b"single-owner lock"


def test_restore_lock_rejects_a_symlink_without_touching_its_target(tmp_path):
    parent = private_dir(tmp_path / "restore-parent")
    target = parent / "unrelated-target"
    target.write_bytes(b"must remain unchanged")
    os.chmod(target, 0o600)
    lock_path = parent / ".waterwall-manager-restore.lock"
    lock_path.symlink_to(target)

    with (
        pytest.raises(BackupError, match="restore lock is unavailable"),
        backup_cli._restore_lock(parent, owner_uid=os.geteuid()),
    ):
        raise AssertionError("A symlink lock must never be followed")

    assert target.read_bytes() == b"must remain unchanged"
    assert lock_path.is_symlink()



def _rewrite_backup_archive(
    source_path: Path,
    destination_path: Path,
    *,
    duplicate_member: str | None = None,
    replace_member: str | None = None,
    replacement_type: bytes | None = None,
    replacement_link: str = "",
) -> None:
    with (
        tarfile.open(source_path, "r:gz") as source,
        tarfile.open(destination_path, "w:gz") as destination,
    ):
        for member in source.getmembers():
                if member.name == replace_member:
                    replacement = tarfile.TarInfo(member.name)
                    replacement.type = replacement_type or tarfile.SYMTYPE
                    replacement.mode = member.mode
                    replacement.linkname = replacement_link
                    destination.addfile(replacement)
                    continue

                stream = source.extractfile(member) if member.isreg() else None
                data = stream.read() if stream is not None else None
                destination.addfile(
                    copy.copy(member),
                    io.BytesIO(data) if data is not None else None,
                )
                if member.name == duplicate_member:
                    destination.addfile(
                        copy.copy(member),
                        io.BytesIO(data) if data is not None else None,
                    )
    os.chmod(destination_path, 0o600)


@pytest.mark.parametrize("link_type", ["symlink", "hardlink"])
def test_verify_rejects_symlink_or_hardlinked_archive_path(tmp_path, link_type):
    state, env_file, output_dir = build_sources(tmp_path)
    original = output_dir / "original.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    linked_archive = output_dir / f"{link_type}-archive.tar.gz"

    if link_type == "symlink":
        linked_archive.symlink_to(original)
    else:
        os.link(original, linked_archive)

    with pytest.raises(BackupError, match="symlink|unsafe permissions or size"):
        verify_backup(linked_archive)


def test_verify_rejects_duplicate_archive_members(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    original = output_dir / "original.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    duplicate = output_dir / "duplicate-member.tar.gz"
    _rewrite_backup_archive(
        original,
        duplicate,
        duplicate_member="manager.env",
    )

    with pytest.raises(BackupError, match="duplicate or undeclared entry"):
        verify_backup(duplicate)


@pytest.mark.parametrize(
    ("member_type", "linkname"),
    [
        (tarfile.SYMTYPE, "/etc/passwd"),
        (tarfile.LNKTYPE, "manager.env"),
    ],
)
def test_verify_rejects_non_regular_archive_members(tmp_path, member_type, linkname):
    state, env_file, output_dir = build_sources(tmp_path)
    original = output_dir / "original.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    modified = output_dir / "non-regular-member.tar.gz"
    _rewrite_backup_archive(
        original,
        modified,
        replace_member="state/agents.sqlite3",
        replacement_type=member_type,
        replacement_link=linkname,
    )

    with pytest.raises(BackupError, match="invalid type or size"):
        verify_backup(modified)
