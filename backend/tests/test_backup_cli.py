import hashlib
import io
import json
import os
import sqlite3
import tarfile

import pytest

from waterwall_manager.backup_cli import BackupError, create_backup, verify_backup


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


def test_create_refuses_permissive_state_file(tmp_path):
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


def test_verify_rejects_modified_archive_content(tmp_path):
    state, env_file, output_dir = build_sources(tmp_path)
    original = output_dir / "original.tar.gz"
    create_backup(state_dir=state, env_file=env_file, output=original)
    modified = output_dir / "modified.tar.gz"

    with tarfile.open(original, "r:gz") as source, tarfile.open(modified, "w:gz") as target:
        for member in source.getmembers():
            if member.name == "manager.env":
                data = b"tampered-manager-environment"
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
