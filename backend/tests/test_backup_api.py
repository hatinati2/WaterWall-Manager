import base64
import os
import stat
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from waterwall_manager.main import app


PANEL_PATH = "/abcdefghijklmnopqrstuvwxyz123456"
PASSWORD = "a-very-long-manager-backup-test-password"


@pytest.fixture
def backup_client(monkeypatch, tmp_path):
    monkeypatch.setattr(app.state, "_test_auth_bypass", False, raising=False)
    monkeypatch.setenv("WATERWALL_MANAGER_ALLOWED_HOSTS", "testserver")
    monkeypatch.delenv("WATERWALL_MANAGER_PORT", raising=False)
    monkeypatch.setenv("WATERWALL_MANAGER_BASE_PATH", PANEL_PATH)
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_USERNAME", "admin_user")
    from waterwall_manager.auth import hash_password

    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", hash_password(PASSWORD))
    monkeypatch.setenv(
        "WATERWALL_MANAGER_SESSION_SECRET",
        base64.urlsafe_b64encode(b"b" * 48).decode("ascii"),
    )

    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o700)
    os.chmod(state_dir, 0o700)
    state_file = state_dir / "agent-test-key.pem"
    state_file.write_text("test-only-private-agent-key\n", encoding="utf-8")
    os.chmod(state_file, 0o600)

    settings_dir = tmp_path / "etc"
    settings_dir.mkdir(mode=0o700)
    os.chmod(settings_dir, 0o700)
    env_file = settings_dir / "manager.env"
    env_file.write_text(
        "WATERWALL_MANAGER_ADMIN_USERNAME=admin_user\n"
        "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH=test-hash-only\n"
        "WATERWALL_MANAGER_SESSION_SECRET=test-session-secret\n"
        "WATERWALL_MANAGER_BASE_PATH=/secret-test-panel-path\n",
        encoding="utf-8",
    )
    os.chmod(env_file, 0o600)

    backup_dir = tmp_path / "backups"
    backup_dir.mkdir(mode=0o700)
    os.chmod(backup_dir, 0o700)

    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(state_dir))
    monkeypatch.setenv("WATERWALL_MANAGER_ENV_FILE", str(env_file))
    monkeypatch.setenv("WATERWALL_MANAGER_BACKUP_DIR", str(backup_dir))
    monkeypatch.setenv("WATERWALL_MANAGER_BACKUP_ENV_OWNER_UID", str(os.geteuid()))

    client = TestClient(app, follow_redirects=False)
    client.cookies.clear()
    yield client, backup_dir
    client.cookies.clear()


def sign_in(client: TestClient) -> str:
    response = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": PASSWORD},
    )
    assert response.status_code == 200
    return response.json()["csrf_token"]


def test_backup_api_requires_admin_session_and_csrf(backup_client):
    client, _ = backup_client
    assert client.get(f"{PANEL_PATH}/api/backups").status_code == 401
    assert client.post(f"{PANEL_PATH}/api/backups").status_code == 401

    csrf = sign_in(client)
    assert client.get(f"{PANEL_PATH}/api/backups").json()["items"] == []
    assert client.post(f"{PANEL_PATH}/api/backups").status_code == 403
    assert client.post(
        f"{PANEL_PATH}/api/backups",
        headers={"x-csrf-token": csrf},
    ).status_code == 201


def test_backup_api_creates_private_archive_and_verifies_it(backup_client):
    client, backup_dir = backup_client
    csrf = sign_in(client)

    response = client.post(
        f"{PANEL_PATH}/api/backups",
        headers={"x-csrf-token": csrf},
    )
    assert response.status_code == 201
    created = response.json()
    backup_id = created["id"]

    assert created["status"] == "created"
    assert created["contains_waterwall_configuration"] is False
    assert created["size_bytes"] > 0
    assert len(created["archive_sha256"]) == 64
    assert created["entry_count"] >= 2
    assert "archive" not in created
    assert "path" not in created

    archive = backup_dir / backup_id
    assert archive.is_file()
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert archive.stat().st_uid == os.geteuid()

    listing = client.get(f"{PANEL_PATH}/api/backups")
    assert listing.status_code == 200
    assert listing.json()["total"] == 1
    item = listing.json()["items"][0]
    assert item["id"] == backup_id
    assert item["status"] == "not_verified"
    assert str(backup_dir) not in listing.text
    assert "test-session-secret" not in listing.text

    verified = client.post(
        f"{PANEL_PATH}/api/backups/{backup_id}/verify",
        headers={"x-csrf-token": csrf},
    )
    assert verified.status_code == 200
    result = verified.json()
    assert result["status"] == "verified"
    assert result["archive_sha256"] == created["archive_sha256"]
    assert result["contains_waterwall_configuration"] is False
    assert "archive" not in result
    assert str(backup_dir) not in verified.text


def test_backup_api_rejects_unknown_traversal_and_corrupt_archive(backup_client):
    client, backup_dir = backup_client
    csrf = sign_in(client)

    missing = client.post(
        f"{PANEL_PATH}/api/backups/missing.tar.gz/verify",
        headers={"x-csrf-token": csrf},
    )
    assert missing.status_code == 404

    traversal = client.post(
        f"{PANEL_PATH}/api/backups/%2E%2E%2Fetc%2Fpasswd/verify",
        headers={"x-csrf-token": csrf},
    )
    assert traversal.status_code in {404, 405}

    created = client.post(f"{PANEL_PATH}/api/backups", headers={"x-csrf-token": csrf})
    assert created.status_code == 201
    archive = backup_dir / created.json()["id"]
    archive.write_bytes(b"corrupted archive")

    rejected = client.post(
        f"{PANEL_PATH}/api/backups/{archive.name}/verify",
        headers={"x-csrf-token": csrf},
    )
    assert rejected.status_code == 422
    assert "corrupted archive" not in rejected.text


def test_backup_api_rejects_unsafe_archive_permissions(backup_client):
    client, backup_dir = backup_client
    csrf = sign_in(client)
    created = client.post(f"{PANEL_PATH}/api/backups", headers={"x-csrf-token": csrf})
    assert created.status_code == 201

    archive = backup_dir / created.json()["id"]
    os.chmod(archive, 0o644)
    rejected = client.post(
        f"{PANEL_PATH}/api/backups/{archive.name}/verify",
        headers={"x-csrf-token": csrf},
    )
    assert rejected.status_code == 422


def test_backup_api_refuses_unsafe_or_overlapping_backup_directory(backup_client, monkeypatch):
    client, backup_dir = backup_client
    csrf = sign_in(client)

    os.chmod(backup_dir, 0o755)
    unsafe = client.get(f"{PANEL_PATH}/api/backups")
    assert unsafe.status_code == 503
    os.chmod(backup_dir, 0o700)

    state_dir = Path(os.environ["WATERWALL_MANAGER_STATE_DIR"])
    monkeypatch.setenv("WATERWALL_MANAGER_BACKUP_DIR", str(state_dir))
    overlapping = client.post(
        f"{PANEL_PATH}/api/backups",
        headers={"x-csrf-token": csrf},
    )
    assert overlapping.status_code == 503


def test_backup_api_enforces_fixed_archive_limit(backup_client, monkeypatch):
    from waterwall_manager import backup_service

    client, _ = backup_client
    csrf = sign_in(client)
    monkeypatch.setattr(backup_service, "MAX_BACKUPS", 1)

    first = client.post(f"{PANEL_PATH}/api/backups", headers={"x-csrf-token": csrf})
    assert first.status_code == 201
    second = client.post(f"{PANEL_PATH}/api/backups", headers={"x-csrf-token": csrf})
    assert second.status_code == 409
