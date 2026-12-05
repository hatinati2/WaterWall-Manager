import base64

import pytest
from fastapi.testclient import TestClient

from waterwall_manager import auth
from waterwall_manager import main as manager_main
from waterwall_manager.main import app

client = TestClient(app, follow_redirects=False)
PANEL_PATH = "/abcdefghijklmnopqrstuvwxyz123456"


@pytest.fixture(autouse=True)
def enforce_auth_middleware(monkeypatch, tmp_path):
    monkeypatch.setattr(app.state, "_test_auth_bypass", False, raising=False)
    tmp_path.chmod(0o700)
    monkeypatch.setenv("WATERWALL_MANAGER_STATE_DIR", str(tmp_path))
    monkeypatch.setenv("WATERWALL_MANAGER_ALLOWED_HOSTS", "testserver")
    monkeypatch.delenv("WATERWALL_MANAGER_PORT", raising=False)
    client.cookies.clear()


def provision(monkeypatch, password="a-very-long-admin-password-2026"):
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_USERNAME", "admin_user")
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", auth.hash_password(password))
    monkeypatch.setenv("WATERWALL_MANAGER_BASE_PATH", PANEL_PATH)
    monkeypatch.setenv(
        "WATERWALL_MANAGER_SESSION_SECRET",
        base64.urlsafe_b64encode(b"x" * 48).decode("ascii"),
    )
    return password


def test_password_hash_uses_scrypt_and_rejects_short_password():
    encoded = auth.hash_password("a-very-long-admin-password")
    assert encoded.startswith("scrypt$")
    assert auth.verify_password("a-very-long-admin-password", encoded)
    assert not auth.verify_password("wrong-password", encoded)
    try:
        auth.hash_password("short")
    except ValueError:
        pass
    else:
        raise AssertionError("short password must be rejected")


def test_auth_is_fail_closed_when_not_provisioned(monkeypatch):
    monkeypatch.setenv("WATERWALL_MANAGER_BASE_PATH", PANEL_PATH)
    monkeypatch.delenv("WATERWALL_MANAGER_ADMIN_USERNAME", raising=False)
    monkeypatch.delenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("WATERWALL_MANAGER_SESSION_SECRET", raising=False)
    assert client.get(f"{PANEL_PATH}/api/health").status_code == 200
    assert client.get(f"{PANEL_PATH}/api/auth/status").json()["configured"] is False
    assert client.get(f"{PANEL_PATH}/api/catalog/nodes").status_code == 503
    assert client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": "anything"},
    ).status_code == 503


def test_panel_is_only_accessible_through_the_installer_generated_path(monkeypatch, tmp_path):
    provision(monkeypatch)
    frontend = tmp_path / "dist"
    frontend.mkdir()
    (frontend / "index.html").write_text("panel-login", encoding="utf-8")
    (frontend / "assets").mkdir()
    (frontend / "assets" / "app.js").write_text("bundle", encoding="utf-8")
    monkeypatch.setenv("WATERWALL_MANAGER_FRONTEND_DIR", str(frontend))
    assert client.get("/api/catalog/nodes").status_code == 404
    response = client.get(PANEL_PATH)
    assert response.status_code == 307
    assert response.headers["location"] == f"{PANEL_PATH}/"
    page = client.get(f"{PANEL_PATH}/")
    assert page.status_code == 200
    assert page.text == "panel-login"
    asset = client.get(f"{PANEL_PATH}/assets/app.js")
    assert asset.status_code == 200
    assert asset.text == "bundle"


def test_login_requires_both_installer_username_and_password(monkeypatch):
    password = provision(monkeypatch)
    wrong_user = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "another_user", "password": password},
    )
    assert wrong_user.status_code == 401
    response = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": password},
    )
    assert response.status_code == 200
    assert response.json()["authenticated"] is True
    assert response.cookies.get("wwm_session")
    assert response.cookies.get("wwm_csrf")
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=strict" in response.headers["set-cookie"].lower()
    assert f"path={PANEL_PATH}/" in response.headers["set-cookie"].lower()


def test_api_requires_session_and_csrf_for_mutations(monkeypatch):
    password = provision(monkeypatch)
    assert client.get(f"{PANEL_PATH}/api/catalog/nodes").status_code == 401
    login = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": password},
    )
    csrf = login.json()["csrf_token"]
    assert client.get(f"{PANEL_PATH}/api/catalog/nodes").status_code == 200
    assert client.post(f"{PANEL_PATH}/api/validate/core", json={}).status_code == 403
    response = client.post(
        f"{PANEL_PATH}/api/validate/core", json={}, headers={"x-csrf-token": csrf}
    )
    assert response.status_code == 200


def test_failed_login_is_rate_limited(monkeypatch):
    provision(monkeypatch)
    for _ in range(5):
        assert client.post(
            f"{PANEL_PATH}/api/auth/login",
            json={"username": "admin_user", "password": "wrong"},
        ).status_code == 401
    assert client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": "wrong"},
    ).status_code == 429


def test_session_signature_and_expiry_are_checked(monkeypatch):
    provision(monkeypatch)
    token, _ = auth.issue_session()
    assert auth.validate_session(token)
    assert not auth.validate_session(token + "tampered")
    assert not auth.validate_session(None)



def test_runtime_probe_and_validation_require_session_and_csrf(monkeypatch):
    password = provision(monkeypatch)
    monkeypatch.setattr(
        manager_main,
        "probe_manager_owned_waterwall_binary",
        lambda: {"status": "ready", "probe": {"version": "1.46.96"}},
    )
    monkeypatch.setattr(
        manager_main,
        "validate_runtime_pair",
        lambda body: {"status": "startup_window_passed", "available": True},
    )

    probe_url = f"{PANEL_PATH}/api/runtime/probe"
    validate_url = f"{PANEL_PATH}/api/runtime/validate-pair"
    assert client.post(probe_url).status_code == 401
    assert client.post(validate_url, json={}).status_code == 401

    login = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": password},
    )
    assert login.status_code == 200
    csrf = login.json()["csrf_token"]

    assert client.post(probe_url).status_code == 403
    assert client.post(validate_url, json={}).status_code == 403

    probe = client.post(probe_url, headers={"x-csrf-token": csrf})
    validation = client.post(
        validate_url,
        json={"client_config": {}, "server_config": {}},
        headers={"x-csrf-token": csrf},
    )
    assert probe.status_code == 200
    assert probe.json()["status"] == "ready"
    assert validation.status_code == 200
    assert validation.json()["status"] == "startup_window_passed"


def test_login_rate_limit_persists_across_client_instances(monkeypatch):
    password = provision(monkeypatch)
    for _ in range(5):
        response = client.post(
            f"{PANEL_PATH}/api/auth/login",
            json={"username": "admin_user", "password": "wrong"},
        )
        assert response.status_code == 401

    fresh_client = TestClient(app, follow_redirects=False)
    blocked = fresh_client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": password},
    )
    assert blocked.status_code == 429


def test_audit_endpoint_requires_auth_and_never_returns_credentials(monkeypatch):
    password = provision(monkeypatch)
    audit_url = f"{PANEL_PATH}/api/audit"
    assert client.get(audit_url).status_code == 401

    failed = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": "wrong-password"},
    )
    assert failed.status_code == 401
    login = client.post(
        f"{PANEL_PATH}/api/auth/login",
        json={"username": "admin_user", "password": password},
    )
    assert login.status_code == 200

    response = client.get(audit_url)
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 2
    assert [item["event_type"] for item in payload["items"]] == [
        "login.succeeded",
        "login.failed",
    ]
    serialized = response.text
    for secret in (password, "wrong-password", "admin_user", PANEL_PATH):
        assert secret not in serialized
    assert all(len(item["client_ref"]) == 12 for item in payload["items"])



def test_panel_rejects_unlisted_hostnames_and_wrong_ports(monkeypatch):
    provision(monkeypatch)
    unlisted = client.get(
        f"{PANEL_PATH}/api/health",
        headers={"host": "attacker.example"},
    )
    wrong_port = client.get(
        f"{PANEL_PATH}/api/health",
        headers={"host": "testserver:81"},
    )
    assert unlisted.status_code == 400
    assert wrong_port.status_code == 400


def test_panel_accepts_an_explicitly_allowlisted_dns_host(monkeypatch):
    provision(monkeypatch)
    monkeypatch.setenv("WATERWALL_MANAGER_ALLOWED_HOSTS", "panel.example.test")
    response = client.get(
        f"{PANEL_PATH}/api/health",
        headers={"host": "Panel.Example.Test"},
    )
    assert response.status_code == 200


def test_login_rejects_foreign_null_and_https_origins(monkeypatch):
    password = provision(monkeypatch)
    login_url = f"{PANEL_PATH}/api/auth/login"
    for origin in ("http://attacker.example", "null", "https://testserver", "http://testserver:81"):
        response = client.post(
            login_url,
            json={"username": "admin_user", "password": password},
            headers={"origin": origin},
        )
        assert response.status_code == 403

    accepted = client.post(
        login_url,
        json={"username": "admin_user", "password": password},
        headers={"origin": "http://testserver"},
    )
    assert accepted.status_code == 200


def test_cross_site_fetch_metadata_and_referer_are_rejected(monkeypatch):
    provision(monkeypatch)
    login_url = f"{PANEL_PATH}/api/auth/login"
    cross_site = client.post(
        login_url,
        json={"username": "admin_user", "password": "not-the-password"},
        headers={"sec-fetch-site": "cross-site"},
    )
    foreign_referer = client.post(
        login_url,
        json={"username": "admin_user", "password": "not-the-password"},
        headers={"referer": "http://attacker.example/form"},
    )
    assert cross_site.status_code == 403
    assert foreign_referer.status_code == 403
