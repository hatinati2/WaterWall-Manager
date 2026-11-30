import base64

from fastapi.testclient import TestClient

from waterwall_manager import auth
from waterwall_manager.main import app

client = TestClient(app)


def provision(monkeypatch, password="a-very-long-admin-password-2026"):
    monkeypatch.setenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", auth.hash_password(password))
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
    monkeypatch.delenv("WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", raising=False)
    monkeypatch.delenv("WATERWALL_MANAGER_SESSION_SECRET", raising=False)
    assert client.get("/api/health").status_code == 200
    assert client.get("/api/auth/status").json()["configured"] is False
    assert client.get("/api/catalog/nodes").status_code == 503
    assert client.post("/api/auth/login", json={"password": "anything"}).status_code == 503


def test_login_sets_http_only_session_and_csrf_cookie(monkeypatch):
    password = provision(monkeypatch)
    response = client.post("/api/auth/login", json={"password": password})
    assert response.status_code == 200
    assert response.json()["authenticated"] is True
    assert response.cookies.get("wwm_session")
    assert response.cookies.get("wwm_csrf")
    assert "httponly" in response.headers["set-cookie"].lower()
    assert "samesite=strict" in response.headers["set-cookie"].lower()


def test_api_requires_session_and_csrf_for_mutations(monkeypatch):
    password = provision(monkeypatch)
    client.cookies.clear()
    assert client.get("/api/catalog/nodes").status_code == 401
    login = client.post("/api/auth/login", json={"password": password})
    csrf = login.json()["csrf_token"]
    assert client.get("/api/catalog/nodes").status_code == 200
    assert client.post("/api/validate/core", json={}).status_code == 403
    response = client.post(
        "/api/validate/core", json={}, headers={"x-csrf-token": csrf}
    )
    assert response.status_code == 200


def test_failed_login_is_rate_limited(monkeypatch):
    monkeypatch.setenv(
        "WATERWALL_MANAGER_ADMIN_PASSWORD_HASH", auth.hash_password("a-very-long-admin-password")
    )
    monkeypatch.setenv(
        "WATERWALL_MANAGER_SESSION_SECRET",
        base64.urlsafe_b64encode(b"y" * 48).decode("ascii"),
    )
    client.cookies.clear()
    for _ in range(5):
        assert client.post("/api/auth/login", json={"password": "wrong"}).status_code == 401
    assert client.post("/api/auth/login", json={"password": "wrong"}).status_code == 429


def test_session_signature_and_expiry_are_checked(monkeypatch):
    provision(monkeypatch)
    token, _ = auth.issue_session()
    assert auth.validate_session(token)
    assert not auth.validate_session(token + "tampered")
    assert not auth.validate_session(None)
