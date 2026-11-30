import pytest

from waterwall_manager.main import app


@pytest.fixture(autouse=True)
def allow_legacy_api_tests_without_login(monkeypatch):
    """Existing route tests focus on route behavior; auth has dedicated tests."""
    monkeypatch.setattr(app.state, "_test_auth_bypass", True, raising=False)
