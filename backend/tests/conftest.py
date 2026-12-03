import pytest

from waterwall_manager.main import app


@pytest.fixture(autouse=True)
def allow_legacy_api_tests_without_login():
    """Enable legacy route tests without sharing monkeypatch undo state."""
    state = app.state._state
    had_previous_value = "_test_auth_bypass" in state
    previous_value = state.get("_test_auth_bypass")
    state["_test_auth_bypass"] = True
    try:
        yield
    finally:
        if had_previous_value:
            state["_test_auth_bypass"] = previous_value
        else:
            state.pop("_test_auth_bypass", None)
