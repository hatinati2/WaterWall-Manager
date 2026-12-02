from __future__ import annotations

import pytest

from waterwall_manager.security_store import (
    SecurityStoreError,
    list_audit_events,
    login_allowed,
    record_login_failure,
    record_login_rate_limited,
    record_login_success,
)

CLIENT_REF = "a" * 64


def private_state(tmp_path):
    tmp_path.chmod(0o700)
    return tmp_path / "security.sqlite3"


def test_failed_login_window_persists_and_success_clears_it(tmp_path):
    database = private_state(tmp_path)
    for count in range(1, 6):
        assert record_login_failure(database, CLIENT_REF, now_epoch=10_000 + count) == count

    assert not login_allowed(database, CLIENT_REF, now_epoch=10_006)
    report = list_audit_events(database, limit=10)
    assert report["total"] == 5
    assert all(item["event_type"] == "login.failed" for item in report["items"])

    record_login_success(database, CLIENT_REF, now_epoch=10_007)
    assert login_allowed(database, CLIENT_REF, now_epoch=10_008)
    report = list_audit_events(database, limit=10)
    assert report["items"][0]["event_type"] == "login.succeeded"


def test_login_failure_window_expires_after_five_minutes(tmp_path):
    database = private_state(tmp_path)
    for count in range(5):
        record_login_failure(database, CLIENT_REF, now_epoch=20_000 + count)

    assert login_allowed(database, CLIENT_REF, now_epoch=20_301)


def test_rate_limited_audit_events_are_deduplicated(tmp_path):
    database = private_state(tmp_path)
    record_login_rate_limited(database, CLIENT_REF, now_epoch=30_000)
    record_login_rate_limited(database, CLIENT_REF, now_epoch=30_020)
    record_login_rate_limited(database, CLIENT_REF, now_epoch=30_061)

    report = list_audit_events(database, limit=10)
    assert report["total"] == 2
    assert all(item["event_type"] == "login.rate_limited" for item in report["items"])


def test_audit_log_is_bounded_and_newest_first(tmp_path):
    database = private_state(tmp_path)
    record_login_failure(database, CLIENT_REF, now_epoch=40_000)
    record_login_success(database, CLIENT_REF, now_epoch=40_001)
    report = list_audit_events(database, limit=1)
    assert report["total"] == 2
    assert len(report["items"]) == 1
    assert report["items"][0]["event_type"] == "login.succeeded"


def test_security_store_refuses_a_non_private_state_directory(tmp_path):
    database = tmp_path / "security.sqlite3"
    tmp_path.chmod(0o755)
    with pytest.raises(SecurityStoreError, match="directory must be private"):
        login_allowed(database, CLIENT_REF)
