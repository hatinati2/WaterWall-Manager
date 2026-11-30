from waterwall_manager import server


def test_server_binds_all_interfaces_on_installer_port_and_hides_access_logs(monkeypatch):
    captured = {}
    monkeypatch.setenv("WATERWALL_MANAGER_PORT", "23145")
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **kwargs: captured.update(kwargs))

    server.main()

    assert captured["host"] == "0.0.0.0"
    assert captured["port"] == 23145
    assert captured["access_log"] is False
    assert captured["proxy_headers"] is False


def test_server_refuses_missing_or_invalid_port(monkeypatch):
    monkeypatch.delenv("WATERWALL_MANAGER_PORT", raising=False)
    try:
        server.main()
    except SystemExit as exc:
        assert "must be set" in str(exc)
    else:
        raise AssertionError("missing port must stop startup")

    monkeypatch.setenv("WATERWALL_MANAGER_PORT", "80")
    try:
        server.main()
    except SystemExit as exc:
        assert "between 1024 and 65535" in str(exc)
    else:
        raise AssertionError("privileged panel port must be rejected")
