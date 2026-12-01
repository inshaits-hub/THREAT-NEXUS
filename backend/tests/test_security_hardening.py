"""Tests for production hardening: API/Socket.IO auth, CORS, report retention, XFF."""

import pytest

from src import database
from src.app import create_app


def test_api_auth_token_protects_api_and_keeps_health_and_decoys_open(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("API_AUTH_TOKEN", "top-secret-token")
    app = create_app(db_path=tmp_path / "auth.db", reports_dir=tmp_path / "reports")
    app.config["TESTING"] = True
    client = app.test_client()

    # Health and honeypot decoys stay public.
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/wp-login.php").status_code == 200
    assert client.get("/api/v1/admin/backup").status_code == 200

    # Protected endpoints reject missing or wrong credentials.
    for path in (
        "/api/v1/summary",
        "/api/v1/threats",
        "/api/v1/copilot/blocklist",
        "/api/v1/export/report?format=json",
    ):
        assert client.get(path).status_code == 401
        assert (
            client.get(path, headers={"Authorization": "Bearer wrong"}).status_code
            == 401
        )

    # Valid Bearer or X-API-Key succeeds.
    ok_bearer = client.get(
        "/api/v1/threats", headers={"Authorization": "Bearer top-secret-token"}
    )
    assert ok_bearer.status_code == 200
    assert len(ok_bearer.get_json()) == 2  # both decoy hits recorded

    ok_key = client.get(
        "/api/v1/summary", headers={"X-API-Key": "top-secret-token"}
    )
    assert ok_key.status_code == 200


def test_socketio_auth_enforced_when_token_set(tmp_path, monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "ws-secret-token")
    app = create_app(db_path=tmp_path / "ws.db", reports_dir=tmp_path / "reports")
    app.config["TESTING"] = True
    sio = app.extensions["socketio"]

    unauth = sio.test_client(app)
    assert not unauth.is_connected()

    bad = sio.test_client(app, auth={"token": "wrong"})
    assert not bad.is_connected()

    good = sio.test_client(app, auth={"token": "ws-secret-token"})
    assert good.is_connected()
    good.disconnect()


def test_cors_allowed_origins_restricts_origins(tmp_path, monkeypatch):
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://dash.example.com")
    app = create_app(db_path=tmp_path / "cors.db", reports_dir=tmp_path / "reports")
    app.config["TESTING"] = True
    client = app.test_client()

    blocked = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in blocked.headers

    allowed = client.get(
        "/api/v1/health", headers={"Origin": "https://dash.example.com"}
    )
    assert (
        allowed.headers.get("Access-Control-Allow-Origin") == "https://dash.example.com"
    )
    assert "Origin" in allowed.headers.get("Vary", "")


def test_export_report_prunes_old_files(tmp_path, monkeypatch):
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("REPORT_RETENTION", "2")
    app = create_app(db_path=tmp_path / "rep.db", reports_dir=reports_dir)
    app.config["TESTING"] = True
    client = app.test_client()

    for _ in range(4):
        resp = client.get("/api/v1/export/report?format=json")
        assert resp.status_code == 200
        resp.close()

    kept = list(reports_dir.glob("report_*"))
    assert len(kept) == 2


@pytest.mark.parametrize(
    ("trusted", "expected_ip"),
    [
        ("none", "127.0.0.1"),
        ("10.0.0.0/8", "127.0.0.1"),
        ("127.0.0.1", "203.0.113.99"),
    ],
)
def test_trusted_proxy_ips_prevents_xff_spoofing(
    tmp_path, monkeypatch, trusted, expected_ip
):
    monkeypatch.setenv("TRUSTED_PROXY_IPS", trusted)
    db_path = tmp_path / "xff.db"
    app = create_app(db_path=db_path, reports_dir=tmp_path / "reports")
    app.config["TESTING"] = True
    client = app.test_client()

    resp = client.get(
        "/wp-login.php",
        headers={"X-Forwarded-For": "203.0.113.99"},
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
    )
    assert resp.status_code == 200
    rows = database.get_threats(db_path=db_path)
    assert rows[-1]["ip"] == expected_ip
