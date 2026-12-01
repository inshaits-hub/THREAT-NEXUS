"""Authentication, authorization, CSRF, session, and API boundary tests."""

import io
import sqlite3
import time

import pytest
from werkzeug.security import check_password_hash

from src import auth, database
from src.app import create_app


PASSWORD = "test-password-for-suite"


def _csrf(client):
    response = client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    return response.get_json()["csrf_token"]


def _login(client, username="test-admin", password=PASSWORD):
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"X-CSRF-Token": _csrf(client)},
    )


def test_health_is_public_minimal_and_sensitive_routes_require_login(app):
    client = app.test_client()

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"
    assert "database" not in health.get_json()
    assert "reports_dir" not in health.get_json()

    assert client.get("/api/v1/summary").status_code == 401
    assert client.get("/api/v1/stats").status_code == 401
    assert client.get("/api/v1/threats").status_code == 401
    assert client.get("/api/v1/events").status_code == 401
    assert client.get("/api/v1/export/report").status_code == 401
    assert client.get("/api/v1/copilot/1").status_code == 401
    assert client.post("/api/v1/upload").status_code == 401


def test_login_hashes_credentials_and_rotates_server_side_session(app):
    client = app.test_client()
    initial_token = _csrf(client)
    initial_cookie = client.get_cookie("threatnexus_session")
    response = client.post(
        "/api/v1/auth/login",
        json={"username": "TEST-ADMIN", "password": PASSWORD},
        headers={"X-CSRF-Token": initial_token},
    )

    assert response.status_code == 200
    assert response.get_json()["user"] == {
        "id": 1,
        "username": "test-admin",
        "role": "admin",
    }
    new_cookie = client.get_cookie("threatnexus_session")
    assert initial_cookie is not None
    assert new_cookie is not None
    assert initial_cookie.value != new_cookie.value
    assert "HttpOnly" in response.headers["Set-Cookie"]
    assert "SameSite=Lax" in response.headers["Set-Cookie"]
    assert "Secure" not in response.headers["Set-Cookie"]

    conn = database.get_connection()
    try:
        user = conn.execute(
            "SELECT password_hash FROM web_users WHERE username = ?",
            ("test-admin",),
        ).fetchone()
        sessions = conn.execute("SELECT COUNT(*) FROM web_sessions").fetchone()[0]
    finally:
        conn.close()
    assert user["password_hash"] != PASSWORD
    assert check_password_hash(user["password_hash"], PASSWORD)
    assert sessions == 1
    assert client.get("/api/v1/auth/session").get_json()["authenticated"] is True


def test_invalid_credentials_have_the_same_safe_response(app):
    client = app.test_client()
    unknown = _login(client, username="unknown-user", password="wrong-password")
    incorrect = _login(client, username="test-admin", password="wrong-password")

    assert unknown.status_code == incorrect.status_code == 401
    assert unknown.get_json() == incorrect.get_json() == {
        "status": "error",
        "message": "Invalid username or password.",
    }
    assert PASSWORD not in unknown.get_data(as_text=True)
    assert "unknown-user" not in unknown.get_data(as_text=True)


def test_csrf_required_for_login_logout_and_upload(app):
    client = app.test_client()
    no_token = client.post(
        "/api/v1/auth/login",
        json={"username": "test-admin", "password": PASSWORD},
    )
    invalid_token = client.post(
        "/api/v1/auth/login",
        json={"username": "test-admin", "password": PASSWORD},
        headers={"X-CSRF-Token": "invalid"},
    )
    assert no_token.status_code == invalid_token.status_code == 400

    assert _login(client).status_code == 200
    assert client.post("/api/v1/auth/logout").status_code == 400
    no_upload_token = client.post(
        "/api/v1/upload",
        data={"file": (io.BytesIO(b"log line"), "sample.log")},
        content_type="multipart/form-data",
    )
    assert no_upload_token.status_code == 400


def test_logout_invalidates_session_and_clears_cookie(app):
    client = app.test_client()
    assert _login(client).status_code == 200
    assert client.get("/api/v1/summary").status_code == 200

    response = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": _csrf(client)},
    )
    assert response.status_code == 200
    assert response.get_json() == {"authenticated": False}
    assert "Max-Age=0" in response.headers["Set-Cookie"]
    assert client.get("/api/v1/summary").status_code == 401


def test_analyst_can_read_but_cannot_upload(app):
    analyst_id = auth.create_user("test-analyst", "another-secure-password", "analyst")
    client = app.test_client()
    response = _login(
        client,
        username="test-analyst",
        password="another-secure-password",
    )

    assert response.status_code == 200
    assert response.get_json()["user"]["id"] == analyst_id
    assert client.get("/api/v1/summary").status_code == 200
    token = _csrf(client)
    upload = client.post(
        "/api/v1/upload",
        data={"file": (io.BytesIO(b"log line"), "sample.log")},
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": token},
    )
    assert upload.status_code == 403
    assert upload.get_json()["message"] == "Forbidden."


def test_inactive_account_cannot_authenticate(app):
    user_id = auth.create_user("disabled-user", "another-secure-password", "analyst")
    conn = database.get_connection()
    try:
        conn.execute("UPDATE web_users SET is_active = 0 WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()

    response = _login(
        app.test_client(),
        username="disabled-user",
        password="another-secure-password",
    )
    assert response.status_code == 401
    assert response.get_json()["message"] == "Invalid username or password."


def test_admin_bootstrap_is_one_time_and_username_is_case_insensitive(app):
    with pytest.raises(ValueError, match="username is already"):
        auth.create_user("TEST-ADMIN", "another-secure-password", "analyst")
    with pytest.raises(ValueError, match="admin account already exists"):
        auth.create_user("second-admin", "another-secure-password", "admin")


@pytest.mark.parametrize(
    ("username", "password", "role"),
    [
        ("bad name", "another-secure-password", "analyst"),
        ("short", "tiny", "analyst"),
        ("valid-user", "another-secure-password", "root"),
    ],
)
def test_account_provisioning_rejects_invalid_values(app, username, password, role):
    with pytest.raises(ValueError):
        auth.create_user(username, password, role)


def test_login_rejects_non_string_credentials_generically(app):
    client = app.test_client()
    response = client.post(
        "/api/v1/auth/login",
        json={"username": ["test-admin"], "password": None},
        headers={"X-CSRF-Token": _csrf(client)},
    )
    assert response.status_code == 401
    assert response.get_json()["message"] == "Invalid username or password."


def test_malformed_stored_session_is_deleted_and_not_authenticated(app):
    sid = "A" * 43
    interface = app.session_interface
    session_hash = interface._session_hash(app, sid)
    conn = database.get_connection()
    try:
        conn.execute(
            "INSERT INTO web_sessions "
            "(session_hash, data, created_at, last_seen, expires_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (session_hash, "{broken", time.time(), time.time(), time.time() + 60),
        )
        conn.commit()
    finally:
        conn.close()

    client = app.test_client()
    client.set_cookie("threatnexus_session", sid)
    response = client.get("/api/v1/auth/session")
    assert response.get_json() == {"authenticated": False}
    conn = database.get_connection()
    try:
        assert conn.execute(
            "SELECT 1 FROM web_sessions WHERE session_hash = ?",
            (session_hash,),
        ).fetchone() is None
    finally:
        conn.close()


def test_audit_logs_do_not_include_password_or_username(app, caplog):
    client = app.test_client()
    username = "private-user-name"
    password = "private-password-value"
    response = _login(client, username=username, password=password)
    assert response.status_code == 401
    assert password not in caplog.text
    assert username not in caplog.text


def test_api_responses_have_security_and_no_store_headers(client):
    for response in (
        client.get("/api/v1/summary"),
        client.get("/api/v1/not-found"),
    ):
        assert response.headers["Cache-Control"] == "no-store"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert "camera=()" in response.headers["Permissions-Policy"]
        assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
        assert response.headers["Cross-Origin-Opener-Policy"] == "same-origin"


def test_cors_preflight_grants_only_allowlisted_origin_and_headers(client):
    response = client.options(
        "/api/v1/summary",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type,x-csrf-token",
        },
    )
    assert response.status_code == 200
    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost:3000"
    assert response.headers["Access-Control-Allow-Credentials"] == "true"
    assert "X-CSRF-Token" in response.headers["Access-Control-Allow-Headers"]
    assert "Authorization" not in response.headers["Access-Control-Allow-Headers"]
    assert "Origin" in response.headers["Vary"]

    disallowed = client.options(
        "/api/v1/summary",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "Access-Control-Allow-Origin" not in disallowed.headers
    assert "Access-Control-Allow-Credentials" not in disallowed.headers


def test_malformed_request_origin_never_gets_cors_permission(client):
    response = client.get(
        "/api/v1/summary",
        headers={"Origin": "https://trusted.example/path"},
    )
    assert "Access-Control-Allow-Origin" not in response.headers
    assert "Access-Control-Allow-Credentials" not in response.headers


def test_cors_normalizes_allowlist_and_rejects_malformed_configuration(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "HTTP://LOCALHOST:80/")
    app = create_app(db_path=tmp_path / "cors.db", reports_dir=tmp_path / "reports")
    response = app.test_client().get(
        "/api/v1/health", headers={"Origin": "http://localhost"}
    )
    assert response.headers["Access-Control-Allow-Origin"] == "http://localhost"

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://trusted.example/path")
    with pytest.raises(ValueError, match="scheme, host, and port"):
        create_app(db_path=tmp_path / "bad-cors.db", reports_dir=tmp_path / "bad-reports")


def test_login_rate_limit_returns_consistent_429(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGIN_RATE_LIMIT", "2 per minute")
    monkeypatch.setenv("LOGIN_ACCOUNT_RATE_LIMIT", "2 per minute")
    app = create_app(db_path=tmp_path / "limits.db", reports_dir=tmp_path / "reports")
    auth.create_user("rate-user", PASSWORD, "analyst")
    client = app.test_client()

    assert _login(client, "rate-user", "wrong-password").status_code == 401
    assert _login(client, "rate-user", "wrong-password").status_code == 401
    response = _login(client, "rate-user", "wrong-password")
    assert response.status_code == 429
    assert response.get_json()["status"] == "error"
    assert response.headers.get("Retry-After")


def test_expired_idle_session_is_rejected_without_waiting(app, monkeypatch):
    client = app.test_client()
    assert _login(client).status_code == 200

    class Clock:
        current = time.time()

        @classmethod
        def time(cls):
            return cls.current

    monkeypatch.setattr(auth, "time", Clock)
    Clock.current += auth.IDLE_TIMEOUT_SECONDS + 1
    assert client.get("/api/v1/summary").status_code == 401


def test_absolute_session_expiration_is_enforced_without_waiting(app, monkeypatch):
    client = app.test_client()
    assert _login(client).status_code == 200

    class Clock:
        current = time.time()

        @classmethod
        def time(cls):
            return cls.current

    monkeypatch.setattr(auth, "time", Clock)
    Clock.current += auth.ABSOLUTE_TIMEOUT_SECONDS + 1
    assert client.get("/api/v1/summary").status_code == 401


def test_production_session_cookie_is_secure_and_hsts_is_https_only(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("FLASK_ENV", "production")
    monkeypatch.setenv("SECRET_KEY", "s" * 64)
    monkeypatch.setenv("RATELIMIT_STORAGE_URI", "redis://localhost:6379/0")
    app = create_app(db_path=tmp_path / "secure.db", reports_dir=tmp_path / "reports")
    client = app.test_client()

    https_response = client.get("/api/v1/auth/csrf", base_url="https://localhost")
    assert "Secure" in https_response.headers["Set-Cookie"]
    assert https_response.headers["Strict-Transport-Security"].startswith("max-age=")

    http_response = app.test_client().get("/api/v1/health")
    assert "Strict-Transport-Security" not in http_response.headers


def test_socket_connections_require_auth_and_logout_disconnects(app):
    socketio = app.extensions["socketio"]
    unauthenticated = socketio.test_client(app)
    assert not unauthenticated.is_connected()

    client = app.test_client()
    assert _login(client).status_code == 200
    connected = socketio.test_client(app, flask_test_client=client)
    assert connected.is_connected()

    response = client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": _csrf(client)},
    )
    assert response.status_code == 200
    assert not connected.is_connected()


def test_existing_database_data_survives_auth_schema_initialization(tmp_path):
    db_path = tmp_path / "existing.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE logs (id INTEGER PRIMARY KEY, timestamp TEXT, ip TEXT, "
        "user TEXT, action TEXT, log_type TEXT, raw_line TEXT)"
    )
    conn.execute(
        "INSERT INTO logs (id, raw_line) VALUES (1, ?)",
        ("existing event",),
    )
    conn.commit()
    conn.close()

    database.init_db(db_path)
    conn = database.get_connection(db_path)
    try:
        assert conn.execute("SELECT raw_line FROM logs WHERE id = 1").fetchone()[0] == (
            "existing event"
        )
        tables = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        conn.close()
    assert {"web_users", "web_sessions"} <= tables
