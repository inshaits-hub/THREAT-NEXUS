"""Authentication helpers and SQLite-backed server-side sessions."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from collections.abc import MutableMapping
from datetime import datetime, timezone
from functools import wraps
from typing import Any

from flask import g, jsonify, request, session
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.security import check_password_hash, generate_password_hash

from . import database

IDLE_TIMEOUT_SECONDS = 30 * 60
ABSOLUTE_TIMEOUT_SECONDS = 12 * 60 * 60
_SESSION_TABLE = "web_sessions"


class SQLiteSession(dict, SessionMixin):
    def __init__(
        self,
        initial: MutableMapping[str, Any] | None = None,
        sid: str | None = None,
        new: bool = False,
    ):
        super().__init__(initial or ())
        self.sid = sid or secrets.token_urlsafe(32)
        self.new = new


class SQLiteSessionInterface(SessionInterface):
    """Keep only a random session identifier in the browser cookie."""

    session_class = SQLiteSession

    @staticmethod
    def _fingerprint(sid: str) -> str:
        return hashlib.sha256(sid.encode("utf-8")).hexdigest()

    def open_session(self, app, req):
        sid = req.cookies.get(self.get_cookie_name(app))
        if not sid or len(sid) > 256:
            return self.session_class(new=True)

        fingerprint = self._fingerprint(sid)
        now = time.time()
        conn = database.get_connection()
        try:
            row = conn.execute(
                f"SELECT data, created_at, last_seen, expires_at "
                f"FROM {_SESSION_TABLE} WHERE session_hash = ?",
                (fingerprint,),
            ).fetchone()
            if row is None:
                return self.session_class(new=True)
            if (
                row["expires_at"] <= now
                or row["last_seen"] + IDLE_TIMEOUT_SECONDS <= now
                or row["created_at"] + ABSOLUTE_TIMEOUT_SECONDS <= now
            ):
                conn.execute(
                    f"DELETE FROM {_SESSION_TABLE} WHERE session_hash = ?",
                    (fingerprint,),
                )
                conn.commit()
                return self.session_class(new=True)

            data = json.loads(row["data"])
            if not isinstance(data, dict):
                raise ValueError("Invalid session data")
            return self.session_class(data, sid=sid)
        except (json.JSONDecodeError, TypeError, ValueError):
            conn.execute(
                f"DELETE FROM {_SESSION_TABLE} WHERE session_hash = ?",
                (fingerprint,),
            )
            conn.commit()
            return self.session_class(new=True)
        finally:
            conn.close()

    def save_session(self, app, session_obj, response):
        name = self.get_cookie_name(app)
        fingerprint = self._fingerprint(session_obj.sid)
        conn = database.get_connection()
        try:
            if not session_obj:
                conn.execute(
                    f"DELETE FROM {_SESSION_TABLE} WHERE session_hash = ?",
                    (fingerprint,),
                )
                conn.commit()
                response.delete_cookie(
                    name,
                    domain=self.get_cookie_domain(app),
                    path=self.get_cookie_path(app),
                    secure=self.get_cookie_secure(app),
                    httponly=self.get_cookie_httponly(app),
                    samesite=self.get_cookie_samesite(app),
                )
                return

            now = time.time()
            existing = conn.execute(
                f"SELECT created_at FROM {_SESSION_TABLE} WHERE session_hash = ?",
                (fingerprint,),
            ).fetchone()
            created_at = float(existing["created_at"]) if existing else now
            expires_at = min(
                now + IDLE_TIMEOUT_SECONDS,
                created_at + ABSOLUTE_TIMEOUT_SECONDS,
            )
            if expires_at <= now:
                conn.execute(
                    f"DELETE FROM {_SESSION_TABLE} WHERE session_hash = ?",
                    (fingerprint,),
                )
                conn.commit()
                response.delete_cookie(name, path=self.get_cookie_path(app))
                return
            conn.execute(
                f"INSERT INTO {_SESSION_TABLE} "
                "(session_hash, data, created_at, last_seen, expires_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(session_hash) DO UPDATE SET "
                "data = excluded.data, last_seen = excluded.last_seen, "
                "expires_at = excluded.expires_at",
                (
                    fingerprint,
                    json.dumps(dict(session_obj), separators=(",", ":")),
                    created_at,
                    now,
                    expires_at,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        response.set_cookie(
            name,
            session_obj.sid,
            expires=datetime.fromtimestamp(expires_at, timezone.utc),
            httponly=self.get_cookie_httponly(app),
            domain=self.get_cookie_domain(app),
            path=self.get_cookie_path(app),
            secure=self.get_cookie_secure(app),
            samesite=self.get_cookie_samesite(app),
        )


def _session_fingerprint(sid: str | None) -> str | None:
    if not sid:
        return None
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def session_fingerprint() -> str | None:
    """Return the database-safe identifier for the current browser session."""
    return _session_fingerprint(getattr(session, "sid", None))


def active_session(fingerprint: str) -> bool:
    """Check that a socket's associated session still exists and is live."""
    now = time.time()
    conn = database.get_connection()
    try:
        row = conn.execute(
            f"SELECT created_at, last_seen, expires_at FROM {_SESSION_TABLE} "
            "WHERE session_hash = ?",
            (fingerprint,),
        ).fetchone()
        return bool(
            row
            and row["expires_at"] > now
            and row["last_seen"] + IDLE_TIMEOUT_SECONDS > now
            and row["created_at"] + ABSOLUTE_TIMEOUT_SECONDS > now
        )
    finally:
        conn.close()


def _user_from_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "id": int(row["id"]),
        "username": row["username"],
        "role": row["role"],
    }


def get_user(user_id: int) -> dict[str, Any] | None:
    conn = database.get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, role FROM web_users "
            "WHERE id = ? AND is_active = 1",
            (int(user_id),),
        ).fetchone()
        return _user_from_row(row)
    finally:
        conn.close()


def current_user() -> dict[str, Any] | None:
    """Return the active account associated with the current session."""
    if hasattr(g, "_threat_nexus_user"):
        return g._threat_nexus_user
    user_id = session.get("user_id")
    user = get_user(user_id) if user_id is not None else None
    g._threat_nexus_user = user
    return user


def create_user(username: str, password: str, role: str = "analyst") -> dict:
    """Create an account with a one-way password hash."""
    username = str(username or "").strip()
    role = str(role or "").strip().lower()
    if not username or len(username) > 128:
        raise ValueError("Username must contain between 1 and 128 characters.")
    if not isinstance(password, str) or len(password) < 8 or len(password) > 1024:
        raise ValueError("Password must contain between 8 and 1024 characters.")
    if role not in {"analyst", "admin"}:
        raise ValueError("Role must be analyst or admin.")

    conn = database.get_connection()
    try:
        cursor = conn.execute(
            "INSERT INTO web_users (username, password_hash, role, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                username,
                generate_password_hash(password),
                role,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        conn.commit()
        return {
            "id": int(cursor.lastrowid),
            "username": username,
            "role": role,
        }
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise ValueError("Username is already in use.") from exc
    finally:
        conn.close()


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    """Validate credentials without exposing which field was incorrect."""
    conn = database.get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM web_users "
            "WHERE username = ? COLLATE NOCASE AND is_active = 1",
            (str(username or "").strip(),),
        ).fetchone()
        if row is None or not check_password_hash(row["password_hash"], password):
            return None
        return _user_from_row(row)
    finally:
        conn.close()


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def csrf_valid() -> bool:
    expected = session.get("csrf_token")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(
        expected
        and supplied
        and isinstance(supplied, str)
        and secrets.compare_digest(expected, supplied)
    )


def _unauthorized():
    return jsonify(status="error", message="Authentication required."), 401


def _forbidden():
    return jsonify(status="error", message="Insufficient permissions."), 403


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if current_user() is None:
            return _unauthorized()
        return view(*args, **kwargs)

    return wrapped


def require_admin(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = current_user()
        if user is None:
            return _unauthorized()
        if user["role"] != "admin":
            return _forbidden()
        return view(*args, **kwargs)

    return wrapped
