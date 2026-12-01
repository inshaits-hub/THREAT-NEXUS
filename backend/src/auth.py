"""Authentication, server-side sessions, CSRF, and route authorization."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import time
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

from flask import (
    Flask,
    Response,
    current_app,
    g,
    jsonify,
)
from flask import (
    request as flask_request,
)
from flask import (
    session as flask_session,
)
from flask.sessions import SessionInterface, SessionMixin
from werkzeug.datastructures import CallbackDict
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from . import database
except ImportError:  # pragma: no cover - script-style import
    import database

logger = logging.getLogger(__name__)

IDLE_TIMEOUT_SECONDS = 30 * 60
ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 1024
_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
_DUMMY_PASSWORD_HASH = generate_password_hash(
    "not-a-real-password-used-for-timing-only"
)
F = TypeVar("F", bound=Callable[..., Any])


class SQLiteSession(CallbackDict, SessionMixin):
    """Mutable Flask session backed by the application's SQLite database."""

    def __init__(
        self,
        initial: dict[str, Any] | None = None,
        sid: str | None = None,
        new: bool = False,
        created_at: float | None = None,
    ) -> None:
        def on_update(_: dict[str, Any]) -> None:
            self.modified = True

        super().__init__(initial, on_update)
        self.sid = sid or secrets.token_urlsafe(32)
        self.new = new
        self.modified = False
        self.created_at = created_at


class SQLiteSessionInterface(SessionInterface):
    """Store opaque session identifiers and session data in SQLite."""

    session_class = SQLiteSession
    session_id_pattern = re.compile(r"^[A-Za-z0-9_-]{40,64}$")

    def _session_hash(self, app: Flask, sid: str) -> str:
        secret = app.secret_key
        if isinstance(secret, str):
            secret = secret.encode("utf-8")
        return hmac.new(secret, sid.encode("ascii"), hashlib.sha256).hexdigest()

    def _new_session(self) -> SQLiteSession:
        return self.session_class(new=True)

    def open_session(self, app: Flask, request) -> SQLiteSession:
        sid = request.cookies.get(self.get_cookie_name(app))
        if not sid or not self.session_id_pattern.fullmatch(sid):
            return self._new_session()

        now = time.time()
        session_hash = self._session_hash(app, sid)
        conn = database.get_connection()
        try:
            row = conn.execute(
                "SELECT data, created_at, last_seen, expires_at "
                "FROM web_sessions WHERE session_hash = ?",
                (session_hash,),
            ).fetchone()
            if row is None:
                return self._new_session()
            if (
                now >= float(row["expires_at"])
                or now - float(row["last_seen"]) >= IDLE_TIMEOUT_SECONDS
            ):
                conn.execute(
                    "DELETE FROM web_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                conn.commit()
                return self._new_session()
            try:
                data = json.loads(row["data"])
            except (TypeError, json.JSONDecodeError):
                conn.execute(
                    "DELETE FROM web_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                conn.commit()
                return self._new_session()
            if not isinstance(data, dict):
                conn.execute(
                    "DELETE FROM web_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                conn.commit()
                return self._new_session()
            return self.session_class(
                data,
                sid=sid,
                created_at=float(row["created_at"]),
            )
        finally:
            conn.close()

    def save_session(
        self, app: Flask, session: SQLiteSession, response: Response
    ) -> None:
        cookie_name = self.get_cookie_name(app)
        sid = session.sid
        session_hash = self._session_hash(app, sid)
        conn = database.get_connection()
        try:
            if not session:
                conn.execute(
                    "DELETE FROM web_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                conn.commit()
                if flask_request.cookies.get(cookie_name):
                    response.delete_cookie(
                        cookie_name,
                        path=self.get_cookie_path(app),
                        domain=self.get_cookie_domain(app),
                        secure=self.get_cookie_secure(app),
                        httponly=self.get_cookie_httponly(app),
                        samesite=self.get_cookie_samesite(app),
                    )
                return

            now = time.time()
            created_at = session.created_at or now
            expires_at = created_at + ABSOLUTE_TIMEOUT_SECONDS
            if now >= expires_at:
                session.clear()
                conn.execute(
                    "DELETE FROM web_sessions WHERE session_hash = ?",
                    (session_hash,),
                )
                conn.commit()
                response.delete_cookie(cookie_name, path=self.get_cookie_path(app))
                return

            conn.execute(
                "DELETE FROM web_sessions WHERE expires_at <= ? OR last_seen <= ?",
                (now, now - IDLE_TIMEOUT_SECONDS),
            )
            conn.execute(
                "INSERT INTO web_sessions "
                "(session_hash, data, created_at, last_seen, expires_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(session_hash) DO UPDATE SET "
                "data = excluded.data, last_seen = excluded.last_seen",
                (
                    session_hash,
                    json.dumps(dict(session), separators=(",", ":")),
                    created_at,
                    now,
                    expires_at,
                ),
            )
            conn.commit()
            max_age = max(
                0,
                min(IDLE_TIMEOUT_SECONDS, int(expires_at - now)),
            )
            response.set_cookie(
                cookie_name,
                sid,
                max_age=max_age,
                path=self.get_cookie_path(app),
                domain=self.get_cookie_domain(app),
                secure=self.get_cookie_secure(app),
                httponly=self.get_cookie_httponly(app),
                samesite=self.get_cookie_samesite(app),
            )
        finally:
            conn.close()

    def regenerate(self, session_obj: SQLiteSession) -> None:
        """Invalidate the previous identifier and rotate to a fresh one."""
        conn = database.get_connection()
        try:
            conn.execute(
                "DELETE FROM web_sessions WHERE session_hash = ?",
                (self._session_hash(current_app, session_obj.sid),),
            )
            conn.commit()
        finally:
            conn.close()
        session_obj.sid = secrets.token_urlsafe(32)
        session_obj.created_at = time.time()
        session_obj.new = True
        session_obj.modified = True

    def fingerprint(self, sid: str) -> str:
        """Return the keyed database fingerprint for a browser session ID."""
        return self._session_hash(current_app, sid)

    def is_active(self, fingerprint: str) -> bool:
        """Return whether a session fingerprint identifies an unexpired session."""
        now = time.time()
        conn = database.get_connection()
        try:
            row = conn.execute(
                "SELECT 1 FROM web_sessions WHERE session_hash = ? "
                "AND expires_at > ? AND last_seen > ?",
                (fingerprint, now, now - IDLE_TIMEOUT_SECONDS),
            ).fetchone()
            return row is not None
        finally:
            conn.close()


def validate_credentials(username: Any, password: Any) -> tuple[str, str]:
    """Validate and normalize values used when provisioning an account."""
    if not isinstance(username, str) or not _USERNAME_PATTERN.fullmatch(
        username.strip()
    ):
        raise ValueError(
            "Username must be 3-64 letters, numbers, dots, underscores or hyphens."
        )
    if (
        not isinstance(password, str)
        or not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH
    ):
        raise ValueError(
            f"Password must contain {MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH} characters."
        )
    return username.strip(), password


def create_user(username: str, password: str, role: str) -> int:
    """Create an account without ever persisting its plaintext password."""
    username, password = validate_credentials(username, password)
    if role not in {"analyst", "admin"}:
        raise ValueError("Role must be analyst or admin.")

    conn = database.get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if role == "admin":
            admin_exists = conn.execute(
                "SELECT 1 FROM web_users WHERE role = 'admin' LIMIT 1"
            ).fetchone()
            if admin_exists:
                raise ValueError(
                    "An admin account already exists; refusing another bootstrap admin."
                )
        cursor = conn.execute(
            "INSERT INTO web_users (username, password_hash, role, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                username,
                generate_password_hash(password, method="scrypt"),
                role,
                time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise ValueError("That username is already provisioned.") from exc
    except ValueError:
        conn.rollback()
        raise
    finally:
        conn.close()


def _find_user(username: str) -> dict[str, Any] | None:
    conn = database.get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, password_hash, role, is_active "
            "FROM web_users WHERE username = ? COLLATE NOCASE",
            (username,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    """Expose only the public identity fields needed by API responses."""
    return {
        "id": int(user["id"]),
        "username": user["username"],
        "role": user["role"],
    }


def current_user() -> dict[str, Any] | None:
    """Return the active database user for this request, if any."""
    cached = getattr(g, "current_user", None)
    if cached is not None:
        return cached
    user_id = flask_session.get("user_id")
    if not isinstance(user_id, int):
        return None

    conn = database.get_connection()
    try:
        row = conn.execute(
            "SELECT id, username, role FROM web_users "
            "WHERE id = ? AND is_active = 1",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        flask_session.clear()
        return None
    user = dict(row)
    g.current_user = user
    return user


def login_required(view: F) -> F:
    """Require an active account before invoking a route."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any):
        user = current_user()
        if user is None:
            logger.warning("authorization_denied endpoint=%s", flask_request.endpoint)
            return (
                jsonify({"status": "error", "message": "Authentication required."}),
                401,
            )
        g.current_user = user
        return view(*args, **kwargs)

    return wrapped  # type: ignore[return-value]


def roles_required(*roles: str) -> Callable[[F], F]:
    """Require an authenticated user with one of the specified roles."""

    def decorate(view: F) -> F:
        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any):
            user = current_user()
            if user is None:
                logger.warning(
                    "authorization_denied endpoint=%s", flask_request.endpoint
                )
                return (
                    jsonify({"status": "error", "message": "Authentication required."}),
                    401,
                )
            if user["role"] not in roles:
                logger.warning(
                    "authorization_forbidden user_id=%s endpoint=%s",
                    user["id"],
                    flask_request.endpoint,
                )
                return jsonify({"status": "error", "message": "Forbidden."}), 403
            g.current_user = user
            return view(*args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorate


def csrf_required(view: F) -> F:
    """Require a session-bound CSRF token for a state-changing request."""

    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any):
        expected = flask_session.get("csrf_token")
        supplied = flask_request.headers.get("X-CSRF-Token", "")
        if (
            not isinstance(expected, str)
            or not supplied
            or not hmac.compare_digest(expected, supplied)
        ):
            logger.warning("csrf_rejected endpoint=%s", flask_request.endpoint)
            return jsonify({"status": "error", "message": "Invalid CSRF token."}), 400
        return view(*args, **kwargs)

    return wrapped  # type: ignore[return-value]


def ensure_csrf_token() -> str:
    """Return the session's CSRF token, generating it when necessary."""
    token = flask_session.get("csrf_token")
    if not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        flask_session["csrf_token"] = token
    return token


def authenticate(username: Any, password: Any) -> dict[str, Any] | None:
    """Verify credentials with a generic result and a dummy-hash timing path."""
    if not isinstance(username, str) or not isinstance(password, str):
        check_password_hash(_DUMMY_PASSWORD_HASH, "invalid")
        return None

    user = _find_user(username.strip())
    encoded_hash = (
        user["password_hash"]
        if user is not None and user["is_active"]
        else _DUMMY_PASSWORD_HASH
    )
    try:
        valid = check_password_hash(encoded_hash, password)
    except (TypeError, ValueError):
        logger.error("authentication_hash_invalid")
        valid = False
    if user is None or not user["is_active"] or not valid:
        return None
    return user


def session_fingerprint() -> str:
    """Return the current request's opaque server-side session fingerprint."""
    interface = current_app.session_interface
    if not isinstance(interface, SQLiteSessionInterface):
        raise TypeError("SQLite server-side session interface is not configured.")
    return interface.fingerprint(flask_session.sid)


def active_session(fingerprint: str) -> bool:
    """Return whether a fingerprint maps to an active server-side session."""
    interface = current_app.session_interface
    if not isinstance(interface, SQLiteSessionInterface):
        raise TypeError("SQLite server-side session interface is not configured.")
    return interface.is_active(fingerprint)
