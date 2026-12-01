"""Flask application factory and security integration.

The route handlers live in :mod:`api_routes`; this module configures shared
services, browser security, decoys, and authenticated Socket.IO delivery.
"""

from __future__ import annotations

import atexit
import ipaddress
import logging
import os
import sys
import threading
from collections.abc import Callable
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, current_app, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_socketio import SocketIO

try:
    from . import (
        alert_manager,
        api_routes,
        auth,
        copilot,
        database,
        honeypot,
        scoring,
        ssh_decoy,
        threat_detector,
    )
except ImportError:  # pragma: no cover - script-style import
    BACKEND_PATH = str(Path(__file__).resolve().parent.parent)
    if BACKEND_PATH not in sys.path:
        sys.path.insert(0, BACKEND_PATH)
    from src import (
        alert_manager,
        api_routes,
        auth,
        copilot,
        database,
        honeypot,
        scoring,
        ssh_decoy,
        threat_detector,
    )

logger = logging.getLogger(__name__)

DEFAULT_CORS_ORIGINS = (
    "http://localhost:3000,http://127.0.0.1:3000,"
    "http://localhost:5000,http://127.0.0.1:5000"
)
CORS_METHODS = ("GET", "POST", "PATCH", "OPTIONS")
CORS_HEADERS = ("Content-Type", "X-CSRF-Token")
INSECURE_SECRET_KEYS = {"", "dev-secret", "change-me-in-production"}

socketio = SocketIO(async_mode="threading")


def _normalize_origin(origin: str) -> str:
    """Return a canonical HTTP(S) origin or reject malformed configuration."""
    if not origin or origin != origin.strip() or origin.lower() in {"null", "*"}:
        raise ValueError("CORS origins must be explicit HTTP(S) origins.")
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname
        origin_port = parsed.port
    except ValueError as exc:
        raise ValueError("CORS origin contains an invalid host or port.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError("CORS origins must contain only scheme, host, and port.")
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("CORS origins must contain only scheme, host, and port.")

    hostname = hostname.rstrip(".").lower()
    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("CORS origin contains an invalid hostname.") from exc
    if not hostname:
        raise ValueError("CORS origin contains an invalid hostname.")
    try:
        ipaddress.ip_address(hostname)
    except ValueError as exc:
        labels = hostname.split(".")
        if len(hostname) > 253 or any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isalnum() or character == "-" for character in label)
            for label in labels
        ):
            raise ValueError("CORS origin contains an invalid hostname.") from exc
    if ":" in hostname:
        hostname = f"[{hostname}]"
    default_port = 80 if parsed.scheme.lower() == "http" else 443
    port_suffix = (
        f":{origin_port}"
        if origin_port is not None and origin_port != default_port
        else ""
    )
    return f"{parsed.scheme.lower()}://{hostname}{port_suffix}"


def _configured_origins() -> list[str]:
    """Normalize and deduplicate configured browser origins."""
    configured = os.environ.get("CORS_ALLOWED_ORIGINS", DEFAULT_CORS_ORIGINS)
    origins = []
    for candidate in configured.split(","):
        candidate = candidate.strip()
        if candidate:
            normalized = _normalize_origin(candidate)
            if normalized not in origins:
                origins.append(normalized)
    return origins


def _production_storage_uri() -> str:
    """Require shared rate-limit storage when running in production."""
    storage_uri = os.environ.get("RATELIMIT_STORAGE_URI", "memory://").strip()
    if os.environ.get("FLASK_ENV") == "production" and not storage_uri.startswith(
        ("redis://", "rediss://")
    ):
        raise RuntimeError(
            "RATELIMIT_STORAGE_URI must use Redis in production; "
            "memory:// is only suitable for development and tests."
        )
    return storage_uri


def _configure_application(application: Flask) -> None:
    """Validate environment-backed settings and configure Flask security."""
    secret = os.environ.get("SECRET_KEY", "dev-secret")
    production = os.environ.get("FLASK_ENV") == "production"
    if production and (
        secret.strip() in INSECURE_SECRET_KEYS or len(secret.encode("utf-8")) < 32
    ):
        raise RuntimeError(
            "SECRET_KEY must contain at least 32 bytes of non-placeholder "
            "entropy when FLASK_ENV=production"
        )

    application.config.update(
        SECRET_KEY=secret,
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", "16")) * 1024 * 1024,
        THRESHOLD=int(os.environ.get("ANALYSIS_THRESHOLD", "5")),
        RISK_DECAY_LAMBDA=threat_detector.validate_decay_lambda(
            os.environ.get("RISK_DECAY_LAMBDA") or threat_detector.DEFAULT_DECAY_LAMBDA
        ),
        HONEYPOT_IPS=threat_detector.parse_honeypot_ips(
            os.environ.get("HONEYPOT_IPS", "")
        ),
        CORS_ALLOWED_ORIGINS=_configured_origins(),
        RATELIMIT_STORAGE_URI=_production_storage_uri(),
        SESSION_COOKIE_NAME="threatnexus_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=production,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_IDLE_TIMEOUT_SECONDS=auth.IDLE_TIMEOUT_SECONDS,
        SESSION_ABSOLUTE_TIMEOUT_SECONDS=auth.ABSOLUTE_TIMEOUT_SECONDS,
        PERMANENT_SESSION_LIFETIME=timedelta(seconds=auth.IDLE_TIMEOUT_SECONDS),
        JSON_SORT_KEYS=False,
    )


def _configure_storage(
    application: Flask,
    db_path: str | os.PathLike[str] | None,
    reports_dir: str | os.PathLike[str] | None,
) -> None:
    """Initialize persistence and retain the resolved report directory."""
    if db_path is not None:
        database.set_db_path(db_path)
    database.init_db()
    application.session_interface = auth.SQLiteSessionInterface()

    reports_path = (
        Path(reports_dir)
        if reports_dir
        else database.resolve_path(os.environ.get("REPORTS_DIR", "reports"))
    )
    reports_path.mkdir(parents=True, exist_ok=True)
    application.extensions["reports_path"] = reports_path


def _configure_limiter(application: Flask) -> Limiter:
    """Attach the configured request limiter to the Flask application."""
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri=application.config["RATELIMIT_STORAGE_URI"],
        default_limits=[],
        headers_enabled=True,
    )
    limiter.init_app(application)
    return limiter


def _disconnect_session_sockets(fingerprint: str) -> None:
    """Disconnect every live socket associated with one server-side session."""
    registry = current_app.extensions["auth_sockets"]
    with registry["lock"]:
        socket_ids = list(registry["sessions"].pop(fingerprint, set()))
    server = socketio.server
    if server is not None:
        for socket_id in socket_ids:
            server.disconnect(socket_id, namespace="/")


@socketio.on("connect")
def _authenticate_socket(_auth_payload: Any = None) -> bool | None:
    """Accept Socket.IO connections only for authenticated sessions."""
    _ = _auth_payload
    if auth.current_user() is None:
        logger.warning("socket_connection_denied")
        return False
    fingerprint = auth.session_fingerprint()
    registry = current_app.extensions["auth_sockets"]
    with registry["lock"]:
        registry["sessions"].setdefault(fingerprint, set()).add(request.sid)
    return None


@socketio.on("disconnect")
def _remove_socket() -> None:
    """Remove a disconnected socket from its session registry entry."""
    fingerprint = auth.session_fingerprint()
    registry = current_app.extensions["auth_sockets"]
    with registry["lock"]:
        socket_ids = registry["sessions"].get(fingerprint)
        if socket_ids is not None:
            socket_ids.discard(request.sid)
            if not socket_ids:
                registry["sessions"].pop(fingerprint, None)


def _configure_socketio(application: Flask) -> None:
    """Attach authenticated Socket.IO support to the Flask application."""
    application.extensions["auth_sockets"] = {
        "lock": threading.RLock(),
        "sessions": {},
    }
    application.extensions["socketio"] = socketio
    application.extensions["disconnect_session_sockets"] = _disconnect_session_sockets
    socketio.init_app(
        application,
        cors_allowed_origins=application.config["CORS_ALLOWED_ORIGINS"],
        manage_session=False,
    )


def _configure_security_headers(application: Flask) -> None:
    """Apply CORS, cache and browser security headers to each response."""

    @application.after_request
    def apply_security_headers(response):
        origin = request.headers.get("Origin")
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
            if origin:
                response.vary.add("Origin")
                try:
                    allowed_origin = _normalize_origin(origin)
                except ValueError:
                    allowed_origin = None
                if allowed_origin in application.config["CORS_ALLOWED_ORIGINS"]:
                    response.headers["Access-Control-Allow-Origin"] = allowed_origin
                    response.headers["Access-Control-Allow-Credentials"] = "true"
                    response.headers["Access-Control-Allow-Methods"] = ", ".join(
                        CORS_METHODS
                    )
                    response.headers["Access-Control-Allow-Headers"] = ", ".join(
                        CORS_HEADERS
                    )
                    response.headers["Access-Control-Max-Age"] = "600"

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=()"
        )
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response


def _emit_threat(application: Flask, threat: dict[str, Any]) -> None:
    """Stream one alert with its explainable score and Copilot summary."""
    try:
        attempts = max(1, int(threat.get("attempts") or threat.get("occurrences") or 1))
    except (TypeError, ValueError):
        attempts = 1
    factors = scoring.score_factors(
        attempts=attempts,
        severity=alert_manager.normalize_severity(
            threat.get("severity"), threat.get("risk_score")
        ),
        honeypot=str(threat.get("type")) == "HONEYPOT_HIT",
        timestamp=threat.get("timestamp"),
        lam=api_routes.get_decay_lambda(),
    )
    payload = dict(threat)
    payload["score"] = factors["score"]
    payload["decayed_score"] = factors["decayed_score"]
    payload["score_factors"] = factors
    payload["copilot"] = {
        "explanation": copilot.explain(threat),
        "commands": copilot.remediate(threat)["commands"],
    }
    with application.app_context():
        registry = application.extensions["auth_sockets"]
        with registry["lock"]:
            sessions = {
                fingerprint: list(socket_ids)
                for fingerprint, socket_ids in registry["sessions"].items()
            }
        for fingerprint, socket_ids in sessions.items():
            if not auth.active_session(fingerprint):
                _disconnect_session_sockets(fingerprint)
                continue
            for socket_id in socket_ids:
                socketio.emit("threat_alert", payload, to=socket_id)


def _register_decoys(
    application: Flask, notifier: Callable[[dict[str, Any]], None]
) -> None:
    """Register isolated HTTP decoys and start the optional SSH listener."""
    application.extensions["threat_notifier"] = notifier
    application.register_blueprint(honeypot.create_honeypot_blueprint())

    def record_ssh_decoy_hit(ip: str, decoy_port: int) -> None:
        honeypot.record_honeypot_hit(
            ip=ip,
            details=f"TCP connection to SSH decoy port {decoy_port} from {ip}",
            notify=notifier,
        )

    listener = ssh_decoy.start_from_env(record_ssh_decoy_hit)
    if listener is not None:
        application.extensions["ssh_decoy"] = listener
        atexit.register(listener.stop)


def create_app(
    db_path: str | os.PathLike[str] | None = None,
    reports_dir: str | os.PathLike[str] | None = None,
) -> Flask:
    """Create, configure, and return the Flask application."""
    application = Flask(__name__)
    _configure_application(application)
    _configure_storage(application, db_path, reports_dir)
    limiter = _configure_limiter(application)
    _configure_socketio(application)
    _register_decoys(application, partial(_emit_threat, application))
    _configure_security_headers(application)
    api_routes.register_routes(application, limiter)
    api_routes.register_error_handlers(application)
    return application


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_ENV", "development") == "development"
    if debug and host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            f"[warn] HOST={host} is not loopback: starting without the "
            "debugger/reloader. Set FLASK_ENV=production for networked use.",
            file=sys.stderr,
        )
        debug = False
    if socketio is not None:
        socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)
    else:
        app.run(host=host, port=port, debug=debug)
