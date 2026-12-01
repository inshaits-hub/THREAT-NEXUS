"""Versioned API route handlers and registration."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import Flask, Response, current_app, g, jsonify, request, send_file, session
from flask_limiter import Limiter

try:
    from . import (
        alert_manager,
        auth,
        auth_analyzer,
        copilot,
        database,
        log_parser,
        report_generator,
        scoring,
        threat_detector,
    )
except ImportError:  # pragma: no cover - script-style import
    import alert_manager
    import auth
    import auth_analyzer
    import copilot
    import database
    import log_parser
    import report_generator
    import scoring
    import threat_detector

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".log", ".txt"}
EXPORT_FORMATS = {"html", "json"}
SEVERITY_QUERY_VALUES = set(alert_manager.SEVERITY_RANK) | set(
    alert_manager.SEVERITY_ALIASES
)


def _error(message: str, status: int, **extra: Any) -> tuple[Response, int]:
    payload = {"status": "error", "message": message}
    payload.update(extra)
    return jsonify(payload), status


def get_decay_lambda() -> float:
    """Return the configured score decay rate, falling back on invalid values."""
    try:
        value = float(os.environ.get("RISK_DECAY_LAMBDA", scoring.DEFAULT_LAMBDA))
    except (TypeError, ValueError):
        return scoring.DEFAULT_LAMBDA
    return max(0.0, value)


def _login_account_key() -> str:
    """Rate-limit an account without persisting its submitted identifier."""
    payload = request.get_json(silent=True)
    username = payload.get("username", "") if isinstance(payload, dict) else ""
    normalized = username.strip().casefold() if isinstance(username, str) else ""
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def health() -> Response:
    """Return a minimal public service health response."""
    return jsonify(
        {
            "status": "ok",
            "service": "cybersecurity-log-analyzer",
            "timestamp": datetime.now().isoformat(sep=" ", timespec="seconds"),
        }
    )


def csrf_token() -> Response:
    """Create or return the current browser session's CSRF token."""
    return jsonify({"csrf_token": auth.ensure_csrf_token()})


def current_session() -> Response:
    """Return authentication status without revealing session credentials."""
    user = auth.current_user()
    if user is None:
        return jsonify({"authenticated": False})
    return jsonify({"authenticated": True, "user": auth.public_user(user)})


def login() -> tuple[Response, int] | Response:
    """Validate credentials and rotate the authenticated session."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error("A JSON username and password are required.", 400)
    user = auth.authenticate(body.get("username"), body.get("password"))
    if user is None:
        logger.warning("authentication_failed")
        return _error("Invalid username or password.", 401)

    session.clear()
    session_interface = current_app.session_interface
    if not isinstance(session_interface, auth.SQLiteSessionInterface):
        raise TypeError("SQLite server-side session interface is not configured.")
    session_interface.regenerate(session)
    session["user_id"] = int(user["id"])
    auth.ensure_csrf_token()
    logger.info("authentication_succeeded user_id=%s", user["id"])
    return jsonify({"authenticated": True, "user": auth.public_user(user)})


@auth.login_required
@auth.csrf_required
def logout() -> Response:
    """Invalidate the server-side session and its associated live sockets."""
    fingerprint = auth.session_fingerprint()
    current_app.extensions["disconnect_session_sockets"](fingerprint)
    user_id = g.current_user["id"]
    session.clear()
    logger.info("authentication_logged_out user_id=%s", user_id)
    return jsonify({"authenticated": False})


@auth.roles_required("analyst", "admin")
def summary() -> Response:
    """Return dashboard summary counters."""
    return jsonify(database.get_summary())


@auth.roles_required("analyst", "admin")
def stats() -> Response:
    """Return dashboard severity and risk statistics."""
    rows = database.get_threats()
    return jsonify(
        {
            "severity_counts": alert_manager.severity_counts(rows),
            "top_risk_ips": report_generator.build_summary(
                threats=rows, counts=database.get_summary()
            )["top_risk_ips"],
            "recent_summaries": database.get_previous_summaries(10),
        }
    )


@auth.roles_required("admin")
@auth.csrf_required
def upload() -> tuple[Response, int] | Response:
    """Parse, analyze, and transactionally persist one uploaded log file."""
    if "file" not in request.files:
        return _error(
            'Missing log file: send multipart/form-data with a "file" field.', 400
        )
    file = request.files["file"]
    filename = file.filename or ""
    if not filename:
        return _error("Empty filename.", 400)
    suffix = Path(filename).suffix.lower()
    if suffix not in ALLOWED_EXTENSIONS:
        return _error(
            f"Unsupported file type '{suffix or filename}'. "
            f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}",
            400,
        )

    raw = file.read()
    if not raw:
        return _error("Uploaded file is empty.", 400)
    text = raw.decode("utf-8", errors="replace")
    parsed_events = log_parser.parse_text(text)
    detected_threats = threat_detector.detect_threats(
        parsed_events,
        threshold=current_app.config["THRESHOLD"],
        decay_lambda=current_app.config["RISK_DECAY_LAMBDA"],
        honeypot_ips=current_app.config["HONEYPOT_IPS"],
    )
    alerts = alert_manager.process_alerts(detected_threats)
    analysis = report_generator.build_summary(parsed_events, alerts)

    database.store_analysis(parsed_events, alerts, analysis)

    notifier = current_app.extensions["threat_notifier"]
    for alert in alerts:
        notifier(alert)

    auth_stats = auth_analyzer.analyze_authentication(parsed_events)
    riskiest = analysis["top_risk_ips"][0] if analysis["top_risk_ips"] else None
    return (
        jsonify(
            {
                "status": "success",
                "filename": filename,
                "parsed_events": len(parsed_events),
                "threats_detected": len(alerts),
                "severity_counts": analysis["severity_counts"],
                "high_risk_accounts": [
                    account["user"] for account in auth_stats["high_risk_accounts"]
                ],
                "riskiest_ip": riskiest,
                "message": (
                    "No parseable log lines found."
                    if not parsed_events
                    else f"Analyzed {len(parsed_events)} events, {len(alerts)} alerts."
                ),
            }
        ),
        200,
    )


@auth.roles_required("analyst", "admin")
def threats() -> Response | tuple[Response, int]:
    """Return stored threats with normalized severity and explainable scores."""
    ip = request.args.get("ip", type=str)
    severity = request.args.get("severity", type=str)
    limit = request.args.get("limit", default=None, type=int)

    if severity:
        token = severity.strip().upper()
        if token not in SEVERITY_QUERY_VALUES:
            return _error(
                "Invalid severity. Use CRITICAL, HIGH, MED/MEDIUM or LOW.", 400
            )
        severity = alert_manager.normalize_severity(token)

    rows = database.get_threats(ip=ip, severity=severity, limit=limit)
    payload = []
    for row in rows:
        canonical = alert_manager.normalize_severity(
            row.get("severity"), row.get("risk_score")
        )
        try:
            attempts = max(1, int(row.get("attempts") or 1))
        except (TypeError, ValueError):
            attempts = 1
        try:
            risk_factors = json.loads(row.get("risk_factors") or "[]")
        except (TypeError, ValueError):
            risk_factors = []

        factors = scoring.score_factors(
            attempts=attempts,
            severity=canonical,
            honeypot=str(row.get("type")) == "HONEYPOT_HIT",
            timestamp=row.get("timestamp"),
            lam=get_decay_lambda(),
        )
        payload.append(
            {
                "id": row.get("id"),
                "type": row.get("type"),
                "ip": row.get("ip"),
                "severity": canonical,
                "badge": alert_manager.badge_for(canonical),
                "title": alert_manager.title_for(row.get("type")),
                "details": row.get("details"),
                "path": row.get("path"),
                "timestamp": row.get("timestamp"),
                "risk_score": row.get("risk_score"),
                "risk_factors": risk_factors,
                "attempts": attempts,
                "score": factors["score"],
                "decayed_score": factors["decayed_score"],
                "score_factors": factors,
            }
        )
    return jsonify(payload)


@auth.roles_required("analyst", "admin")
def threat_playbook(threat_id: int) -> Response | tuple[Response, int]:
    """Return analysis and review-only remediation for one stored threat."""
    row = database.get_threat(threat_id)
    if row is None:
        return _error(f"Threat {threat_id} not found.", 404)
    return jsonify({"threat_id": threat_id, **copilot.build_playbook(row)})


@auth.roles_required("analyst", "admin")
def export_report() -> Response | tuple[Response, int]:
    """Generate and return an HTML or JSON threat report."""
    fmt = (request.args.get("format") or "html").strip().lower()
    if fmt not in EXPORT_FORMATS:
        return _error("Invalid format. Use ?format=html or ?format=json.", 400)

    threats_data = database.get_threats()
    counts = database.get_summary()
    report_data = report_generator.build_summary(threats=threats_data, counts=counts)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    basename = f"report_{stamp}_{uuid.uuid4().hex[:6]}"
    output_path = report_generator.generate_report(
        report_data,
        threats_data,
        output_dir=str(current_app.extensions["reports_path"]),
        fmt=fmt,
        basename=basename,
    )
    return send_file(
        output_path,
        as_attachment=True,
        download_name=Path(output_path).name,
        mimetype="text/html" if fmt == "html" else "application/json",
    )


@auth.roles_required("analyst", "admin")
def events() -> Response:
    """Return recent parsed events."""
    limit = request.args.get("limit", default=200, type=int)
    ip = request.args.get("ip", type=str)
    rows = database.get_logs(limit=limit or None, ip=ip)
    return jsonify({"count": len(rows), "events": rows})


def register_routes(app: Flask, limiter: Limiter) -> None:
    """Register the versioned API routes with their existing access controls."""
    app.add_url_rule("/api/v1/health", endpoint="health", view_func=health)
    app.add_url_rule("/api/v1/auth/csrf", endpoint="csrf_token", view_func=csrf_token)
    app.add_url_rule(
        "/api/v1/auth/session",
        endpoint="current_session",
        view_func=current_session,
    )

    login_view = limiter.limit(os.environ.get("LOGIN_RATE_LIMIT", "10 per minute"))(
        limiter.limit(
            os.environ.get("LOGIN_ACCOUNT_RATE_LIMIT", "10 per minute"),
            key_func=_login_account_key,
        )(auth.csrf_required(login))
    )
    app.add_url_rule(
        "/api/v1/auth/login",
        endpoint="login",
        view_func=login_view,
        methods=["POST"],
    )
    app.add_url_rule(
        "/api/v1/auth/logout",
        endpoint="logout",
        view_func=logout,
        methods=["POST"],
    )
    app.add_url_rule("/api/v1/summary", endpoint="summary", view_func=summary)
    app.add_url_rule("/api/v1/stats", endpoint="stats", view_func=stats)

    upload_view = limiter.limit(os.environ.get("UPLOAD_RATE_LIMIT", "30 per minute"))(
        upload
    )
    app.add_url_rule(
        "/api/v1/upload",
        endpoint="upload",
        view_func=upload_view,
        methods=["POST"],
    )
    app.add_url_rule("/api/v1/threats", endpoint="threats", view_func=threats)

    playbook_view = limiter.limit(
        os.environ.get("COPILOT_RATE_LIMIT", "60 per minute")
    )(threat_playbook)
    app.add_url_rule(
        "/api/v1/copilot/<int:threat_id>",
        endpoint="threat_playbook",
        view_func=playbook_view,
    )
    report_view = limiter.limit(os.environ.get("REPORT_RATE_LIMIT", "20 per minute"))(
        export_report
    )
    app.add_url_rule(
        "/api/v1/export/report",
        endpoint="export_report",
        view_func=report_view,
    )
    app.add_url_rule("/api/v1/events", endpoint="events", view_func=events)


def register_error_handlers(app: Flask) -> None:
    """Register safe JSON handlers for common API errors."""
    app.register_error_handler(404, not_found)
    app.register_error_handler(405, method_not_allowed)
    app.register_error_handler(413, payload_too_large)
    app.register_error_handler(429, rate_limit_exceeded)
    app.register_error_handler(500, server_error)


def not_found(_error_obj: Exception) -> tuple[Response, int]:
    """Return a non-revealing JSON response for an unknown route."""
    return _error("Endpoint not found.", 404)


def method_not_allowed(_error_obj: Exception) -> tuple[Response, int]:
    """Return a non-revealing JSON response for an unsupported method."""
    return _error("Method not allowed for this endpoint.", 405)


def payload_too_large(_error_obj: Exception) -> tuple[Response, int]:
    """Return a JSON response with the configured upload-size limit."""
    limit_mb = current_app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
    return _error(f"File too large. Maximum upload size is {limit_mb} MB.", 413)


def rate_limit_exceeded(_error_obj: Exception) -> tuple[Response, int]:
    """Return a safe JSON rate-limit response."""
    return _error("Rate limit exceeded. Please slow down and try again later.", 429)


def server_error(_error_obj: Exception) -> tuple[Response, int]:
    """Return a generic JSON response without exposing internal details."""
    return _error("Internal server error.", 500)
