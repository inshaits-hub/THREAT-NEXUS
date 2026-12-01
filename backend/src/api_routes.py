"""Versioned REST API for authentication and threat-analysis workflows."""

from __future__ import annotations

import ipaddress
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from flask import (
    Blueprint,
    current_app,
    has_app_context,
    jsonify,
    request,
    send_file,
    session,
)
from werkzeug.utils import secure_filename

from . import (
    alert_manager,
    auth,
    copilot,
    database,
    log_parser,
    report_generator,
    scoring,
    threat_detector,
)

api = Blueprint("api", __name__, url_prefix="/api/v1")
_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def get_decay_lambda() -> float:
    """Return the validated decay constant configured for this application."""
    if has_app_context():
        return float(
            current_app.config.get("RISK_DECAY_LAMBDA", scoring.DEFAULT_LAMBDA)
        )
    return threat_detector.validate_decay_lambda(
        os.environ.get("RISK_DECAY_LAMBDA") or scoring.DEFAULT_LAMBDA
    )


def _error(message: str, status: int = 400):
    return jsonify(status="error", message=message), status


def _require_csrf():
    if not auth.csrf_valid():
        return _error("A valid CSRF token is required.", 403)
    return None


def _clean_threat(row: dict) -> dict:
    threat = dict(row)
    raw_factors = threat.get("risk_factors")
    if isinstance(raw_factors, str):
        try:
            raw_factors = json.loads(raw_factors)
        except (json.JSONDecodeError, TypeError):
            raw_factors = []
    threat["risk_factors"] = raw_factors if isinstance(raw_factors, list) else []
    severity = alert_manager.normalize_severity(
        threat.get("severity"), threat.get("risk_score")
    )
    threat["severity"] = severity
    threat["badge"] = alert_manager.badge_for(severity)
    threat["title"] = alert_manager.title_for(threat.get("type"))
    try:
        attempts = max(1, int(threat.get("attempts") or 1))
    except (TypeError, ValueError):
        attempts = 1
    factors = scoring.score_factors(
        attempts=attempts,
        severity=severity,
        honeypot=threat.get("type") == "HONEYPOT_HIT",
        timestamp=threat.get("timestamp"),
        lam=get_decay_lambda(),
    )
    threat["score"] = factors["score"]
    threat["decayed_score"] = factors["decayed_score"]
    threat["score_factors"] = factors
    return threat


@api.get("/auth/csrf")
def csrf():
    session.permanent = True
    return jsonify(csrf_token=auth.csrf_token())


@api.post("/auth/login")
def login():
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True) or {}
    username = payload.get("username")
    password = payload.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return _error("Username and password are required.", 400)
    user = auth.authenticate_user(username, password)
    if user is None:
        return _error("Invalid username or password.", 401)
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["csrf_token"] = auth.csrf_token()
    return jsonify(status="success", user=user)


@api.get("/auth/session")
def session_status():
    user = auth.current_user()
    return jsonify(
        authenticated=user is not None,
        user=user,
        csrf_token=session.get("csrf_token"),
    )


@api.post("/auth/logout")
def logout():
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    session.clear()
    return jsonify(status="success")


@api.get("/health")
def health():
    try:
        conn = database.get_connection()
        conn.execute("SELECT 1").fetchone()
        conn.close()
    except Exception:
        current_app.logger.exception("health_check_failed")
        return jsonify(status="error", database="unavailable"), 503
    return jsonify(status="ok", database="ok")


@api.get("/summary")
@auth.require_auth
def summary():
    return jsonify(database.get_summary())


@api.get("/stats")
@auth.require_auth
def stats():
    threats = [_clean_threat(row) for row in database.get_threats()]
    summary_data = report_generator.build_summary(
        threats=threats,
        counts=database.get_summary(),
    )
    return jsonify(
        severity_counts=summary_data["severity_counts"],
        top_risk_ips=summary_data["top_risk_ips"],
        recent_summaries=database.get_previous_summaries(limit=10),
    )


@api.get("/events")
@auth.require_auth
def events():
    try:
        limit = min(1000, max(1, int(request.args.get("limit", "200"))))
    except ValueError:
        return _error("Limit must be a positive integer.")
    rows = database.get_logs(limit=limit, ip=request.args.get("ip"))
    return jsonify(count=len(rows), events=rows)


@api.get("/threats")
@auth.require_auth
def threats():
    ip = request.args.get("ip")
    severity = request.args.get("severity")
    status = request.args.get("status")
    if severity:
        severity = severity.strip().upper()
        if severity == "MED":
            severity = "MEDIUM"
        if severity not in _SEVERITIES:
            return _error("Severity must be CRITICAL, HIGH, MEDIUM, or LOW.")
    if status:
        status = status.strip().upper()
        if status not in database.VALID_THREAT_STATUSES:
            return _error("Status is invalid.")
    try:
        limit = (
            min(1000, max(1, int(request.args["limit"])))
            if request.args.get("limit")
            else None
        )
    except ValueError:
        return _error("Limit must be a positive integer.")
    rows = database.get_threats(
        ip=ip,
        severity=severity,
        status=status,
        limit=limit,
    )
    return jsonify([_clean_threat(row) for row in rows])


@api.post("/upload")
@auth.require_admin
def upload():
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return _error("A log file is required.")
    filename = secure_filename(uploaded.filename)
    if not filename or Path(filename).suffix.lower() not in {".log", ".txt"}:
        return _error("Unsupported file type. Upload a .log or .txt file.")
    max_bytes = int(current_app.config["MAX_CONTENT_LENGTH"])
    content = uploaded.stream.read(max_bytes + 1)
    if len(content) > max_bytes:
        return _error("Uploaded file exceeds the configured size limit.", 413)
    if not content:
        return _error("Uploaded file is empty.")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _error("Uploaded log file must be UTF-8 encoded.")

    parsed_events = log_parser.parse_text(text)
    raw_threats = threat_detector.detect_threats(
        parsed_events,
        threshold=current_app.config["THRESHOLD"],
        decay_lambda=get_decay_lambda(),
        honeypot_ips=current_app.config["HONEYPOT_IPS"],
    )
    alerts = alert_manager.process_alerts(raw_threats)
    summary_data = report_generator.build_summary(parsed_events, alerts)
    database.store_analysis(parsed_events, alerts, summary_data)
    notifier = current_app.extensions.get("threat_notifier")
    if notifier is not None:
        for alert in alerts:
            notifier(alert)
    return jsonify(
        status="success",
        filename=filename,
        parsed_events=len(parsed_events),
        threats_detected=len(alerts),
    )


@api.patch("/threats/<int:threat_id>")
@auth.require_auth
def update_threat(threat_id: int):
    csrf_error = _require_csrf()
    if csrf_error:
        return csrf_error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        return _error("Provide a status and/or notes value.")
    if set(payload) - {"status", "notes"}:
        return _error("Only status and notes can be updated.")
    status = payload.get("status")
    notes = payload.get("notes")
    if status is not None:
        if not isinstance(status, str) or status.strip().upper() not in (
            database.VALID_THREAT_STATUSES
        ):
            return _error("Status is invalid.")
        status = status.strip().upper()
    if notes is not None:
        if not isinstance(notes, str) or len(notes) > 1000:
            return _error("Notes must be a string of at most 1000 characters.")
    threat = database.update_threat_triage(
        threat_id,
        status=status,
        notes=notes,
    )
    if threat is None:
        return _error("Threat not found.", 404)
    return jsonify(_clean_threat(threat))


@api.get("/export/report")
@auth.require_auth
def export_report():
    fmt = request.args.get("format", "html").strip().lower()
    if fmt not in {"html", "json"}:
        return _error("Report format must be html or json.")
    threats_data = [_clean_threat(row) for row in database.get_threats()]
    summary_data = report_generator.build_summary(
        threats=threats_data,
        counts=database.get_summary(),
    )
    output_dir = Path(current_app.extensions["reports_path"])
    basename = datetime.now(timezone.utc).strftime("report_%Y%m%d_%H%M%S_%f")
    path = report_generator.generate_report(
        summary_data,
        threats_data,
        output_dir=str(output_dir),
        fmt=fmt,
        basename=basename,
    )
    return send_file(
        path,
        as_attachment=True,
        download_name=f"threat-nexus-report.{fmt}",
        mimetype="text/html" if fmt == "html" else "application/json",
    )


@api.get("/copilot/<int:threat_id>")
@auth.require_auth
def copilot_threat(threat_id: int):
    row = database.get_threat(threat_id)
    if row is None:
        return _error("Threat not found.", 404)
    threat = _clean_threat(row)
    playbook = copilot.build_playbook(threat)
    return jsonify(
        threat_id=threat_id,
        threat=threat,
        analysis=playbook["analysis"],
        explanation=playbook["explanation"],
        playbook=playbook["playbook"],
    )


@api.get("/copilot/blocklist")
@auth.require_auth
def copilot_blocklist():
    fmt = request.args.get("format", "json").strip().lower()
    if fmt not in {"json", "ufw"}:
        return _error("Blocklist format must be json or ufw.")
    severity = request.args.get("severity")
    if severity:
        severity = severity.strip().upper()
        if severity == "MED":
            severity = "MEDIUM"
        if severity not in _SEVERITIES:
            return _error("Severity must be CRITICAL, HIGH, MEDIUM, or LOW.")
    rows = [_clean_threat(row) for row in database.get_threats()]
    blocklist = copilot.build_blocklist(rows, min_severity=severity)
    if fmt == "json":
        return jsonify(blocklist)
    data = io.BytesIO(copilot.format_blocklist_script(blocklist).encode("utf-8"))
    return send_file(
        data,
        as_attachment=True,
        download_name="threat-nexus-blocklist.sh",
        mimetype="text/x-shellscript",
    )


@api.get("/hosts/<path:host_ip>")
@auth.require_auth
def host_dossier(host_ip: str):
    try:
        normalized_ip = str(ipaddress.ip_address(host_ip))
    except ValueError:
        return _error("Host must be a valid IP address.")
    rows = [_clean_threat(row) for row in database.get_threats(ip=normalized_ip)]
    event_rows = database.get_logs(limit=1000, ip=normalized_ip)
    if not rows and not event_rows:
        return _error("Host not found.", 404)
    status_counts = {
        status: sum(row.get("status", "OPEN") == status for row in rows)
        for status in database.VALID_THREAT_STATUSES
    }
    blocklist = copilot.build_blocklist(rows)
    return jsonify(
        ip=normalized_ip,
        threat_count=len(rows),
        active_threat_count=sum(
            row.get("status", "OPEN") not in {"RESOLVED", "FALSE_POSITIVE"}
            for row in rows
        ),
        event_count=len(event_rows),
        status_counts=status_counts,
        threats=rows,
        events=event_rows,
        recommended_commands=blocklist["commands"],
    )


def register_routes(application, limiter) -> None:
    """Register API endpoints and apply the login-attempt rate limit."""
    application.register_blueprint(api)
    login_endpoint = "api.login"
    application.view_functions[login_endpoint] = limiter.limit("5 per minute")(
        application.view_functions[login_endpoint]
    )


def register_error_handlers(application) -> None:
    """Return API errors as JSON instead of Flask's default HTML pages."""

    @application.errorhandler(400)
    def bad_request(error):
        return _error(getattr(error, "description", "Bad request."), 400)

    @application.errorhandler(404)
    def not_found(exception):
        if request.path.startswith("/api/"):
            return _error("Not found.", 404)
        return jsonify(status="error", message="Not found."), 404

    @application.errorhandler(405)
    def method_not_allowed(exception):
        return _error("Method not allowed.", 405)

    @application.errorhandler(413)
    def request_too_large(exception):
        return _error("Request is too large.", 413)

    @application.errorhandler(500)
    def internal_error(exception):
        current_app.logger.exception("unhandled_api_error")
        return _error("Internal server error.", 500)
