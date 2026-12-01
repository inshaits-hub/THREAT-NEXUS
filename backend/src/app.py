"""Flask REST API controller.

Endpoints (base URL ``http://localhost:5000``):

==========================  ==============================================
``GET  /api/v1/summary``    metric counters for the dashboard
``POST /api/v1/upload``     ingest a ``.log``/``.txt`` file and analyze it
``GET  /api/v1/threats``    stored alerts, filterable by ``ip``/``severity``
``GET  /api/v1/export/report``  downloadable HTML/JSON report from ``reports/``
==========================  ==============================================

Real-time: every threat saved by ``/api/v1/upload`` is also pushed to
connected dashboards as a Socket.IO ``threat_alert`` event.

Core analysis stays in the pure modules; this file only orchestrates them.
"""

from __future__ import annotations

import atexit
import hmac
import json
import logging
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, current_app, jsonify, request, send_file
from flask_socketio import SocketIO
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

try:  # package import
    from . import (
        alert_manager,
        auth_analyzer,
        copilot,
        database,
        honeypot,
        log_parser,
        report_generator,
        scoring,
        ssh_decoy,
        threat_detector,
    )
except ImportError:  # script import (``python src/app.py``)
    import alert_manager
    import auth_analyzer
    import copilot
    import database
    import honeypot
    import log_parser
    import report_generator
    import scoring
    import ssh_decoy
    import threat_detector

logger = logging.getLogger(__name__)

ALLOWED_EXTENSIONS = {".log", ".txt"}
EXPORT_FORMATS = {"html", "json"}
SEVERITY_QUERY_VALUES = set(alert_manager.SEVERITY_RANK) | set(
    alert_manager.SEVERITY_ALIASES
)

# Real-time channel. "threading" mode needs no extra server library and works
# on Windows, with the Flask dev server and with gunicorn's gthread worker.
# CORS defaults to open because the dashboard and API can live on different
# origins; set SOCKETIO_ALLOWED_ORIGINS to restrict it.
socketio = SocketIO(
    cors_allowed_origins=os.environ.get("SOCKETIO_ALLOWED_ORIGINS") or "*",
    async_mode="threading",
)


def _extract_bearer_or_key(headers, auth_payload=None) -> str:
    if isinstance(auth_payload, dict) and auth_payload.get("token"):
        return str(auth_payload["token"]).strip()
    auth_header = headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return str(headers.get("X-API-Key", "")).strip()


@socketio.on("connect")
def _on_socketio_connect(auth=None):
    expected = current_app.config.get("API_AUTH_TOKEN", "")
    if not expected:
        return True
    provided = _extract_bearer_or_key(request.headers, auth_payload=auth)
    return bool(provided and hmac.compare_digest(provided, expected))


def _error(message: str, status: int, **extra):
    payload = {"status": "error", "message": message}
    payload.update(extra)
    return jsonify(payload), status


def _decay_lambda() -> float:
    """λ for score decay; env ``RISK_DECAY_LAMBDA`` overrides the default."""
    try:
        value = float(os.environ.get("RISK_DECAY_LAMBDA", scoring.DEFAULT_LAMBDA))
    except (TypeError, ValueError):
        return scoring.DEFAULT_LAMBDA
    return max(0.0, value)


INSECURE_SECRET_KEYS = {"", "dev-secret", "change-me-in-production"}


def create_app(db_path=None, reports_dir=None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)  # pylint: disable=redefined-outer-name
    secret = os.environ.get("SECRET_KEY", "dev-secret")
    if (
        os.environ.get("FLASK_ENV") == "production"
        and secret.strip() in INSECURE_SECRET_KEYS
    ):
        raise RuntimeError(
            "SECRET_KEY must be set to a real value when FLASK_ENV=production"
        )
    app.config.update(
        SECRET_KEY=secret,
        MAX_CONTENT_LENGTH=int(os.environ.get("MAX_UPLOAD_MB", "16")) * 1024 * 1024,
        THRESHOLD=int(os.environ.get("ANALYSIS_THRESHOLD", "5")),
        # Hourly decay of risk scores (default: 24h half-life); 0 disables decay.
        RISK_DECAY_LAMBDA=threat_detector.validate_decay_lambda(
            os.environ.get("RISK_DECAY_LAMBDA") or threat_detector.DEFAULT_DECAY_LAMBDA
        ),
        HONEYPOT_IPS=threat_detector.parse_honeypot_ips(
            os.environ.get("HONEYPOT_IPS", "")
        ),
        JSON_SORT_KEYS=False,
        API_AUTH_TOKEN=os.environ.get("API_AUTH_TOKEN", "").strip(),
    )

    report_retention = max(1, int(os.environ.get("REPORT_RETENTION", "20")))
    raw_cors = os.environ.get("CORS_ALLOWED_ORIGINS", "*").strip()
    allowed_cors_origins = (
        None
        if not raw_cors or raw_cors == "*"
        else {o.strip() for o in raw_cors.split(",") if o.strip()}
    )
    raw_sio = os.environ.get("SOCKETIO_ALLOWED_ORIGINS", "*").strip()
    sio_origins = (
        "*"
        if not raw_sio or raw_sio == "*"
        else [o.strip() for o in raw_sio.split(",") if o.strip()]
    )

    # ------------------------------------------------------ Rate limiting
    # IP-based limits protect expensive endpoints from request flooding.
    # Use shared storage (e.g. Redis) for multi-worker production deployments.
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
        default_limits=[],
        headers_enabled=True,
    )
    limiter.init_app(app)

    if db_path is not None:
        database.set_db_path(db_path)
    database.init_db()

    reports_path = (
        Path(reports_dir)
        if reports_dir
        else database.resolve_path(os.environ.get("REPORTS_DIR", "reports"))
    )
    reports_path.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------- Socket.IO
    # Single module-level instance (shared by the app factory and tests);
    # create_app attaches it below with init_app. Every new alert becomes a
    # 'threat_alert' event.
    app.extensions["socketio"] = socketio

    def _emit_threat(threat: dict) -> None:
        """Stream one alert with its explainable score + copilot summary."""
        if socketio is None:
            return
        try:
            attempts = max(
                1, int(threat.get("attempts") or threat.get("occurrences") or 1)
            )
        except (TypeError, ValueError):
            attempts = 1
        factors = scoring.score_factors(
            attempts=attempts,
            severity=alert_manager.normalize_severity(
                threat.get("severity"), threat.get("risk_score")
            ),
            honeypot=str(threat.get("type")) == "HONEYPOT_HIT",
            timestamp=threat.get("timestamp"),
            lam=_decay_lambda(),
        )
        payload = dict(threat)
        payload["score"] = factors["score"]
        payload["decayed_score"] = factors["decayed_score"]
        payload["score_factors"] = factors
        payload["copilot"] = {
            "explanation": copilot.explain(threat),
            "commands": copilot.remediate(threat)["commands"],
        }
        socketio.emit("threat_alert", payload)

    # The decoy blueprint looks this up per request (spec 4.4).
    app.extensions["threat_notifier"] = _emit_threat
    # Attach the real-time layer to this app.
    socketio.init_app(app, cors_allowed_origins=sio_origins)

    # ------------------------------------------------------------- API auth
    @app.before_request
    def enforce_api_auth():
        expected = app.config.get("API_AUTH_TOKEN", "")
        if not expected or request.method == "OPTIONS":
            return None
        if not request.path.startswith("/api/v1/"):
            return None
        if request.path == "/api/v1/health":
            return None
        if request.endpoint and request.endpoint.startswith("honeypot."):
            return None
        provided = _extract_bearer_or_key(request.headers)
        if not provided or not hmac.compare_digest(provided, expected):
            return _error(
                "Unauthorized. Provide a valid Bearer token or X-API-Key.", 401
            )
        return None

    # ------------------------------------------------------------------ CORS
    @app.after_request
    def add_cors_headers(response):
        if allowed_cors_origins is None:
            response.headers["Access-Control-Allow-Origin"] = "*"
        else:
            origin = request.headers.get("Origin", "")
            if origin in allowed_cors_origins:
                response.headers["Access-Control-Allow-Origin"] = origin
                response.headers.add("Vary", "Origin")
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-API-Key"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
        return response

    # ------------------------------------------------------ honeypot decoys
    # Isolated blueprint: 10 decoy routes (12 paths incl. slash variants).
    # Path sets are disjoint from the real routes below; tests enforce it.
    app.register_blueprint(honeypot.create_honeypot_blueprint())

    # ---------------------------------------------------------- SSH decoy
    # Opt-in trap (SSH_DECOY_ENABLED=1): records a hit, never executes.
    def _ssh_decoy_hit(ip: str, port: int) -> None:  # pylint: disable=redefined-outer-name
        honeypot.record_honeypot_hit(
            ip=ip,
            details=f"TCP connection to SSH decoy port {port} from {ip}",
            notify=_emit_threat,
        )

    ssh_listener = ssh_decoy.start_from_env(_ssh_decoy_hit)
    if ssh_listener is not None:
        app.extensions["ssh_decoy"] = ssh_listener
        atexit.register(ssh_listener.stop)

    # --------------------------------------------------------------- health
    @app.get("/api/v1/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "service": "cybersecurity-log-analyzer",
                "database": str(database.get_db_path()),
                "reports_dir": str(reports_path),
                "timestamp": datetime.now().isoformat(sep=" ", timespec="seconds"),
            }
        )

    # -------------------------------------------------------------- summary
    @app.get("/api/v1/summary")
    def summary():
        return jsonify(database.get_summary())

    # ----------------------------------------------------------------- stats
    @app.get("/api/v1/stats")
    def stats():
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

    # --------------------------------------------------------------- upload
    @app.post("/api/v1/upload")
    @limiter.limit(os.environ.get("UPLOAD_RATE_LIMIT", "30 per minute"))
    def upload():
        if "file" not in request.files:
            return _error('Missing log file: send multipart/form-data with a "file" field.', 400)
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

        events = log_parser.parse_text(text)
        threats = threat_detector.detect_threats(
            events,
            threshold=app.config["THRESHOLD"],
            decay_lambda=app.config["RISK_DECAY_LAMBDA"],
            honeypot_ips=app.config["HONEYPOT_IPS"],
        )
        alerts = alert_manager.process_alerts(threats)
        analysis = report_generator.build_summary(events, alerts)

        # One transaction: logs, threats and the summary snapshot land together or not at all.
        conn = database.get_connection()
        try:
            database.insert_logs(events, conn=conn)
            database.insert_threats(alerts, conn=conn)
            database.save_summary(analysis, conn=conn)
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

        for alert in alerts:
            _emit_threat(alert)

        auth_stats = auth_analyzer.analyze_authentication(events)
        riskiest = analysis["top_risk_ips"][0] if analysis["top_risk_ips"] else None

        return (
            jsonify(
                {
                    "status": "success",
                    "filename": filename,
                    "parsed_events": len(events),
                    "threats_detected": len(alerts),
                    "severity_counts": analysis["severity_counts"],
                    "high_risk_accounts": [
                        account["user"] for account in auth_stats["high_risk_accounts"]
                    ],
                    "riskiest_ip": riskiest,
                    "message": (
                        "No parseable log lines found."
                        if not events
                        else f"Analyzed {len(events)} events, {len(alerts)} alerts."
                    ),
                }
            ),
            200,
        )

        # -------------------------------------------------------------- threats
    @app.get("/api/v1/threats")
    def threats():
        ip = request.args.get("ip", type=str)
        severity = request.args.get("severity", type=str)
        status = request.args.get("status", type=str)
        limit = request.args.get("limit", default=None, type=int)

        if severity:
            token = severity.strip().upper()
            if token not in SEVERITY_QUERY_VALUES:
                return _error(
                    "Invalid severity. Use CRITICAL, HIGH, MED/MEDIUM or LOW.", 400
                )
            severity = alert_manager.normalize_severity(token)

        if status:
            status_token = status.strip().upper()
            if status_token not in database.VALID_THREAT_STATUSES:
                allowed = ", ".join(database.VALID_THREAT_STATUSES)
                return _error(f"Invalid status. Use {allowed}.", 400)
            status = status_token

        rows = database.get_threats(ip=ip, severity=severity, status=status, limit=limit)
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
                lam=_decay_lambda(),
            )

            row_status = str(row.get("status") or database.DEFAULT_THREAT_STATUS).upper()
            if row_status not in database.VALID_THREAT_STATUSES:
                row_status = database.DEFAULT_THREAT_STATUS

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
                    "status": row_status,
                    "notes": row.get("notes") or "",
                    "updated_at": row.get("updated_at"),
                }
            )

        return jsonify(payload)

    @app.patch("/api/v1/threats/<int:threat_id>")
    def update_threat_triage(threat_id: int):
        """Update analyst triage status and/or notes for one threat."""
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return _error("JSON request body is required.", 400)

        has_status = "status" in body and body["status"] is not None
        has_notes = "notes" in body and body["notes"] is not None
        if not has_status and not has_notes:
            return _error("Provide 'status' and/or 'notes' to update.", 400)

        next_status = None
        if has_status:
            if not isinstance(body["status"], str):
                return _error("Field 'status' must be a string.", 400)
            token = body["status"].strip().upper()
            if token not in database.VALID_THREAT_STATUSES:
                allowed = ", ".join(database.VALID_THREAT_STATUSES)
                return _error(f"Invalid status. Use {allowed}.", 400)
            next_status = token

        next_notes = None
        if has_notes:
            if not isinstance(body["notes"], str):
                return _error("Field 'notes' must be a string.", 400)
            cleaned = "".join(
                ch for ch in body["notes"] if ch in ("\n", "\t") or ord(ch) >= 32
            ).strip()
            if len(cleaned) > 1000:
                return _error("Field 'notes' must be 1000 characters or fewer.", 400)
            next_notes = cleaned

        updated = database.update_threat_triage(
            threat_id, status=next_status, notes=next_notes
        )
        if updated is None:
            return _error(f"Threat {threat_id} not found.", 404)

        return jsonify(
            {
                "id": updated.get("id"),
                "type": updated.get("type"),
                "ip": updated.get("ip"),
                "severity": alert_manager.normalize_severity(
                    updated.get("severity"), updated.get("risk_score")
                ),
                "status": (updated.get("status") or database.DEFAULT_THREAT_STATUS).upper(),
                "notes": updated.get("notes") or "",
                "updated_at": updated.get("updated_at"),
            }
        )

    # ---------------------------------------------------------------- copilot
    @app.get("/api/v1/copilot/blocklist")
    def copilot_blocklist():
        """Build a deduplicated, review-only firewall blocklist for active threats."""
        severity = request.args.get("severity", type=str)
        fmt = (request.args.get("format") or "json").strip().lower()
        if fmt not in {"json", "ufw"}:
            return _error("Invalid format. Use ?format=json or ?format=ufw.", 400)

        min_severity = None
        if severity:
            token = severity.strip().upper()
            if token not in SEVERITY_QUERY_VALUES:
                return _error(
                    "Invalid severity. Use CRITICAL, HIGH, MED/MEDIUM or LOW.", 400
                )
            min_severity = alert_manager.normalize_severity(token)

        rows = database.get_threats()
        blocklist = copilot.build_blocklist(rows, min_severity=min_severity)
        if fmt == "ufw":
            script = copilot.format_blocklist_script(blocklist)
            return Response(
                script,
                mimetype="text/plain; charset=utf-8",
                headers={
                    "Content-Disposition": (
                        "attachment; filename=threatnexus_blocklist.sh"
                    )
                },
            )
        return jsonify(blocklist)

    @app.get("/api/v1/copilot/<int:threat_id>")
    @limiter.limit(os.environ.get("COPILOT_RATE_LIMIT", "60 per minute"))
    def threat_playbook(threat_id: int):
        """Analyze + explain + review-only remediation for one threat."""
        row = database.get_threat(threat_id)
        if row is None:
            return _error(f"Threat {threat_id} not found.", 404)
        return jsonify({"threat_id": threat_id, **copilot.build_playbook(row)})

    # ------------------------------------------------------------------ hosts
    @app.get("/api/v1/hosts/<path:ip>")
    def host_dossier(ip: str):
        """Return aggregated threats and log-event summary for one source IP."""
        safe_ip = copilot._safe_ip(ip)
        if safe_ip is None:
            return _error("Invalid IP address.", 400)

        host_threats = database.get_threats(ip=safe_ip)
        host_events = database.get_logs(limit=500, ip=safe_ip)
        if not host_threats and not host_events:
            return _error(f"No threats or events found for {safe_ip}.", 404)

        status_counts = {name: 0 for name in database.VALID_THREAT_STATUSES}
        rule_types = []
        max_risk = 0
        best_rank = 99
        highest_severity = "LOW"
        for row in host_threats:
            row_status = str(
                row.get("status") or database.DEFAULT_THREAT_STATUS
            ).upper()
            if row_status not in status_counts:
                row_status = database.DEFAULT_THREAT_STATUS
            status_counts[row_status] += 1
            rule_type = str(row.get("type") or "")
            if rule_type and rule_type not in rule_types:
                rule_types.append(rule_type)
            max_risk = max(max_risk, int(row.get("risk_score") or 0))
            canonical = alert_manager.normalize_severity(
                row.get("severity"), row.get("risk_score")
            )
            rank = alert_manager.SEVERITY_RANK.get(canonical, 99)
            if rank < best_rank:
                best_rank = rank
                highest_severity = canonical

        active_threats = [
            row
            for row in host_threats
            if str(row.get("status") or database.DEFAULT_THREAT_STATUS).upper()
            not in {"RESOLVED", "FALSE_POSITIVE"}
        ]
        blocklist = copilot.build_blocklist(active_threats)
        return jsonify(
            {
                "ip": safe_ip,
                "threat_count": len(host_threats),
                "active_threat_count": len(active_threats),
                "event_count": len(host_events),
                "max_risk_score": max_risk,
                "highest_severity": highest_severity if host_threats else None,
                "status_counts": status_counts,
                "rule_types": rule_types,
                "recommended_commands": blocklist["commands"],
                "threats": [
                    {
                        "id": row.get("id"),
                        "type": row.get("type"),
                        "title": alert_manager.title_for(row.get("type")),
                        "severity": alert_manager.normalize_severity(
                            row.get("severity"), row.get("risk_score")
                        ),
                        "risk_score": row.get("risk_score"),
                        "timestamp": row.get("timestamp"),
                        "status": str(
                            row.get("status") or database.DEFAULT_THREAT_STATUS
                        ).upper(),
                    }
                    for row in host_threats
                ],
            }
        )

    # --------------------------------------------------------------- export
    @app.get("/api/v1/export/report")
    @limiter.limit(os.environ.get("REPORT_RATE_LIMIT", "20 per minute"))
    def export_report():
        fmt = (request.args.get("format") or "html").strip().lower()
        if fmt not in EXPORT_FORMATS:
            return _error("Invalid format. Use ?format=html or ?format=json.", 400)

        threats = database.get_threats()
        counts = database.get_summary()
        report_data = report_generator.build_summary(threats=threats, counts=counts)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        basename = f"report_{stamp}_{uuid.uuid4().hex[:6]}"
        output_path = report_generator.generate_report(
            report_data,
            threats,
            output_dir=str(reports_path),
            fmt=fmt,
            basename=basename,
        )
        report_generator.prune_reports(str(reports_path), keep=report_retention)
        download_name = Path(output_path).name
        return send_file(
            output_path,
            as_attachment=True,
            download_name=download_name,
            mimetype="text/html" if fmt == "html" else "application/json",
        )

    # --------------------------------------------------------------- events
    @app.get("/api/v1/events")
    def events():
        limit = request.args.get("limit", default=200, type=int)
        ip = request.args.get("ip", type=str)
        rows = database.get_logs(limit=limit or None, ip=ip)
        return jsonify({"count": len(rows), "events": rows})

    # ------------------------------------------------------- error handlers
    @app.errorhandler(404)
    def not_found(_error_obj):
        return _error("Endpoint not found.", 404)

    @app.errorhandler(405)
    def method_not_allowed(_error_obj):
        return _error("Method not allowed for this endpoint.", 405)

    @app.errorhandler(413)
    def payload_too_large(_error_obj):
        limit_mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        return _error(f"File too large. Maximum upload size is {limit_mb} MB.", 413)

    @app.errorhandler(429)
    def rate_limit_exceeded(_error_obj):
        return _error(
            "Rate limit exceeded. Please slow down and try again later.", 429
        )

    @app.errorhandler(500)
    def server_error(_error_obj):
        return _error("Internal server error.", 500)

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    # The interactive Werkzeug debugger is a remote-code-execution risk, so
    # FLASK_ENV=development only takes effect while the API stays on loopback.
    # Docker/gunicorn never reach this branch; this guard covers
    # ``HOST=0.0.0.0 python src/app.py`` with a development .env.
    debug = os.environ.get("FLASK_ENV", "development") == "development"
    if debug and host not in {"127.0.0.1", "localhost", "::1"}:
        print(
            f"[warn] HOST={host} is not loopback: starting without the "
            "debugger/reloader. Set FLASK_ENV=production for networked use.",
            file=sys.stderr,
        )
        debug = False
    _sio = app.extensions.get("socketio")
    if _sio is not None:
        # Dev server with WebSocket support (threading mode + simple-websocket).
        _sio.run(app, host=host, port=port, debug=debug,
                 allow_unsafe_werkzeug=True)
    else:
        app.run(host=host, port=port, debug=debug)
