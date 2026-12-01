"""Core Module 4 - Alert prioritization, deduplication and badging.

Turns the raw threat records produced by :mod:`threat_detector` into
presentation-ready alerts:

* severity categorization ``LOW`` / ``MEDIUM`` / ``HIGH`` / ``CRITICAL``
  (``MED`` and other aliases are normalized, and a missing severity is
  derived from the risk score),
* deduplication of redundant alerts for the same IP + rule type inside
  overlapping time windows (occurrences are merged, not lost),
* badge colors: red = CRITICAL, orange = HIGH, yellow = MEDIUM, blue = LOW,
* a structured ``payload`` object ready for the frontend.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

try:  # package import
    from .alert_types import (
        BADGE_COLORS,
        SEVERITY_ALIASES,
        SEVERITY_RANK,
        badge_for,
        normalize_severity,
        title_for,
    )
    from .copilot import generate_copilot_output
    from .log_parser import parse_timestamp
except ImportError:  # script import (``python src/main.py``)
    from alert_types import (
        BADGE_COLORS,
        SEVERITY_ALIASES,
        SEVERITY_RANK,
        badge_for,
        normalize_severity,
        title_for,
    )
    from copilot import generate_copilot_output
    from log_parser import parse_timestamp
<<<<<<< Updated upstream


=======
<<<<<<< Updated upstream
>>>>>>> Stashed changes
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
BADGE_COLORS = {
    "CRITICAL": "red",
    "HIGH": "orange",
    "MEDIUM": "yellow",
    "LOW": "blue",
}
SEVERITY_ALIASES = {
    "MED": "MEDIUM",
    "MOD": "MEDIUM",
    "WARN": "MEDIUM",
    "WARNING": "MEDIUM",
    "SEVERE": "HIGH",
    "CRIT": "CRITICAL",
    "INFO": "LOW",
    "MINOR": "LOW",
    "NOTICE": "LOW",
}
=======

>>>>>>> Stashed changes
#: Redundant alerts for the same IP + rule merged when they overlap in time.
DEDUPE_WINDOW_SECONDS = 120


__all__ = [
    "BADGE_COLORS",
    "DEDUPE_WINDOW_SECONDS",
    "SEVERITY_ALIASES",
    "SEVERITY_RANK",
    "badge_for",
    "normalize_severity",
    "process_alerts",
    "severity_counts",
    "title_for",
]


<<<<<<< Updated upstream
def normalize_severity(value=None, risk_score=None) -> str:
    """Canonical severity for a threat (aliases resolved, score-derived fallback)."""
    if isinstance(value, str) and value.strip():
        key = value.strip().upper()
        key = SEVERITY_ALIASES.get(key, key)
        if key in SEVERITY_RANK:
            return key
    try:
        score = int(risk_score or 0)
    except (TypeError, ValueError):
        score = 0
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def badge_for(severity) -> str:
    """Return the badge color for a normalized severity level."""
    return BADGE_COLORS.get(normalize_severity(severity), "blue")


def title_for(threat_type) -> str:
    """Return a human-readable title for a threat type."""
    return TITLES.get(
        threat_type, str(threat_type or "Security Event").replace("_", " ").title()
    )


def severity_counts(alerts: Iterable[Dict]) -> Dict[str, int]:
<<<<<<< Updated upstream
    """Count alerts by normalized severity."""
=======
=======
def severity_counts(alerts: Iterable[dict]) -> dict[str, int]:
    """Count alerts by normalized severity."""
>>>>>>> Stashed changes
>>>>>>> Stashed changes
    counts = {name: 0 for name in SEVERITY_RANK}
    for alert in alerts or []:
        severity = normalize_severity(alert.get("severity"), alert.get("risk_score"))
        counts[severity] += 1
    return counts


<<<<<<< Updated upstream
def _build_alert(item: Dict, dedupe_window: int = DEDUPE_WINDOW_SECONDS) -> Dict:
    # Imported here because copilot imports alert_manager (circular import).
    try:
        from .copilot import generate_copilot_output  # pylint: disable=import-outside-toplevel
    except ImportError:
<<<<<<< Updated upstream
        from copilot import generate_copilot_output  # pylint: disable=import-outside-toplevel
=======
        from copilot import generate_copilot_output

=======
def _build_alert(item: dict, dedupe_window: int = DEDUPE_WINDOW_SECONDS) -> dict:
>>>>>>> Stashed changes
>>>>>>> Stashed changes
    severity = item["severity"]
    badge = BADGE_COLORS[severity]
    title = title_for(item["type"])
    occurrences = item["occurrences"]
    attempts = item["attempts"]
    first_seen = (
        item["_first"].isoformat(sep=" ") if item.get("_first") else item["timestamp"]
    )
    last_seen = (
        item["_last"].isoformat(sep=" ") if item.get("_last") else item["timestamp"]
    )
    span = 0
    if item.get("_first") and item.get("_last"):
        span = int((item["_last"] - item["_first"]).total_seconds())

    details = item["details"]
    if occurrences > 1:
        details = (
            f"{details} [deduplicated: {occurrences} correlated events within "
            f"{dedupe_window}s]"
        )

    return {
        "type": item["type"],
        "ip": item["ip"],
        "severity": severity,
        "badge": badge,
        "title": title,
        "details": details,
        "timestamp": item["timestamp"],
        "first_seen": first_seen,
        "last_seen": last_seen,
        "risk_score": item["risk_score"],
        "risk_factors": item["risk_factors"],
        "occurrences": occurrences,
        "attempts": attempts,
        "copilot": generate_copilot_output({"type": item["type"], "ip": item["ip"]}),
        "payload": {
            "rule": item["type"],
            "title": title,
            "severity": severity,
            "badge": badge,
            "ip": item["ip"],
            "risk_score": item["risk_score"],
            "risk_factors": item["risk_factors"],
            "occurrences": occurrences,
            "attempts": attempts,
            "window": {
                "first_seen": first_seen,
                "last_seen": last_seen,
                "span_seconds": span,
            },
            "summary": item["details"],
        },
    }


def process_alerts(
    raw_threats: Iterable[dict], dedupe_window: int = DEDUPE_WINDOW_SECONDS
) -> list[dict]:
    """Categorize, deduplicate and badge raw threat records."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for threat in raw_threats or []:
        severity = normalize_severity(threat.get("severity"), threat.get("risk_score"))
        try:
            risk_score = max(0, min(100, int(threat.get("risk_score") or 0)))
        except (TypeError, ValueError):
            risk_score = 0
        moment = parse_timestamp(threat.get("timestamp"))
        try:
            attempts = max(
                1, int(threat.get("attempts") or threat.get("occurrences") or 1)
            )
        except (TypeError, ValueError):
            attempts = 1
        item = {
            "type": threat.get("type") or "UNKNOWN",
            "ip": threat.get("ip") or "unknown",
            "severity": severity,
            "details": threat.get("details") or "",
            "timestamp": threat.get("timestamp"),
            "risk_score": risk_score,
            "risk_factors": list(threat.get("risk_factors") or []),
            "occurrences": 1,
            "attempts": attempts,
            "_dt": moment,
            "_first": moment,
            "_last": moment,
        }
        groups.setdefault((item["ip"], item["type"]), []).append(item)

<<<<<<< Updated upstream
    alerts: List[Dict] = []
<<<<<<< Updated upstream
    for items in groups.values():
=======
    for (_ip, _kind), items in groups.items():
=======
    alerts: list[dict] = []
    for items in groups.values():
>>>>>>> Stashed changes
>>>>>>> Stashed changes
        items.sort(
            key=lambda entry: (
                entry["_dt"] is None,
                entry["_dt"] or datetime.min,
                str(entry["timestamp"]),
            )
        )
        current = items[0]
        pending: list[dict] = []
        for item in items[1:]:
            mergeable = (
                current["_last"] is not None
                and item["_dt"] is not None
                and (item["_dt"] - current["_last"]).total_seconds() <= dedupe_window
            )
            if mergeable:
                current["occurrences"] += item["occurrences"]
                current["attempts"] += item["attempts"]
                if item["risk_score"] > current["risk_score"]:
                    current["risk_factors"] = item["risk_factors"]
                current["risk_score"] = max(current["risk_score"], item["risk_score"])
                if SEVERITY_RANK[item["severity"]] < SEVERITY_RANK[current["severity"]]:
                    current["severity"] = item["severity"]
                current["_last"] = max(current["_last"], item["_last"])
            else:
                pending.append(current)
                current = item
        pending.append(current)
        alerts.extend(_build_alert(entry, dedupe_window) for entry in pending)

    alerts.sort(
        key=lambda alert: (
            SEVERITY_RANK[alert["severity"]],
            -alert["risk_score"],
            str(alert["ip"]),
            str(alert["timestamp"]),
        )
    )
    return alerts
