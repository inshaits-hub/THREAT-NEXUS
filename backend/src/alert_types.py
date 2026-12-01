"""Shared severity and display-name helpers for alert consumers."""

from __future__ import annotations

from typing import Any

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
TITLES = {
    "SSH_BRUTE_FORCE": "SSH Brute-Force Attack",
    "SSH_BRUTE_FORCE_SUCCESS": "Successful Brute-Force Login",
    "SQL_INJECTION": "SQL Injection Attempt",
    "XSS_ATTEMPT": "Cross-Site Scripting Attempt",
    "DIRECTORY_TRAVERSAL": "Directory Traversal Attempt",
    "TRAFFIC_SPIKE": "Traffic Spike / Volumetric Pattern",
    "OFF_HOUR_ADMIN": "Off-Hour Administrative Activity",
    "WEB_DIRECTORY_SCAN": "Web Content Scan",
    "PORT_SCAN": "Port Scan",
}


def normalize_severity(value: Any = None, risk_score: Any = None) -> str:
    """Canonicalize a severity, deriving a fallback from its risk score."""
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


def badge_for(severity: Any) -> str:
    """Return the badge color for a normalized severity level."""
    return BADGE_COLORS.get(normalize_severity(severity), "blue")


def title_for(threat_type: Any) -> str:
    """Return a human-readable title for a threat type."""
    return TITLES.get(
        threat_type, str(threat_type or "Security Event").replace("_", " ").title()
    )
