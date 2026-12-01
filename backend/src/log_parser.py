"""Core Module 1 - Regex based log ingestion and normalization.

Supported formats
-----------------
1. Linux ``auth.log``  - syslog framed SSH / PAM events
   (``Accepted password``, ``Failed password``, ``Invalid user``, PAM
   ``authentication failure``).
2. Nginx / Apache access logs - Combined Log Format
   (``IP - - [timestamp] "GET /path HTTP/1.1" status bytes``).
3. Standard syslog - RFC3164 style ``timestamp host process: message`` lines
   (including firewall records such as ``UFW BLOCK``).

``parse_log_line`` returns ``None`` for anything it cannot recognize, so
callers can silently skip malformed input.  The module only depends on the
Python standard library, which keeps it usable from the CLI, the Flask API
and pytest without any coupling.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
<<<<<<< Updated upstream
    "parse_log_line",
    "parse_lines",
    "parse_text",
    "parse_file",
    "parse_timestamp",
    "event_time",
<<<<<<< Updated upstream
    "event_destination",
=======
=======
    "event_destination",
    "event_time",
    "parse_file",
    "parse_lines",
    "parse_log_line",
    "parse_text",
    "parse_timestamp",
>>>>>>> Stashed changes
>>>>>>> Stashed changes
]

# --------------------------------------------------------------------------- #
# Regex definitions
# --------------------------------------------------------------------------- #

# ``timestamp host process[pid](tag): message`` - the process token is lazy so
# names that contain parentheses/colons (``pam_unix(sshd:auth):``) parse cleanly.
SYSLOG_RE = re.compile(
    r"^(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+?)(?:\[(?P<pid>\d+)\])?(?:\((?P<tag>[^)]*)\))?:\s*"
    r"(?P<message>.*)$"
)

# Logs that dropped the syslog header but keep the daemon prefix.
BARE_DAEMON_RE = re.compile(
    r"^(?P<process>sshd|sudo|systemd-logind|cron)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# Combined Log Format (Nginx / Apache). The request target is matched lazily
# up to the closing quote so encoded *and* raw-space targets both survive.
WEB_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?:(?P<method>[A-Z]{3,10})\s+(?P<path>.*?)(?:\s+(?P<protocol>HTTP/[\d.]+))?|-)"\s+'
    r"(?P<status>\d{3})\s+(?P<bytes>\S+)"
    r'(?:\s+"(?P<referrer>[^"]*)")?(?:\s+"(?P<agent>[^"]*)")?\s*$'
)

# SSH / PAM message rules: (regex, action, fields)
_AUTH_RULES = [
    (
        re.compile(
            r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) "
            r"port (?P<port>\d+)"
        ),
        "ssh_login_success",
    ),
    (
        re.compile(
            r"Failed password for (?:invalid user )?(?P<user>\S+) from "
            r"(?P<ip>\S+) port (?P<port>\d+)"
        ),
        "ssh_login_failure",
    ),
    (
        re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)"),
        "ssh_invalid_user",
    ),
    (
        re.compile(
            r"authentication failure;.*?rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?",
            re.IGNORECASE,
        ),
        "ssh_auth_failure",
    ),
    (
        re.compile(r"session opened for user (?P<user>\S+)"),
        "ssh_session_opened",
    ),
    (
        re.compile(r"Received disconnect from (?P<ip>\S+)"),
        "ssh_disconnect",
    ),
]

_FIREWALL_SRC_RE = re.compile(r"\bSRC=(?P<ip>[0-9A-Fa-f:.]+)")
_FIREWALL_DST_RE = re.compile(r"\bDST=(?P<ip>[0-9A-Fa-f:.]+)")
_FIREWALL_DPT_RE = re.compile(r"\bDPT=(?P<port>\d+)")
_FIREWALL_RE = re.compile(r"\bUFW BLOCK\b|\bDROP\b|iptables", re.IGNORECASE)

# --------------------------------------------------------------------------- #
# Timestamp helpers
# --------------------------------------------------------------------------- #


def _naive_utc(dt: datetime) -> datetime:
    """Drop tz info after normalizing to UTC so all times are comparable."""
    if dt.tzinfo is not None:
        return dt.astimezone(UTC).replace(tzinfo=None)
    return dt


def _parse_timestamp_formats(compact: str, default_year: int | None) -> datetime | None:
    """Try supported non-epoch timestamp formats in their precedence order."""
    try:
        return _naive_utc(datetime.fromisoformat(compact))
    except ValueError:
        pass

    try:
        return _naive_utc(datetime.strptime(compact, "%d/%b/%Y:%H:%M:%S %z"))
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%b %d %Y %H:%M:%S"):
        try:
            return datetime.strptime(compact, fmt)
        except ValueError:
            continue

    try:
        return datetime.strptime(
            f"{default_year or datetime.now().year} {compact}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        return None


def parse_timestamp(value: Any, default_year: int | None = None) -> datetime | None:
    """Parse the timestamp shapes found in the supported log formats.

    Returns a **naive UTC** :class:`datetime` or ``None`` when the value is
    not recognizable.  Syslog timestamps carry no year, so ``default_year``
    (defaults to the current year) is injected.
    """
    if isinstance(value, datetime):
        return _naive_utc(value)
    if value is None:
        return None

    text = str(value).strip()
    if not text:
        return None

    # Epoch seconds.
    if re.fullmatch(r"\d{9,11}(\.\d+)?", text):
        try:
            return _naive_utc(datetime.fromtimestamp(float(text), tz=UTC))
        except (OSError, OverflowError, ValueError):
            return None

    compact = re.sub(r"\s+", " ", text)
    return _parse_timestamp_formats(compact, default_year)


def event_time(event: dict[str, Any]) -> datetime | None:
    """Naive-UTC datetime for a normalized event (or ``None``)."""
    if not isinstance(event, dict):
        return None
    return parse_timestamp(event.get("timestamp"))


<<<<<<< Updated upstream
def event_destination(event: Dict) -> Optional[str]:
=======
<<<<<<< Updated upstream
=======
def event_destination(event: dict[str, Any]) -> str | None:
>>>>>>> Stashed changes
    """Destination IP (``DST=``) of a firewall record, or ``None``."""
    if not isinstance(event, dict) or event.get("action") != "firewall_block":
        return None
    match = _FIREWALL_DST_RE.search(str(event.get("raw_line") or ""))
    return match.group("ip") if match else None


<<<<<<< Updated upstream
=======
>>>>>>> Stashed changes
>>>>>>> Stashed changes
# --------------------------------------------------------------------------- #
# Event builders
# --------------------------------------------------------------------------- #
def _base_event(**fields: Any) -> dict[str, Any]:
    """Build the common event fields and retain format-specific extras."""
    event = {
        key: fields.pop(key)
        for key in (
            "timestamp",
            "ip",
            "user",
            "action",
            "status_code",
            "raw_line",
            "log_type",
        )
    }
    event.update(fields)
    return event


def _build_auth_event(meta: dict[str, Any], raw_line: str) -> dict[str, Any] | None:
    message = meta.get("message") or ""
    for pattern, action in _AUTH_RULES:
        match = pattern.search(message)
        if not match:
            continue
        groups = match.groupdict()
        port = groups.get("port")
        return _base_event(
            timestamp=meta.get("timestamp"),
            ip=groups.get("ip"),
            user=groups.get("user"),
            action=action,
            status_code=None,
            raw_line=raw_line,
            log_type="auth",
            host=meta.get("host"),
            process=meta.get("process"),
            pid=meta.get("pid"),
            message=message,
            port=int(port) if port else None,
        )
    return None


def _build_syslog_event(meta: dict[str, Any], raw_line: str) -> dict[str, Any]:
    message = meta.get("message") or ""
    ip = None
    dst_port = None
    action = "syslog_event"

    src_match = _FIREWALL_SRC_RE.search(message)
    if src_match:
        ip = src_match.group("ip")
        port_match = _FIREWALL_DPT_RE.search(message)
        if port_match:
            dst_port = int(port_match.group("port"))
        if _FIREWALL_RE.search(message):
            action = "firewall_block"

    return _base_event(
        timestamp=meta.get("timestamp"),
        ip=ip,
        user=None,
        action=action,
        status_code=None,
        raw_line=raw_line,
        log_type="syslog",
        host=meta.get("host"),
        process=meta.get("process"),
        pid=meta.get("pid"),
        message=message,
        dst_port=dst_port,
    )


def _build_web_event(match: re.Match[str], raw_line: str) -> dict[str, Any]:
    groups = match.groupdict()
    return _base_event(
        timestamp=groups.get("timestamp"),
        ip=groups.get("ip"),
        user=None,
        action="http_request",
        status_code=int(groups["status"]),
        raw_line=raw_line,
        log_type="web",
        method=groups.get("method"),
        path=groups.get("path"),
        protocol=groups.get("protocol"),
        bytes_sent=groups.get("bytes"),
        referrer=groups.get("referrer"),
        user_agent=groups.get("agent"),
    )


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def _parse_line_formats(text: str, raw: str) -> dict[str, Any] | None:
    """Dispatch one non-empty line to its matching format-specific parser."""
    match = SYSLOG_RE.match(text)
    if match:
        meta = {
            "timestamp": match.group("timestamp"),
            "host": match.group("host"),
            "process": match.group("process"),
            "pid": match.group("pid"),
            "message": match.group("message"),
        }
        auth_event = _build_auth_event(meta, raw)
        return auth_event if auth_event is not None else _build_syslog_event(meta, raw)

    match = BARE_DAEMON_RE.match(text)
    if match:
        meta = {
            "timestamp": None,
            "host": None,
            "process": match.group("process"),
            "pid": match.group("pid"),
            "message": match.group("message"),
        }
        auth_event = _build_auth_event(meta, raw)
        if auth_event is not None:
            return auth_event

    match = WEB_RE.match(text)
    if match:
        return _build_web_event(match, raw)

    return _build_auth_event(
        {"timestamp": None, "host": None, "process": None, "message": text}, raw
    )


def parse_log_line(line: str | None) -> dict[str, Any] | None:
    """Identify the format of ``line`` and normalize it.

    Returns ``{timestamp, ip, user, action, status_code, raw_line, log_type}``
    plus format specific extras (``path``/``method`` for web events, ``host``/
    ``process``/``message`` for syslog, ``port`` for SSH events), or ``None``
    when the line does not match any supported format.
    """
    if line is None:
        return None
    raw = str(line).rstrip("\r\n")
    text = raw.strip()
    if not text:
        return None

    return _parse_line_formats(text, raw)


def parse_lines(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Parse an iterable of raw lines, skipping anything unrecognized."""
    events: list[dict[str, Any]] = []
    for line in lines:
        event = parse_log_line(line)
        if event is not None:
            events.append(event)
    return events


def parse_text(text: str | None) -> list[dict[str, Any]]:
    """Parse a whole document (e.g. an uploaded file's contents)."""
    return parse_lines((text or "").splitlines())


def parse_file(filepath: str | Path) -> list[dict[str, Any]]:
    """Read ``filepath`` line-by-line and return every parsed event.

    Unreadable bytes are replaced instead of raising so partially corrupt
    captures still analyze.  ``FileNotFoundError`` propagates to the caller.
    """
    path = Path(filepath)
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle)
