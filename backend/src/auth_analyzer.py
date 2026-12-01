"""Core Module 2 - Authentication security analytics.

Pure-Python aggregation over the normalized events produced by
:mod:`log_parser`:

* success vs. failure ratios per source IP and per target username,
* high-risk target account flagging (``root``, ``admin``, ``system``, ...),
* dynamic IP -> username attempt relationships,
* active session time windows (events grouped by inactivity gaps).

``auth.log`` reports one physical login attempt as two lines (``Invalid user``
followed by ``Failed password for invalid user ...``), so ``failure_events``
collapses those pairs before anything is counted.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

try:  # package import (``from src import auth_analyzer``)
    from .log_parser import event_time
except ImportError:  # script import (``python src/main.py``)
    from log_parser import event_time

AUTH_ACTIONS = frozenset(
    {
        "ssh_login_success",
        "ssh_login_failure",
        "ssh_invalid_user",
        "ssh_auth_failure",
        "ssh_session_opened",
        "ssh_disconnect",
    }
)
FAILURE_ACTIONS = frozenset(
    {"ssh_login_failure", "ssh_invalid_user", "ssh_auth_failure"}
)
SUCCESS_ACTIONS = frozenset({"ssh_login_success"})

SENSITIVE_ACCOUNTS = frozenset(
    {
        "root",
        "admin",
        "administrator",
        "system",
        "oracle",
        "postgres",
        "mysql",
        "pi",
        "ubuntu",
        "test",
        "guest",
        "backup",
        "webmaster",
        "support",
    }
)

#: Idle gap that closes an active session window.
SESSION_GAP_SECONDS = 300
#: Two failure lines inside this window are treated as the same attempt.
FAILURE_PAIR_WINDOW_SECONDS = 10
#: Failures required before an ordinary account is flagged as high-risk.
DEFAULT_MIN_FAILURES = 3
#: Failures that make any account high-risk regardless of name.
ALERT_FAILURES = 10


def failure_events(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Failed attempts with duplicate ``Invalid user``/``Failed password`` pairs
    for the same source IP + username collapsed into a single failure."""
    failures: list[dict[str, Any]] = []
    last_seen: dict[tuple[Any, Any], tuple[datetime | None, str, int]] = {}

    for index, event in enumerate(events):
        action = event.get("action")
        if action not in FAILURE_ACTIONS:
            continue

        key = (event.get("ip"), event.get("user"))
        moment = event_time(event)
        previous = last_seen.get(key)

        if previous is not None:
            previous_moment, previous_action, previous_index = previous
            if moment is not None and previous_moment is not None:
                close = (
                    abs((moment - previous_moment).total_seconds())
                    <= FAILURE_PAIR_WINDOW_SECONDS
                )
            else:
                # No timestamps: only consider near-adjacent lines.
                close = index - previous_index <= 2

            if close and {action, previous_action} == {
                "ssh_invalid_user",
                "ssh_login_failure",
            }:
                continue  # same attempt, reported twice by sshd

        failures.append(event)
        last_seen[key] = (moment, action, index)

    return failures


def _iso(moment: datetime | None, fallback: str | None) -> str | None:
    if isinstance(moment, datetime):
        return moment.isoformat(sep=" ")
    return fallback


@dataclass(slots=True)
class _AuthenticationAggregate:
    """Mutable counters collected while traversing normalized auth events."""

    per_ip: dict[str, dict[str, Any]] = field(default_factory=dict)
    per_user: dict[str, dict[str, Any]] = field(default_factory=dict)
    ip_user_map: defaultdict[str, dict[str, dict[str, int]]] = field(
        default_factory=lambda: defaultdict(dict)
    )
    ip_timeline: defaultdict[str, list[tuple[datetime | None, int, dict[str, Any]]]] = (
        field(default_factory=lambda: defaultdict(list))
    )
    successful: int = 0
    failed: int = 0

    def add_event(
        self, event: dict[str, Any], index: int, failure_ids: set[int]
    ) -> None:
        """Accumulate one event into its source and target account buckets."""
        if id(event) in failure_ids:
            self.failed += 1
        elif event.get("action") in SUCCESS_ACTIONS:
            self.successful += 1
        self._add_ip_event(event, index, failure_ids)
        self._add_user_event(event, failure_ids)

    def _add_ip_event(
        self, event: dict[str, Any], index: int, failure_ids: set[int]
    ) -> None:
        """Accumulate a source-IP bucket and its user relation."""
        ip = event.get("ip")
        if not ip:
            return
        user = event.get("user")
        is_failure = id(event) in failure_ids
        is_success = event.get("action") in SUCCESS_ACTIONS
        moment = event_time(event)
        bucket = self.per_ip.setdefault(
            ip,
            {
                "ip": ip,
                "success": 0,
                "failure": 0,
                "total": 0,
                "success_ratio": 0.0,
                "first_seen": None,
                "last_seen": None,
                "window_seconds": 0,
            },
        )
        bucket["total"] += 1
        if is_failure:
            bucket["failure"] += 1
        elif is_success:
            bucket["success"] += 1
        if moment is not None:
            if bucket["first_seen"] is None or moment < bucket["first_seen"]:
                bucket["first_seen"] = moment
            if bucket["last_seen"] is None or moment > bucket["last_seen"]:
                bucket["last_seen"] = moment

        self.ip_timeline[ip].append((moment, index, event))
        if user:
            self._add_ip_user_relation(ip, user, is_failure, is_success)

    def _add_ip_user_relation(
        self, ip: str, user: str, is_failure: bool, is_success: bool
    ) -> None:
        """Add one event to an IP-to-user attempt relationship."""
        relation = self.ip_user_map[ip].setdefault(
            user, {"attempts": 0, "failures": 0, "successes": 0}
        )
        relation["attempts"] += 1
        if is_failure:
            relation["failures"] += 1
        elif is_success:
            relation["successes"] += 1

    def _add_user_event(self, event: dict[str, Any], failure_ids: set[int]) -> None:
        """Accumulate one target-account bucket."""
        user = event.get("user")
        if not user:
            return
        ip = event.get("ip")
        is_failure = id(event) in failure_ids
        is_success = event.get("action") in SUCCESS_ACTIONS
        target = self.per_user.setdefault(
            user,
            {
                "user": user,
                "attempts": 0,
                "failures": 0,
                "successes": 0,
                "ips": set(),
            },
        )
        target["attempts"] += 1
        if is_failure:
            target["failures"] += 1
        elif is_success:
            target["successes"] += 1
        if ip:
            target["ips"].add(ip)


def _normalize_ip_stats(per_ip: dict[str, dict[str, Any]]) -> None:
    """Convert per-IP timestamps and counters to the public result shape."""
    for bucket in per_ip.values():
        settled = bucket["success"] + bucket["failure"]
        bucket["success_ratio"] = (
            round(bucket["success"] / settled, 3) if settled else 0.0
        )
        if bucket["first_seen"] and bucket["last_seen"]:
            bucket["window_seconds"] = int(
                (bucket["last_seen"] - bucket["first_seen"]).total_seconds()
            )
        bucket["first_seen"] = _iso(bucket["first_seen"], None)
        bucket["last_seen"] = _iso(bucket["last_seen"], None)


def _normalize_user_stats(
    per_user: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Build sorted per-user statistics with normalized success ratios."""
    by_user = {
        name: {
            "user": data["user"],
            "attempts": data["attempts"],
            "failures": data["failures"],
            "successes": data["successes"],
            "targeted_by_ips": sorted(data["ips"]),
        }
        for name, data in sorted(per_user.items())
    }
    for entry in by_user.values():
        settled = entry["successes"] + entry["failures"]
        entry["success_ratio"] = (
            round(entry["successes"] / settled, 3) if settled else 0.0
        )
    return by_user


def _high_risk_accounts(
    per_user: dict[str, dict[str, Any]],
    sensitive: set[str],
    min_failures: int,
) -> list[dict[str, Any]]:
    """Identify sensitive or repeatedly targeted user accounts."""
    high_risk = []
    for user, target in per_user.items():
        reasons = []
        ips = sorted(target["ips"])
        if user.lower() in sensitive and target["failures"] >= min_failures:
            reasons.append(
                f"{target['failures']} failed attempts against a sensitive account"
            )
        if user.lower() in sensitive and len(ips) >= 3:
            reasons.append(f"targeted by {len(ips)} distinct source IPs")
        if target["failures"] >= ALERT_FAILURES:
            reasons.append(f"{target['failures']} failed attempts overall")
        if reasons:
            high_risk.append(
                {
                    "user": user,
                    "attempts": target["attempts"],
                    "failures": target["failures"],
                    "successes": target["successes"],
                    "targeted_by_ips": ips,
                    "reasons": reasons,
                }
            )
    high_risk.sort(key=lambda item: (-item["failures"], item["user"]))
    return high_risk


def _sessions_for_ip(
    ip: str, items: list[tuple[datetime | None, int, dict[str, Any]]]
) -> list[dict[str, Any]]:
    """Group one source IP's events into inactivity-delimited sessions."""
    sessions: list[dict[str, Any]] = []
    for moment, _, event in sorted(items, key=lambda entry: entry[1]):
        gap = None
        if sessions and moment is not None and sessions[-1]["_last"] is not None:
            gap = (moment - sessions[-1]["_last"]).total_seconds()
        if not sessions or (gap is not None and gap > SESSION_GAP_SECONDS):
            sessions.append(
                {
                    "ip": ip,
                    "_first": moment,
                    "_last": moment,
                    "attempts": 0,
                    "users": set(),
                }
            )
        current = sessions[-1]
        if moment is not None:
            if current["_first"] is None:
                current["_first"] = moment
            current["_last"] = moment
        current["attempts"] += 1
        if event.get("user"):
            current["users"].add(event["user"])
    return sessions


def _normalize_sessions(
    sessions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Remove internal timestamps and sort public session records."""
    normalized = []
    for item in sessions:
        first = item["_first"]
        last = item["_last"]
        normalized.append(
            {
                "ip": item["ip"],
                "first_seen": _iso(first, None),
                "last_seen": _iso(last, None),
                "duration_seconds": (
                    int((last - first).total_seconds())
                    if isinstance(first, datetime) and isinstance(last, datetime)
                    else 0
                ),
                "attempts": item["attempts"],
                "users": sorted(item["users"]),
            }
        )
    normalized.sort(key=lambda item: (item["ip"], item["first_seen"] or ""))
    return normalized


def analyze_authentication(
    parsed_events: Iterable[dict[str, Any]],
    sensitive_accounts: Iterable[str] | None = None,
    min_failures: int = DEFAULT_MIN_FAILURES,
) -> dict[str, Any]:
    """Aggregate authentication posture across normalized events."""
    events = [event for event in parsed_events if event.get("action") in AUTH_ACTIONS]
    failure_ids = {id(event) for event in failure_events(events)}
    sensitive = {name.lower() for name in (sensitive_accounts or SENSITIVE_ACCOUNTS)}
    aggregate = _AuthenticationAggregate()
    for index, event in enumerate(events):
        aggregate.add_event(event, index, failure_ids)

    _normalize_ip_stats(aggregate.per_ip)
    by_user = _normalize_user_stats(aggregate.per_user)
    high_risk = _high_risk_accounts(aggregate.per_user, sensitive, min_failures)
    sessions = []
    for ip, items in aggregate.ip_timeline.items():
        sessions.extend(_sessions_for_ip(ip, items))
    normalized_sessions = _normalize_sessions(sessions)

    return {
        "total_auth_events": len(events),
        "successful_logins": aggregate.successful,
        "failed_logins": aggregate.failed,
        "success_rate": (
            round(aggregate.successful / (aggregate.successful + aggregate.failed), 3)
            if aggregate.successful + aggregate.failed
            else 0.0
        ),
        "unique_ips": len(aggregate.per_ip),
        "unique_users": len(aggregate.per_user),
        "by_ip": dict(sorted(aggregate.per_ip.items())),
        "by_user": by_user,
        "ip_user_map": {
            ip: dict(users) for ip, users in sorted(aggregate.ip_user_map.items())
        },
        "high_risk_accounts": high_risk,
        "sessions": normalized_sessions,
    }
