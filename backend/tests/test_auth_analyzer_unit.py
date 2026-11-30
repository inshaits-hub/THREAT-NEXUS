
"""Unit tests for authentication analytics edge cases."""

from src.auth_analyzer import (
    analyze_authentication,
    failure_events,
)


def make_event(action, ip="192.168.1.10", user="alice", timestamp=None):
    """Build a normalized authentication event for isolated unit tests."""
    return {
        "action": action,
        "ip": ip,
        "user": user,
        "timestamp": timestamp,
        "raw_line": "",
        "log_type": "auth",
    }


def test_analyze_authentication_empty_input():
    """Empty input should return safe zero-valued statistics."""
    stats = analyze_authentication([])

    assert stats["total_auth_events"] == 0
    assert stats["successful_logins"] == 0
    assert stats["failed_logins"] == 0
    assert stats["success_rate"] == 0.0
    assert stats["unique_ips"] == 0
    assert stats["unique_users"] == 0
    assert stats["by_ip"] == {}
    assert stats["by_user"] == {}
    assert stats["high_risk_accounts"] == []
    assert stats["sessions"] == []


def test_analyze_authentication_ignores_non_auth_events():
    """Events unrelated to authentication should not be counted."""
    events = [
        make_event("firewall_block", user=None),
        make_event("ssh_login_success", user="alice"),
        make_event("port_scan", user=None),
    ]

    stats = analyze_authentication(events)

    assert stats["total_auth_events"] == 1
    assert stats["successful_logins"] == 1
    assert stats["failed_logins"] == 0
    assert stats["unique_users"] == 1


def test_failure_events_does_not_deduplicate_same_failure_action():
    """Two separate password failures must remain two attempts."""
    events = [
        make_event(
            "ssh_login_failure",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_failure",
            timestamp="2026-09-28 10:00:05",
        ),
    ]

    failures = failure_events(events)

    assert len(failures) == 2


def test_failure_events_deduplicates_invalid_user_pair_within_window():
    """Invalid-user and failed-password records for one attempt are collapsed."""
    events = [
        make_event(
            "ssh_invalid_user",
            user="unknown",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_failure",
            user="unknown",
            timestamp="2026-09-28 10:00:08",
        ),
    ]

    failures = failure_events(events)

    assert len(failures) == 1
    assert failures[0]["action"] == "ssh_invalid_user"


def test_failure_events_keeps_pair_outside_deduplication_window():
    """Failure records more than ten seconds apart are separate attempts."""
    events = [
        make_event(
            "ssh_invalid_user",
            user="unknown",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_failure",
            user="unknown",
            timestamp="2026-09-28 10:00:11",
        ),
    ]

    failures = failure_events(events)

    assert len(failures) == 2


def test_custom_sensitive_accounts_and_failure_threshold():
    """Custom sensitive accounts and thresholds should be respected."""
    events = [
        make_event(
            "ssh_login_failure",
            user="service",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_failure",
            user="service",
            timestamp="2026-09-28 10:00:20",
        ),
    ]

    stats = analyze_authentication(
        events,
        sensitive_accounts={"service"},
        min_failures=2,
    )

    flagged = [
        account["user"]
        for account in stats["high_risk_accounts"]
    ]

    assert "service" in flagged


def test_custom_sensitive_account_below_threshold_is_not_flagged():
    """Sensitive accounts below the configured failure threshold aren't flagged."""
    events = [
        make_event(
            "ssh_login_failure",
            user="service",
            timestamp="2026-09-28 10:00:00",
        ),
    ]

    stats = analyze_authentication(
        events,
        sensitive_accounts={"service"},
        min_failures=3,
    )

    assert stats["high_risk_accounts"] == []


def test_events_without_timestamps_still_create_session():
    """Authentication events with missing timestamps remain countable."""
    events = [
        make_event("ssh_login_success", user="alice"),
        make_event("ssh_login_failure", user="bob"),
    ]

    stats = analyze_authentication(events)

    assert stats["total_auth_events"] == 2
    assert len(stats["sessions"]) == 1
    assert stats["sessions"][0]["attempts"] == 2
    assert stats["sessions"][0]["duration_seconds"] == 0
    assert stats["sessions"][0]["first_seen"] is None
    assert stats["sessions"][0]["last_seen"] is None


def test_session_gap_exactly_five_minutes_does_not_split_session():
    """A gap of exactly 300 seconds stays within the same session."""
    events = [
        make_event(
            "ssh_login_success",
            user="alice",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_success",
            user="alice",
            timestamp="2026-09-28 10:05:00",
        ),
    ]

    stats = analyze_authentication(events)

    assert len(stats["sessions"]) == 1
    assert stats["sessions"][0]["attempts"] == 2
    assert stats["sessions"][0]["duration_seconds"] == 300


def test_session_gap_over_five_minutes_splits_session():
    """A gap greater than 300 seconds starts a new session."""
    events = [
        make_event(
            "ssh_login_success",
            user="alice",
            timestamp="2026-09-28 10:00:00",
        ),
        make_event(
            "ssh_login_success",
            user="alice",
            timestamp="2026-09-28 10:05:01",
        ),
    ]

    stats = analyze_authentication(events)

    assert len(stats["sessions"]) == 2
    assert all(session["attempts"] == 1 for session in stats["sessions"])
