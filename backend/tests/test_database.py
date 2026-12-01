"""Focused tests for database transaction boundaries."""

import sqlite3

import pytest

from src import database


def test_store_analysis_rolls_back_all_writes_on_failure(tmp_path, monkeypatch):
    database_path = tmp_path / "atomic.db"
    database.init_db(database_path)
    events = [{"timestamp": "2026-09-28 10:00:00", "ip": "192.0.2.1"}]
    threats = [
        {
            "type": "SSH_BRUTE_FORCE",
            "ip": "192.0.2.1",
            "severity": "HIGH",
            "details": "repeated failed logins",
            "timestamp": "2026-09-28 10:00:00",
        }
    ]

    def fail_summary(*_args, **_kwargs):
        raise sqlite3.IntegrityError("injected snapshot failure")

    monkeypatch.setattr(database, "save_summary", fail_summary)
    with pytest.raises(sqlite3.IntegrityError, match="injected snapshot failure"):
        database.store_analysis(events, threats, {"total_events": 1}, database_path)

    assert database.get_summary(db_path=database_path) == {
        "total_events": 0,
        "total_threats": 0,
        "critical_threats": 0,
        "unique_ips": 0,
    }
    assert database.get_previous_summaries(db_path=database_path) == []
