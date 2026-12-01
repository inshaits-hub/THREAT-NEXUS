"""Tests for threat triage (status/notes), Copilot blocklist, and host dossier."""

import io
import ipaddress
import re

from src import copilot, database


def _upload(client, lines, filename="sample.log"):
    content = "\n".join(lines).encode("utf-8")
    return client.post(
        "/api/v1/upload",
        data={"file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
    )


# ---------------------------------------------------------------------------
# Pure module: copilot.build_blocklist & format_blocklist_script
# ---------------------------------------------------------------------------


def test_build_blocklist_deduplicates_ips_and_excludes_inactive():
    threats = [
        {
            "type": "SSH_BRUTE_FORCE",
            "ip": "203.0.113.9",
            "severity": "HIGH",
            "risk_score": 70,
            "status": "OPEN",
        },
        {
            "type": "SSH_BRUTE_FORCE_SUCCESS",
            "ip": "203.0.113.9",
            "severity": "CRITICAL",
            "risk_score": 95,
            "status": "INVESTIGATING",
        },
        {
            "type": "SQL_INJECTION",
            "ip": "198.51.100.7",
            "severity": "HIGH",
            "risk_score": 65,
            "status": "RESOLVED",
        },
        {
            "type": "XSS_ATTEMPT",
            "ip": "192.0.2.55",
            "severity": "MEDIUM",
            "risk_score": 35,
            "status": "FALSE_POSITIVE",
        },
    ]

    result = copilot.build_blocklist(threats)
    assert result["total_ips"] == 1
    assert result["total_threats"] == 2
    entry = result["entries"][0]
    assert entry["ip"] == "203.0.113.9"
    assert entry["highest_severity"] == "CRITICAL"
    assert entry["max_risk_score"] == 95
    assert entry["threat_count"] == 2
    assert entry["attack_types"] == ["SSH_BRUTE_FORCE", "SSH_BRUTE_FORCE_SUCCESS"]
    assert entry["command"].startswith("sudo ufw deny from 203.0.113.9 ")


def test_build_blocklist_filters_min_severity_and_skips_hostile_ips():
    threats = [
        {
            "type": "PORT_SCAN",
            "ip": "198.51.100.20",
            "severity": "MEDIUM",
            "risk_score": 40,
            "status": "OPEN",
        },
        {
            "type": "SSH_BRUTE_FORCE",
            "ip": "1.2.3.4; rm -rf /",
            "severity": "CRITICAL",
            "risk_score": 90,
            "status": "OPEN",
        },
        {
            "type": "SQL_INJECTION",
            "ip": "2001:db8::1",
            "severity": "CRITICAL",
            "risk_score": 92,
            "status": "OPEN",
        },
    ]

    result = copilot.build_blocklist(threats, min_severity="HIGH")
    assert result["total_ips"] == 1
    assert result["skipped_count"] == 1
    assert result["warnings"]
    assert result["entries"][0]["ip"] == "2001:db8::1"
    for cmd in result["commands"]:
        assert cmd.startswith("sudo ufw deny from ")
        token = re.search(r"\bfrom (\S+)", cmd).group(1)
        ipaddress.ip_address(token)

    script = copilot.format_blocklist_script(result)
    assert script.startswith("#!/usr/bin/env bash")
    assert "sudo ufw deny from 2001:db8::1" in script
    assert "rm -rf" not in script


# ---------------------------------------------------------------------------
# API: Threat triage PATCH & status filter
# ---------------------------------------------------------------------------


def test_triage_patch_updates_status_notes_and_filter(client, brute_lines):
    assert _upload(client, brute_lines).status_code == 200
    threats = client.get("/api/v1/threats").get_json()
    assert threats
    assert all(t["status"] == "OPEN" for t in threats)
    assert all(t["notes"] == "" for t in threats)

    target_id = threats[0]["id"]
    resp = client.patch(
        f"/api/v1/threats/{target_id}",
        json={"status": "investigating", "notes": "Escalated to SOC tier 2."},
    )
    assert resp.status_code == 200
    updated = resp.get_json()
    assert updated["status"] == "INVESTIGATING"
    assert updated["notes"] == "Escalated to SOC tier 2."
    assert updated["updated_at"]

    investigating = client.get("/api/v1/threats?status=INVESTIGATING").get_json()
    assert [t["id"] for t in investigating] == [target_id]

    assert "PATCH" in resp.headers.get("Access-Control-Allow-Methods", "")


def test_triage_patch_validation_and_404(client, brute_lines):
    _upload(client, brute_lines)
    threat_id = client.get("/api/v1/threats").get_json()[0]["id"]

    assert client.patch(f"/api/v1/threats/{threat_id}", json={}).status_code == 400
    assert (
        client.patch(f"/api/v1/threats/{threat_id}", json={"status": "BOGUS"}).status_code
        == 400
    )
    assert (
        client.patch(
            f"/api/v1/threats/{threat_id}", json={"notes": "x" * 1001}
        ).status_code
        == 400
    )
    assert client.get("/api/v1/threats?status=BOGUS").status_code == 400
    assert (
        client.patch("/api/v1/threats/999999", json={"status": "RESOLVED"}).status_code
        == 404
    )


def test_legacy_database_gains_triage_columns(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy_triage.db"
    conn = database.get_connection(db_path)
    try:
        conn.executescript(
            "CREATE TABLE threats (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "type TEXT NOT NULL, ip TEXT, severity TEXT, details TEXT, "
            "timestamp TEXT, risk_score INTEGER DEFAULT 0)"
        )
        conn.commit()
    finally:
        conn.close()

    monkeypatch.setenv("DB_PATH", str(db_path))
    database.init_db()

    conn = database.get_connection(db_path)
    try:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(threats)")}
    finally:
        conn.close()
    assert {"status", "notes", "updated_at"} <= columns


# ---------------------------------------------------------------------------
# API: Copilot blocklist & Host dossier
# ---------------------------------------------------------------------------


def test_copilot_blocklist_endpoint_respects_triage(client, brute_lines):
    _upload(client, brute_lines)
    threats = client.get("/api/v1/threats").get_json()
    assert threats

    initial = client.get("/api/v1/copilot/blocklist").get_json()
    assert initial["total_ips"] == 1
    assert initial["commands"][0].startswith("sudo ufw deny from 203.0.113.9")

    ufw_resp = client.get("/api/v1/copilot/blocklist?format=ufw&severity=CRITICAL")
    assert ufw_resp.status_code == 200
    assert "attachment" in ufw_resp.headers["Content-Disposition"]
    assert b"sudo ufw deny from 203.0.113.9" in ufw_resp.data

    # Resolving every threat for this IP removes it from the active blocklist.
    for item in threats:
        assert (
            client.patch(
                f"/api/v1/threats/{item['id']}",
                json={"status": "RESOLVED"},
            ).status_code
            == 200
        )

    after = client.get("/api/v1/copilot/blocklist").get_json()
    assert after["total_ips"] == 0
    assert after["commands"] == []

    assert client.get("/api/v1/copilot/blocklist?format=pdf").status_code == 400
    assert client.get("/api/v1/copilot/blocklist?severity=NOPE").status_code == 400


def test_host_dossier_endpoint(client, brute_lines):
    _upload(client, brute_lines)
    resp = client.get("/api/v1/hosts/203.0.113.9")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["ip"] == "203.0.113.9"
    assert data["threat_count"] >= 2
    assert data["active_threat_count"] == data["threat_count"]
    assert data["event_count"] > 0
    assert data["status_counts"]["OPEN"] == data["threat_count"]
    assert data["recommended_commands"]

    assert client.get("/api/v1/hosts/not-an-ip").status_code == 400
    assert client.get("/api/v1/hosts/198.51.100.250").status_code == 404
