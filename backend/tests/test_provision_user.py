"""Tests for explicit, interactive account provisioning."""

import sqlite3

from src import database
from src.provision_user import main


def test_admin_provisioning_prompts_for_credentials_and_never_prints_password(
    tmp_path, monkeypatch, capsys
):
    database_path = tmp_path / "provision.db"
    monkeypatch.setenv("DB_PATH", str(database_path))
    monkeypatch.setattr("builtins.input", lambda _prompt: "first-admin")
    answers = iter(("an-explicit-secure-password", "an-explicit-secure-password"))
    monkeypatch.setattr("src.provision_user.getpass.getpass", lambda _prompt: next(answers))

    assert main(["--role", "admin"]) == 0
    output = capsys.readouterr()
    assert "Provisioned admin account" in output.out
    assert "an-explicit-secure-password" not in output.out
    conn = sqlite3.connect(database_path)
    try:
        stored_hash = conn.execute(
            "SELECT password_hash FROM web_users WHERE username = ?",
            ("first-admin",),
        ).fetchone()[0]
    finally:
        conn.close()
    assert stored_hash != "an-explicit-secure-password"


def test_provisioning_rejects_mismatched_confirmation_without_creating_user(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "mismatch.db"))
    monkeypatch.setattr("builtins.input", lambda _prompt: "first-admin")
    answers = iter(("an-explicit-secure-password", "different-password"))
    monkeypatch.setattr("src.provision_user.getpass.getpass", lambda _prompt: next(answers))

    assert main(["--role", "admin"]) == 2
    conn = database.get_connection()
    try:
        assert conn.execute("SELECT COUNT(*) FROM web_users").fetchone()[0] == 0
    finally:
        conn.close()


def test_provisioning_reports_invalid_account_without_creating_user(
    tmp_path, monkeypatch, capsys
):
    database_path = tmp_path / "invalid-account.db"
    monkeypatch.setenv("DB_PATH", str(database_path))
    monkeypatch.setattr("builtins.input", lambda _prompt: "invalid username")
    answers = iter(("an-explicit-secure-password", "an-explicit-secure-password"))
    monkeypatch.setattr("src.provision_user.getpass.getpass", lambda _prompt: next(answers))

    assert main(["--role", "analyst"]) == 2
    assert "Username must be" in capsys.readouterr().err
    conn = database.get_connection()
    try:
        assert conn.execute("SELECT COUNT(*) FROM web_users").fetchone()[0] == 0
    finally:
        conn.close()


def test_provisioning_requires_an_explicit_role():
    try:
        main([])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("provisioning must require an explicit role")
