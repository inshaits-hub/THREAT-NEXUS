"""Backup / verify / restore of the SQLite database (scripts/backup_db.py)."""

import importlib.util
import os
import sqlite3
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "backup_db.py"
spec = importlib.util.spec_from_file_location("backup_db", SCRIPT)
backup_db = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backup_db)


def _make_db(path: Path, rows: int) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE IF NOT EXISTS logs (id INTEGER PRIMARY KEY, line TEXT)")
        conn.executemany("INSERT INTO logs (line) VALUES (?)",
                         [(f"row {i}",) for i in range(rows)])
        conn.commit()
    finally:
        conn.close()


def _count(path: Path) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    finally:
        conn.close()


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "instance" / "logs.db"
    path.parent.mkdir()
    _make_db(path, 5)
    return path


def test_backup_is_verified_copy_of_live_database(db, tmp_path):
    # An open connection with uncommitted-to-main-file WAL data, like the API.
    live = sqlite3.connect(db)
    live.execute("INSERT INTO logs (line) VALUES ('written while running')")
    live.commit()
    try:
        target = backup_db.backup_once(db, tmp_path / "backups", keep=7)
    finally:
        live.close()
    assert target is not None and target.exists()
    assert backup_db.integrity_ok(target)
    assert _count(target) == 6


def test_backup_skips_when_database_is_missing(tmp_path):
    assert backup_db.backup_once(tmp_path / "nope.db", tmp_path / "backups") is None
    assert not (tmp_path / "backups").exists()


def test_backup_keeps_only_newest_n_and_leaves_no_partial_files(db, tmp_path):
    out = tmp_path / "backups"
    for _ in range(5):
        backup_db.backup_once(db, out, keep=3)
    names = sorted(p.name for p in out.iterdir())
    assert len(names) == 3
    assert all(n.startswith("logs-") and n.endswith(".db") for n in names)  # no -wal/-shm/.tmp


def test_prune_deletes_the_oldest_not_the_newest(tmp_path):
    out = tmp_path / "backups"
    out.mkdir()
    for stamp in ("20261201-100000-000001", "20261201-100000-000002",
                  "20261201-100000-000003", "20261201-100001-000000"):
        (out / f"logs-{stamp}.db").write_bytes(b"x")
    backup_db.prune(out, keep=2)
    assert sorted(p.name for p in out.iterdir()) == [
        "logs-20261201-100000-000003.db", "logs-20261201-100001-000000.db"]


def test_integrity_check_rejects_garbage(tmp_path):
    bad = tmp_path / "logs-bad.db"
    bad.write_bytes(b"this is not a sqlite database" * 50)
    assert backup_db.integrity_ok(bad) is False
    assert backup_db.main(["verify", str(bad)]) == 1


def test_restore_replaces_database_and_removes_stale_wal(db, tmp_path):
    backup = backup_db.backup_once(db, tmp_path / "backups")
    _make_db(db, 20)  # live database moves on: 25 rows now
    assert _count(db) == 25
    # Simulate leftovers of a crashed API: a WAL must not be replayed on restore.
    Path(str(db) + "-wal").write_bytes(b"stale wal frames")
    Path(str(db) + "-shm").write_bytes(b"stale shm")

    safety = backup_db.restore(backup, db)

    # Check the side files BEFORE opening the database again (opening a WAL
    # database recreates them), so this really tests that restore removed them.
    assert not Path(str(db) + "-wal").exists()
    assert not Path(str(db) + "-shm").exists()
    assert _count(db) == 5
    assert backup_db.integrity_ok(db)
    assert safety.exists() and _count(safety) == 25  # old database kept
    assert not list(db.parent.glob("*.restoring"))


def test_restore_refuses_corrupt_backup_and_leaves_database_untouched(db, tmp_path):
    bad = tmp_path / "logs-bad.db"
    bad.write_bytes(b"garbage" * 100)
    with pytest.raises(RuntimeError):
        backup_db.restore(bad, db)
    assert _count(db) == 5


def test_restore_into_a_fresh_location(db, tmp_path):
    backup = backup_db.backup_once(db, tmp_path / "backups")
    fresh = tmp_path / "new-volume" / "logs.db"
    backup_db.restore(backup, fresh)
    assert _count(fresh) == 5


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0,
                    reason="needs root to chown")
def test_backup_as_root_leaves_side_files_owned_by_db_owner(db, tmp_path):
    for p in (db, Path(str(db) + "-wal"), Path(str(db) + "-shm")):
        if p.exists():
            os.chown(p, 4242, 4242)
    backup_db.backup_once(db, tmp_path / "backups")
    for p in (db, Path(str(db) + "-wal"), Path(str(db) + "-shm")):
        if p.exists():
            assert p.stat().st_uid == 4242


def test_cli_once_and_restore_roundtrip(db, tmp_path, monkeypatch):
    out = tmp_path / "backups"
    monkeypatch.setenv("DB_PATH", str(db))
    monkeypatch.setenv("BACKUP_DIR", str(out))
    assert backup_db.main(["once"]) == 0
    (backup,) = out.glob("logs-*.db")
    _make_db(db, 3)
    assert backup_db.main(["restore", str(backup)]) == 0
    assert _count(db) == 5


def test_backup_replicates_offsite_and_prunes(db, tmp_path, monkeypatch):
    local_dir = tmp_path / "backups"
    offsite_dir = tmp_path / "offsite"
    monkeypatch.setenv("DB_PATH", str(db))
    monkeypatch.setenv("BACKUP_DIR", str(local_dir))
    monkeypatch.setenv("BACKUP_OFFSITE_DIR", str(offsite_dir))
    monkeypatch.setenv("BACKUP_KEEP", "2")

    for _ in range(3):
        assert backup_db.main(["once"]) == 0

    local_files = sorted(local_dir.glob("logs-*.db"))
    offsite_files = sorted(offsite_dir.glob("logs-*.db"))
    assert len(local_files) == 2
    assert len(offsite_files) == 2
    assert [p.name for p in local_files] == [p.name for p in offsite_files]
    assert all(backup_db.integrity_ok(p) for p in offsite_files)


def test_deploy_backup_wrapper_supports_verify_and_restore(db, tmp_path):
    deploy_script = Path(__file__).resolve().parents[2] / "deploy" / "backup_db.py"
    deploy_spec = importlib.util.spec_from_file_location("deploy_backup_db", deploy_script)
    deploy_mod = importlib.util.module_from_spec(deploy_spec)
    deploy_spec.loader.exec_module(deploy_mod)

    target = deploy_mod.backup_once(db, tmp_path / "backups", keep=3)
    assert target is not None and deploy_mod.integrity_ok(target)
    restored = tmp_path / "restored.db"
    deploy_mod.restore(target, restored)
    assert _count(restored) == 5


def test_offsite_command_failure_is_reported(db, tmp_path):
    import sys
    cmd = f'"{sys.executable}" -c "import sys; sys.exit(2)"'
    with pytest.raises(RuntimeError, match="off-site command exited 2"):
        backup_db.backup_once(
            db,
            tmp_path / "backups",
            offsite_cmd=cmd,
        )
