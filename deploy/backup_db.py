"""Periodic online backup of the THREAT-NEXUS SQLite database.

Uses SQLite's backup API, which is safe while the API is writing in WAL
mode (a plain file copy is not).

Environment:
  DB_PATH                 database to back up        (default /data/logs.db)
  BACKUP_DIR              where backups are written  (default /backups)
  BACKUP_INTERVAL_HOURS   hours between backups      (default 24)
  BACKUP_KEEP             how many backups to keep   (default 7)

Run once and exit:  python backup_db.py --once

Restore (stop the API first so nothing is writing):
  docker compose stop api backup
  docker compose run --rm --no-deps -v ./backups:/backups api \
      cp /backups/logs-YYYYmmdd-HHMMSS.db /app/instance/logs.db
  docker compose start api backup
Test a restore at least once a month.
"""
from __future__ import annotations

import os
import sqlite3
import sys
import time
from datetime import datetime
from pathlib import Path

DB_PATH = Path(os.environ.get("DB_PATH", "/data/logs.db"))
BACKUP_DIR = Path(os.environ.get("BACKUP_DIR", "/backups"))
INTERVAL_HOURS = float(os.environ.get("BACKUP_INTERVAL_HOURS", "24"))
KEEP = max(1, int(os.environ.get("BACKUP_KEEP", "7")))


def backup_once() -> Path | None:
    """Write one backup file and prune old ones. Returns the new path."""
    if not DB_PATH.exists():
        print(f"[backup] {DB_PATH} does not exist yet, skipping", flush=True)
        return None

    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    target = BACKUP_DIR / f"logs-{datetime.now():%Y%m%d-%H%M%S}.db"

    src = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30)
    dst = sqlite3.connect(target)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    # Keep only the newest KEEP backups (names sort by timestamp).
    backups = sorted(BACKUP_DIR.glob("logs-*.db"))
    for old in backups[:-KEEP]:
        old.unlink()

    print(f"[backup] wrote {target} ({target.stat().st_size} bytes)", flush=True)
    return target


def main() -> None:
    if "--once" in sys.argv:
        backup_once()
        return
    while True:
        try:
            backup_once()
        except Exception as exc:  # keep the loop alive on a bad run
            print(f"[backup] failed: {exc}", flush=True)
        time.sleep(INTERVAL_HOURS * 3600)


if __name__ == "__main__":
    main()