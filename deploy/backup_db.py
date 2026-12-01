"""Periodic online backup of the THREAT-NEXUS SQLite database.

Thin entrypoint kept in ``deploy/`` for compatibility; delegates to
``backend/scripts/backup_db.py`` (or runs the same verified WAL-safe backup,
``PRAGMA integrity_check``, stale ``-wal``/``-shm`` cleanup on restore, and
optional off-site copy).

Restore (stop the API first so nothing is writing):
  docker compose stop api backup
  docker compose run --rm backup python scripts/backup_db.py restore \\
      /backups/logs-YYYYmmdd-HHMMSS-ffffff.db
  docker compose start api backup
Test a restore monthly using ``deploy/restore_test.sh``.
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_BACKEND_SCRIPT = (
    Path(__file__).resolve().parents[1] / "backend" / "scripts" / "backup_db.py"
)
_SPEC = importlib.util.spec_from_file_location("backend_backup_db", _BACKEND_SCRIPT)
_MODULE = importlib.util.module_from_spec(_SPEC)
assert _SPEC and _SPEC.loader
_SPEC.loader.exec_module(_MODULE)

integrity_ok = _MODULE.integrity_ok
backup_once = _MODULE.backup_once
restore = _MODULE.restore
copy_offsite = _MODULE.copy_offsite
main = _MODULE.main

if __name__ == "__main__":
    sys.exit(main())
