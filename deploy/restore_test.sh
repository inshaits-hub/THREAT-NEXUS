#!/usr/bin/env bash
# Monthly restore drill for THREAT-NEXUS SQLite backups.
# Touches NO live database: restores the latest (or specified) backup into a
# disposable scratch DB, verifies PRAGMA integrity_check, and reports row counts.
#
# Usage:
#   ./deploy/restore_test.sh [path/to/logs-YYYYmmdd-HHMMSS.db]
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-./backups}"
BACKUP_FILE="${1:-}"
SCRIPT_PATH="${BACKUP_SCRIPT:-backend/scripts/backup_db.py}"

if [ -z "$BACKUP_FILE" ]; then
  BACKUP_FILE="$(ls -1t "$BACKUP_DIR"/logs-*.db 2>/dev/null | head -n 1 || true)"
fi

if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
  echo "[restore-test] ERROR: no backup file found in '$BACKUP_DIR'." >&2
  exit 1
fi

SCRATCH_DIR="$(mktemp -d)"
trap 'rm -rf "$SCRATCH_DIR"' EXIT
SCRATCH_DB="$SCRATCH_DIR/drill.db"

if command -v docker >/dev/null 2>&1 && docker compose ps -q backup >/dev/null 2>&1 && [ -n "$(docker compose ps -q backup)" ]; then
  FILE_IN_CONTAINER="/backups/$(basename "$BACKUP_FILE")"
  echo "[restore-test] verifying $FILE_IN_CONTAINER inside backup container"
  docker compose run --rm --no-deps backup python scripts/backup_db.py verify "$FILE_IN_CONTAINER"
  echo "[restore-test] restoring into scratch DB inside container"
  docker compose run --rm --no-deps -e DB_PATH=/tmp/drill.db backup \
    sh -c "python scripts/backup_db.py restore '$FILE_IN_CONTAINER' && python scripts/backup_db.py verify /tmp/drill.db && rm -f /tmp/drill.db /tmp/drill.db-wal /tmp/drill.db-shm"
else
  PYTHON_BIN="${PYTHON_BIN:-python3}"
  if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
    PYTHON_BIN="python"
  fi
  echo "[restore-test] verifying $BACKUP_FILE locally"
  "$PYTHON_BIN" "$SCRIPT_PATH" verify "$BACKUP_FILE"
  echo "[restore-test] restoring into scratch DB $SCRATCH_DB"
  "$PYTHON_BIN" -c "
import pathlib, sqlite3, sys
sys.path.insert(0, 'backend/scripts')
import backup_db
backup_db.restore(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
assert backup_db.integrity_ok(pathlib.Path(sys.argv[2])), 'restored DB failed integrity_check'
conn = sqlite3.connect(sys.argv[2])
try:
    tables = [r[0] for r in conn.execute(\"SELECT name FROM sqlite_master WHERE type='table'\").fetchall()]
    counts = {t: conn.execute(f'SELECT COUNT(*) FROM \"{t}\"').fetchone()[0] for t in tables}
    print('[restore-test] verified tables:', counts)
finally:
    conn.close()
" "$BACKUP_FILE" "$SCRATCH_DB"
fi

echo "[restore-test] PASS: $(basename "$BACKUP_FILE") restored and verified cleanly."
