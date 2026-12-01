"""Backup, verify and restore the THREAT-NEXUS SQLite database.

Backups use SQLite's online backup API, which is safe while the API is writing
in WAL mode (a plain file copy is not). Every backup is integrity-checked
before it is kept; a bad one is deleted and reported instead of silently
replacing a good one.

Commands (run from /app inside the image, or from backend/ on a laptop):

  python scripts/backup_db.py            loop: back up now, then every N hours
  python scripts/backup_db.py once       one backup, then exit
  python scripts/backup_db.py verify FILE      integrity-check a backup file
  python scripts/backup_db.py restore FILE     replace the live database

Environment:
  DB_PATH                 database to back up        (default /data/logs.db)
  BACKUP_DIR              where backups are written  (default /backups)
  BACKUP_OFFSITE_DIR      optional second local/mounted folder for off-site copies
  BACKUP_OFFSITE_CMD      optional command template (e.g. "rclone copy {file} remote:bucket")
  BACKUP_INTERVAL_HOURS   hours between backups      (default 24)
  BACKUP_KEEP             how many backups to keep   (default 7)

Restore with Docker (stop the API first so nothing is writing):

  docker compose stop api backup
  docker compose run --rm backup python scripts/backup_db.py restore \\
      /backups/logs-YYYYmmdd-HHMMSS.db
  docker compose start api backup

``restore`` refuses a corrupt backup, keeps a safety copy of the database it
replaces, deletes stale -wal/-shm files (a leftover WAL would be replayed on
top of the restored file) and hands the file back to the owner of its folder.
Test a restore at least once a month.
"""
from __future__ import annotations

import argparse
import os
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional

BACKUP_GLOB = "logs-*.db"


def log(message: str) -> None:
    print(f"[backup] {message}", flush=True)


def integrity_ok(path: Path) -> bool:
    """True when ``path`` is a readable SQLite file that passes integrity_check."""
    try:
        uri = Path(path).resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=30)
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return False
    return rows == [("ok",)]


def _copy_with_backup_api(src_path: Path, dst_path: Path, read_only: bool = False) -> None:
    """Consistent copy of a SQLite database using the online backup API."""
    if read_only:
        src = sqlite3.connect(Path(src_path).resolve().as_uri() + "?mode=ro",
                              uri=True, timeout=30)
    else:
        src = sqlite3.connect(src_path, timeout=30)
    dst = sqlite3.connect(dst_path)
    try:
        src.backup(dst)
        # Make the copy one self-contained file (no -wal/-shm side files).
        dst.execute("PRAGMA journal_mode=DELETE")
    finally:
        dst.close()
        src.close()


def _unique_target(backup_dir: Path) -> Path:
    # Fixed-width timestamp with microseconds: names sort in creation order,
    # which prune() relies on, and two backups never share a name.
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    return backup_dir / f"logs-{stamp}.db"


def _match_owner(db_path: Path) -> None:
    """When running as root, give any -wal/-shm files we caused to the DB's owner.

    Reading a WAL database can create these side files. If root owned them, the
    API (an unprivileged user) could no longer open the database after a restart.
    """
    if not (hasattr(os, "geteuid") and os.geteuid() == 0) or not db_path.exists():
        return
    owner = db_path.stat()
    for suffix in ("-wal", "-shm"):
        side = Path(str(db_path) + suffix)
        if side.exists():
            os.chown(side, owner.st_uid, owner.st_gid)


def prune(backup_dir: Path, keep: int) -> None:
    """Keep only the newest ``keep`` backups (names sort by timestamp)."""
    for old in sorted(Path(backup_dir).glob(BACKUP_GLOB))[:-max(1, keep)]:
        old.unlink()


def copy_offsite(
    backup_file: Path,
    offsite_dir: Optional[Path] = None,
    offsite_cmd: Optional[str] = None,
    keep: int = 7,
) -> Optional[Path]:
    """Replicate a verified backup to a secondary folder and/or external command."""
    copied_path: Optional[Path] = None
    if offsite_dir:
        dest_dir = Path(offsite_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / backup_file.name
        staged = dest.with_name(dest.name + ".tmp")
        try:
            shutil.copy2(backup_file, staged)
            if not integrity_ok(staged):
                raise RuntimeError("off-site backup copy failed integrity check")
            os.replace(staged, dest)
        finally:
            if staged.exists():
                staged.unlink()
        prune(dest_dir, keep)
        log(f"replicated off-site copy to {dest}")
        copied_path = dest

    if offsite_cmd and offsite_cmd.strip():
        argv = [
            part.replace("{file}", str(backup_file))
            for part in shlex.split(offsite_cmd)
        ]
        if "{file}" not in offsite_cmd:
            argv.append(str(backup_file))
        result = subprocess.run(argv, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            err = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(
                f"off-site command exited {result.returncode}: {err}"
            )
        log("off-site upload command succeeded")

    return copied_path


def backup_once(
    db_path: Path,
    backup_dir: Path,
    keep: int = 7,
    offsite_dir: Optional[Path] = None,
    offsite_cmd: Optional[str] = None,
) -> Optional[Path]:
    """Write one verified backup, replicate off-site if configured, and prune old ones."""
    db_path, backup_dir = Path(db_path), Path(backup_dir)
    if not db_path.exists():
        log(f"{db_path} does not exist yet, skipping")
        return None

    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
    except PermissionError as exc:
        raise PermissionError(
            f"Cannot write to {backup_dir} ({exc}). "
            "Check bind-mount ownership or run the backup container as root (user: 0:0)."
        ) from exc

    target = _unique_target(backup_dir)
    partial = target.with_name(target.name + ".tmp")  # not matched by BACKUP_GLOB
    try:
        _copy_with_backup_api(db_path, partial, read_only=True)
        if not integrity_ok(partial):
            raise RuntimeError("backup failed its integrity check")
        os.replace(partial, target)
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied writing backup {target}: {exc}"
        ) from exc
    finally:
        if partial.exists():
            partial.unlink()
        _match_owner(db_path)

    prune(backup_dir, keep)
    log(f"wrote {target} ({target.stat().st_size} bytes)")
    copy_offsite(target, offsite_dir=offsite_dir, offsite_cmd=offsite_cmd, keep=keep)
    return target


def restore(backup_file: Path, db_path: Path) -> Path:
    """Replace ``db_path`` with ``backup_file``. Stop the API before calling.

    Returns the path of the safety copy of the old database ("" path if the
    database did not exist).
    """
    backup_file, db_path = Path(backup_file), Path(db_path)
    if not backup_file.is_file():
        raise FileNotFoundError(f"backup file not found: {backup_file}")
    if not integrity_ok(backup_file):
        raise RuntimeError(f"{backup_file} failed its integrity check; refusing to restore")

    db_path.parent.mkdir(parents=True, exist_ok=True)

    safety = Path("")
    if db_path.exists():
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        safety = db_path.with_name(f"{db_path.name}.pre-restore-{stamp}")
        try:
            _copy_with_backup_api(db_path, safety, read_only=True)
        except sqlite3.Error:  # damaged live database: keep the raw file instead
            shutil.copy2(db_path, safety)

    staged = db_path.with_name(db_path.name + ".restoring")
    try:
        _copy_with_backup_api(backup_file, staged, read_only=True)
        if not integrity_ok(staged):
            raise RuntimeError("restored copy failed its integrity check")
        # A leftover WAL would be replayed on top of the restored file.
        for suffix in ("-wal", "-shm"):
            Path(str(db_path) + suffix).unlink(missing_ok=True)
        os.replace(staged, db_path)
    finally:
        if staged.exists():
            staged.unlink()

    # Running as root (the backup container) would leave the file unreadable
    # for the API's unprivileged user, so give it to the folder's owner.
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        owner = db_path.parent.stat()
        os.chown(db_path, owner.st_uid, owner.st_gid)

    log(f"restored {db_path} from {backup_file}")
    if safety != Path(""):
        log(f"previous database kept at {safety}")
    return safety


def run_loop(
    db_path: Path,
    backup_dir: Path,
    keep: int,
    interval_hours: float,
    offsite_dir: Optional[Path] = None,
    offsite_cmd: Optional[str] = None,
) -> None:
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        try:
            backup_once(
                db_path,
                backup_dir,
                keep,
                offsite_dir=offsite_dir,
                offsite_cmd=offsite_cmd,
            )
        except Exception as exc:  # keep the loop alive on a bad run
            log(f"FAILED: {exc}")
        stop.wait(interval_hours * 3600)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?", default="loop",
                        choices=["loop", "once", "verify", "restore"])
    parser.add_argument("file", nargs="?", help="backup file (verify / restore)")
    parser.add_argument("--once", action="store_true", help="same as the 'once' command")
    args = parser.parse_args(argv)

    db_path = Path(os.environ.get("DB_PATH", "/data/logs.db"))
    backup_dir = Path(os.environ.get("BACKUP_DIR", "/backups"))
    offsite_raw = os.environ.get("BACKUP_OFFSITE_DIR", "").strip()
    offsite_dir = Path(offsite_raw) if offsite_raw else None
    offsite_cmd = os.environ.get("BACKUP_OFFSITE_CMD", "").strip() or None
    interval = float(os.environ.get("BACKUP_INTERVAL_HOURS", "24"))
    keep = max(1, int(os.environ.get("BACKUP_KEEP", "7")))

    command = "once" if args.once else args.command
    if command in ("verify", "restore") and not args.file:
        parser.error(f"'{command}' needs a backup file")

    try:
        if command == "once":
            backup_once(
                db_path,
                backup_dir,
                keep,
                offsite_dir=offsite_dir,
                offsite_cmd=offsite_cmd,
            )
        elif command == "verify":
            ok = integrity_ok(Path(args.file))
            log(f"{args.file}: {'OK' if ok else 'CORRUPT'}")
            return 0 if ok else 1
        elif command == "restore":
            restore(Path(args.file), db_path)
        else:
            run_loop(
                db_path,
                backup_dir,
                keep,
                interval,
                offsite_dir=offsite_dir,
                offsite_cmd=offsite_cmd,
            )
    except Exception as exc:
        log(f"FAILED: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
