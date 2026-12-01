"""Interactively provision the initial admin or an analyst account."""

from __future__ import annotations

import argparse
import getpass
import sys

try:
    from . import auth, database
except ImportError:  # pragma: no cover - direct script execution
    import auth
    import database


def main(argv: list[str] | None = None) -> int:
    """Provision one explicitly named account from interactive input."""
    parser = argparse.ArgumentParser(
        description="Provision an explicitly named THREAT-NEXUS account."
    )
    parser.add_argument("--role", required=True, choices=("admin", "analyst"))
    args = parser.parse_args(argv)

    database.init_db()
    username = input("Username: ").strip()
    password = getpass.getpass("Password (minimum 12 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        print("Passwords do not match.", file=sys.stderr)
        return 2
    try:
        user_id = auth.create_user(username, password, args.role)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(f"Provisioned {args.role} account (user id {user_id}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
