"""Create the first administrator for a TrustBox single-organization install."""

from __future__ import annotations

import argparse
import getpass
import sqlite3
import time
from pathlib import Path

from .saas_database import connect_database, initialize_database
from .saas_security import PASSWORD_HASHER, create_master_key, validate_email, validate_password


def create_initial_admin(data_dir: Path, email: str, display_name: str, password: str) -> None:
    email = validate_email(email)
    validate_password(password)
    display_name = display_name.strip()
    if not display_name or len(display_name) > 100:
        raise ValueError("이름을 1~100자로 입력하세요.")
    database_path = initialize_database(data_dir)
    create_master_key(data_dir.resolve())
    with connect_database(database_path) as connection:
        connection.execute("BEGIN IMMEDIATE")
        admin_exists = connection.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone()
        if admin_exists:
            raise ValueError("이 설치에는 이미 관리자가 있습니다.")
        connection.execute(
            "INSERT INTO users(email, display_name, password_hash, role, active, created_at) VALUES (?, ?, ?, 'admin', 1, ?)",
            (email, display_name, PASSWORD_HASHER.hash(password), int(time.time())),
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Create the initial TrustBox administrator")
    parser.add_argument("--data-dir", type=Path, default=Path("var/trustbox"))
    parser.add_argument("--email")
    parser.add_argument("--name")
    args = parser.parse_args()
    email = args.email or input("Company email: ").strip()
    display_name = args.name or input("Display name: ").strip()
    password = getpass.getpass("Password (12+ characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    try:
        create_initial_admin(args.data_dir, email, display_name, password)
    except (ValueError, sqlite3.IntegrityError) as error:
        raise SystemExit(str(error)) from error
    print(f"Initial administrator created for {email}.")
    print(f"Persistent data directory: {args.data_dir.resolve()}")


if __name__ == "__main__":
    main()
