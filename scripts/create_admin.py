#!/usr/bin/env python3
"""Create or promote an administrator account for SIEM Lab Portal."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from app.extensions import db
from app.logging.logger import get_siem_logger
from app.models import User


def main() -> int:
    parser = argparse.ArgumentParser(description="Create an admin account in SIEM Lab Portal")
    parser.add_argument("--username", default="admin", help="Admin username (default: admin)")
    parser.add_argument("--email", default="admin@siem-lab.local", help="Admin email")
    parser.add_argument("--full-name", default="Lab Administrator", help="Full name")
    parser.add_argument("--password", default=None, help="Admin password (prompted if omitted)")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Enter admin password (min 8 chars): ")
    if len(password) < 8:
        print("Error: password must be at least 8 characters.", file=sys.stderr)
        return 1

    app = create_app()
    with app.app_context():
        existing = User.query.filter_by(username=args.username).first()
        if existing:
            existing.role = "admin"
            existing.is_active = True
            existing.failed_login_attempts = 0
            existing.locked_until = None
            existing.set_password(password)
            db.session.commit()
            get_siem_logger().log_event(
                "application",
                "USER_UPDATED",
                f"CLI script updated/promoted admin '{existing.username}'",
                severity="INFO",
                username="cli",
                details={"target_user": existing.username, "role": "admin"},
            )
            print(f"Updated existing user '{existing.username}' as active admin.")
            return 0

        user = User(
            username=args.username,
            email=args.email.lower(),
            full_name=args.full_name,
            role="admin",
            is_active=True,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        get_siem_logger().log_event(
            "application",
            "USER_CREATED",
            f"CLI script created admin user '{user.username}'",
            severity="INFO",
            username="cli",
            details={"target_user": user.username, "role": "admin"},
        )
        print(f"Created admin user '{user.username}' ({user.email}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
