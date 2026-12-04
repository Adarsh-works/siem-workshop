#!/usr/bin/env python3
"""Create or update an administrator account for Company Management Portal."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from models.user import User
from services.auth_service import validate_password_strength


def main() -> int:
    parser = argparse.ArgumentParser(description="Create an admin account in Company Management Portal")
    parser.add_argument("--username", default="admin", help="Admin username (default: admin)")
    parser.add_argument("--email", default="admin@company.local", help="Admin email")
    parser.add_argument("--full-name", default="Portal Administrator", help="Full name")
    parser.add_argument("--password", default=None, help="Admin password (prompted if omitted)")
    args = parser.parse_args()

    password = args.password or getpass.getpass("Enter admin password (min 8 chars, upper+lower+digit): ")
    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        print(f"Error: {pw_err}", file=sys.stderr)
        return 1

    app = create_app()
    logger = app.state.portal_logger
    db = app.state.session_factory()
    try:
        existing = db.query(User).filter(User.username == args.username).first()
        if existing:
            existing.role = "admin"
            existing.is_active = True
            existing.failed_login_attempts = 0
            existing.locked_until = None
            existing.set_password(password)
            db.commit()
            logger.log_event(
                "application",
                "USER_UPDATED",
                f"CLI script updated admin '{existing.username}'",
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
        db.add(user)
        db.commit()

        logger.log_event(
            "application",
            "USER_CREATED",
            f"CLI script created admin user '{user.username}'",
            severity="INFO",
            username="cli",
            details={"target_user": user.username, "role": "admin"},
        )
        print(f"Created admin user '{user.username}' ({user.email}).")
    finally:
        db.close()
        logger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
