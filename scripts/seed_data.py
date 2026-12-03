#!/usr/bin/env python3
"""Seed synthetic test users and operational activity records for workshop labs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from app.extensions import db
from app.logging.logger import get_siem_logger
from app.models import ActivityRecord, User


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed synthetic lab users and activity records")
    parser.add_argument(
        "--default-password",
        default="LabAnalyst#2026",
        help="Password assigned to synthetic lab test accounts",
    )
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        logger = get_siem_logger()
        synthetic_users = [
            ("soc_analyst1", "analyst1@siem-lab.local", "Alex Rivera", "user"),
            ("soc_analyst2", "analyst2@siem-lab.local", "Priya Nair", "user"),
            ("ir_lead", "irlead@siem-lab.local", "Jordan Chen", "admin"),
        ]
        created_users = []
        for uname, email, fname, role in synthetic_users:
            user = User.query.filter_by(username=uname).first()
            if user is None:
                user = User(username=uname, email=email, full_name=fname, role=role, is_active=True)
                user.set_password(args.default_password)
                db.session.add(user)
                db.session.flush()
                created_users.append(user)
                logger.log_event(
                    "application",
                    "USER_CREATED",
                    f"Seeded synthetic workshop account '{uname}'",
                    severity="INFO",
                    username="cli",
                    details={"target_user": uname, "role": role},
                )

        if ActivityRecord.query.count() == 0:
            owner = User.query.first()
            if owner:
                samples = [
                    ("Verify Splunk Universal Forwarder TLS handshake", "audit", "resolved", "LOW", "Confirmed UF connectivity to Windows 11 Splunk indexer on port 9997."),
                    ("Investigate repeated SSH/portal login failures", "investigation", "in_progress", "HIGH", "Correlated authentication.jsonl LOGIN_FAILED events from 198.51.100.23."),
                    ("Nginx reverse proxy rate-limit tuning", "change", "open", "MEDIUM", "Reviewed X-Forwarded-For header preservation and 429 response logging."),
                    ("PostgreSQL slow query threshold validation", "maintenance", "open", "LOW", "Validated DB_SLOW_QUERY logging at 100ms threshold."),
                ]
                for title, cat, status, sev, desc in samples:
                    rec = ActivityRecord(
                        title=title,
                        category=cat,
                        status=status,
                        severity=sev,
                        description=desc,
                        source_ip="127.0.0.1",
                        owner_id=owner.id,
                    )
                    db.session.add(rec)
                    db.session.flush()
                    logger.log_event(
                        "application",
                        "RECORD_CREATED",
                        f"Seeded activity record #{rec.id}: {rec.title}",
                        severity="INFO",
                        username=owner.username,
                        details={"record_id": rec.id, "category": cat},
                    )

        db.session.commit()
        print(f"Seed complete. New synthetic users created: {len(created_users)}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
