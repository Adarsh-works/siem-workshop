#!/usr/bin/env python3
"""Seed sample company users, employees, and operational records for workshop use."""

from __future__ import annotations

import argparse
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app
from models.employee import Employee
from models.record import CompanyRecord
from models.user import User


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed sample company data")
    parser.add_argument(
        "--default-password",
        default="PortalStaff#2026",
        help="Password assigned to sample staff accounts",
    )
    args = parser.parse_args()

    app = create_app()
    logger = app.state.portal_logger
    db = app.state.session_factory()
    try:
        sample_users = [
            ("j.miller", "j.miller@company.local", "Jordan Miller", "manager"),
            ("p.nair", "p.nair@company.local", "Priya Nair", "staff"),
            ("a.rivera", "a.rivera@company.local", "Alex Rivera", "staff"),
        ]
        for uname, email, fname, role in sample_users:
            if db.query(User).filter(User.username == uname).first() is None:
                u = User(username=uname, email=email, full_name=fname, role=role, is_active=True)
                u.set_password(args.default_password)
                db.add(u)
        db.flush()

        owner = db.query(User).first()
        if db.query(Employee).count() == 0:
            employees = [
                ("EMP-1001", "Jordan Miller", "j.miller@company.local", "Operations", "Operations Manager", "active", "+1-555-0101", date.today() - timedelta(days=400)),
                ("EMP-1002", "Priya Nair", "p.nair@company.local", "Engineering", "Platform Engineer", "active", "+1-555-0102", date.today() - timedelta(days=240)),
                ("EMP-1003", "Alex Rivera", "a.rivera@company.local", "Finance", "Financial Analyst", "active", "+1-555-0103", date.today() - timedelta(days=120)),
                ("EMP-1004", "Kim Chen", "k.chen@company.local", "IT", "Systems Administrator", "on_leave", "+1-555-0104", date.today() - timedelta(days=600)),
            ]
            for code, name, email, dept, title, status, phone, hdate in employees:
                db.add(
                    Employee(
                        employee_code=code,
                        full_name=name,
                        email=email,
                        department=dept,
                        job_title=title,
                        employment_status=status,
                        phone=phone,
                        hire_date=hdate,
                        created_by_id=owner.id if owner else None,
                    )
                )
            db.flush()

        if db.query(CompanyRecord).count() == 0 and owner is not None:
            first_emp = db.query(Employee).first()
            records = [
                ("REC-2026-001", "Q4 Server Hardware Procurement", "procurement", "approved", date.today() - timedelta(days=10), 14500.00, "Approved hardware refresh order for regional office."),
                ("REC-2026-002", "Annual Employee Handbook Sign-off", "hr", "pending", date.today() - timedelta(days=3), None, "Pending department acknowledgements."),
                ("REC-2026-003", "Workstation Asset Inventory Audit", "it_asset", "approved", date.today() - timedelta(days=1), None, "Completed quarterly laptop serial number reconciliation."),
                ("REC-2026-004", "Monthly Vendor Invoice Batch", "finance", "draft", date.today(), 3250.75, "Draft invoice batch awaiting finance review."),
            ]
            for ref, title, cat, status, rdate, amt, notes in records:
                db.add(
                    CompanyRecord(
                        reference_code=ref,
                        title=title,
                        category=cat,
                        status=status,
                        record_date=rdate,
                        amount=amt,
                        notes=notes,
                        employee_id=first_emp.id if first_emp else None,
                        owner_id=owner.id,
                    )
                )

        db.commit()
        print("Sample users, employees, and company records seeded.")
    finally:
        db.close()
        logger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
