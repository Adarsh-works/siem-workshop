"""Search and export service for Company Management Portal reports."""

from __future__ import annotations

import csv
import io
import json

from sqlalchemy.orm import Session

from models.record import CompanyRecord
from models.user import User
from services.record_service import query_records


def generate_records_report(
    db: Session,
    user: User,
    *,
    q: str = "",
    category: str = "",
    status: str = "",
    start_date: str = "",
    end_date: str = "",
    export_format: str = "csv",
) -> tuple[str, str, str, int]:
    records: list[CompanyRecord] = query_records(
        db,
        user,
        q=q,
        category=category,
        status=status,
        start_date=start_date,
        end_date=end_date,
    ).all()

    if export_format == "json":
        payload = json.dumps([r.to_dict() for r in records], indent=2)
        return payload, "application/json", "company_records_report.json", len(records)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "id",
        "reference_code",
        "title",
        "category",
        "status",
        "record_date",
        "amount",
        "employee",
        "owner",
        "notes",
    ])
    for rec in records:
        writer.writerow([
            rec.id,
            rec.reference_code,
            rec.title,
            rec.category,
            rec.status,
            rec.record_date.isoformat() if rec.record_date else "",
            rec.amount if rec.amount is not None else "",
            rec.employee.full_name if rec.employee else "",
            rec.owner.username if rec.owner else "",
            rec.notes,
        ])
    return output.getvalue(), "text/csv", "company_records_report.csv", len(records)
