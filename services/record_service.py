"""Company operational records CRUD and search service."""

from __future__ import annotations

from datetime import date

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.logging_config import PortalLogger
from models.record import CompanyRecord
from models.user import User


def _parse_date(val: str | date | None) -> date | None:
    if isinstance(val, date):
        return val
    if not val:
        return None
    try:
        return date.fromisoformat(str(val).strip())
    except ValueError:
        return None


def query_records(
    db: Session,
    user: User,
    *,
    q: str = "",
    category: str = "",
    status: str = "",
    start_date: str = "",
    end_date: str = "",
):
    query = db.query(CompanyRecord)
    if not user.is_admin:
        query = query.filter(CompanyRecord.owner_id == user.id)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            or_(
                CompanyRecord.reference_code.ilike(like_q),
                CompanyRecord.title.ilike(like_q),
                CompanyRecord.notes.ilike(like_q),
            )
        )
    if category in CompanyRecord.VALID_CATEGORIES:
        query = query.filter(CompanyRecord.category == category)
    if status in CompanyRecord.VALID_STATUSES:
        query = query.filter(CompanyRecord.status == status)

    start_d = _parse_date(start_date)
    end_d = _parse_date(end_date)
    if start_d:
        query = query.filter(CompanyRecord.record_date >= start_d)
    if end_d:
        query = query.filter(CompanyRecord.record_date <= end_d)

    return query.order_by(CompanyRecord.record_date.desc(), CompanyRecord.created_at.desc())


def create_record(
    db: Session,
    data: dict,
    *,
    actor: User,
    logger: PortalLogger,
) -> tuple[CompanyRecord | None, str | None, int]:
    ref_code = (data.get("reference_code") or "").strip().upper()
    title = (data.get("title") or "").strip()
    category = (data.get("category") or "operations").strip()
    status = (data.get("status") or "pending").strip()
    notes = (data.get("notes") or "").strip()
    record_date = _parse_date(data.get("record_date")) or date.today()

    amount = None
    raw_amount = data.get("amount")
    if raw_amount not in (None, ""):
        try:
            amount = float(raw_amount)
        except (TypeError, ValueError):
            return None, "Amount must be a valid number.", 400

    employee_id = None
    raw_emp = data.get("employee_id")
    if raw_emp not in (None, ""):
        try:
            employee_id = int(raw_emp)
        except (TypeError, ValueError):
            return None, "Invalid employee selection.", 400

    if (
        not ref_code
        or not title
        or len(title) > 160
        or not notes
        or category not in CompanyRecord.VALID_CATEGORIES
        or status not in CompanyRecord.VALID_STATUSES
    ):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid company record payload by '{actor.username}'",
            severity="WARNING",
            status_code=400,
        )
        return None, "Reference code, title, category, status, and notes are required.", 400

    if db.query(CompanyRecord).filter(CompanyRecord.reference_code == ref_code).first():
        return None, "Reference code already exists.", 409

    rec = CompanyRecord(
        reference_code=ref_code,
        title=title,
        category=category,
        status=status,
        record_date=record_date,
        amount=amount,
        notes=notes,
        employee_id=employee_id,
        owner_id=actor.id,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    logger.log_event(
        "application",
        "RECORD_CREATED",
        f"User '{actor.username}' created record {rec.reference_code}: {rec.title}",
        severity="INFO",
        status_code=201,
        details={"record_id": rec.id, "reference_code": rec.reference_code, "category": rec.category},
    )
    return rec, None, 201


def update_record(
    db: Session,
    rec: CompanyRecord,
    data: dict,
    *,
    actor: User,
    logger: PortalLogger,
    partial: bool = False,
) -> tuple[bool, str | None, int]:
    if not partial or "reference_code" in data:
        ref_code = (data.get("reference_code") or "").strip().upper()
        if not ref_code:
            return False, "Reference code is required.", 400
        conflict = db.query(CompanyRecord).filter(
            CompanyRecord.reference_code == ref_code, CompanyRecord.id != rec.id
        ).first()
        if conflict:
            return False, "Reference code already exists.", 409
        rec.reference_code = ref_code

    if not partial or "title" in data:
        title = (data.get("title") or "").strip()
        if not title or len(title) > 160:
            return False, "Title is required (max 160 chars).", 400
        rec.title = title

    if not partial or "category" in data:
        category = (data.get("category") or "").strip()
        if category not in CompanyRecord.VALID_CATEGORIES:
            return False, "Invalid record category.", 400
        rec.category = category

    if not partial or "status" in data:
        status = (data.get("status") or "").strip()
        if status not in CompanyRecord.VALID_STATUSES:
            return False, "Invalid record status.", 400
        rec.status = status

    if not partial or "notes" in data:
        notes = (data.get("notes") or "").strip()
        if not notes:
            return False, "Notes are required.", 400
        rec.notes = notes

    if "record_date" in data and data.get("record_date"):
        parsed = _parse_date(data.get("record_date"))
        if parsed is None:
            return False, "Invalid record_date format (expected YYYY-MM-DD).", 400
        rec.record_date = parsed

    if "amount" in data:
        raw_amount = data.get("amount")
        if raw_amount in (None, ""):
            rec.amount = None
        else:
            try:
                rec.amount = float(raw_amount)
            except (TypeError, ValueError):
                return False, "Amount must be numeric.", 400

    if "employee_id" in data:
        raw_emp = data.get("employee_id")
        if raw_emp in (None, ""):
            rec.employee_id = None
        else:
            try:
                rec.employee_id = int(raw_emp)
            except (TypeError, ValueError):
                return False, "Invalid employee_id.", 400

    db.commit()
    db.refresh(rec)
    logger.log_event(
        "application",
        "RECORD_UPDATED",
        f"User '{actor.username}' updated record {rec.reference_code}",
        severity="INFO",
        status_code=200,
        details={"record_id": rec.id, "reference_code": rec.reference_code, "status": rec.status},
    )
    return True, None, 200


def delete_record(db: Session, rec: CompanyRecord, *, actor: User, logger: PortalLogger) -> None:
    rec_id = rec.id
    ref = rec.reference_code
    db.delete(rec)
    db.commit()
    logger.log_event(
        "application",
        "RECORD_DELETED",
        f"User '{actor.username}' deleted record {ref}",
        severity="WARNING",
        status_code=200,
        details={"record_id": rec_id, "reference_code": ref},
    )
