"""Activity Management CRUD, search, and export routes."""

from __future__ import annotations

import csv
import io
import json

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.hooks import inspect_suspicious_fields
from app.logging.logger import get_client_ip, get_siem_logger
from app.models import ActivityRecord, User
from app.security import flash, require_user, verify_csrf
from app.templating import paginate_query, render_page

router = APIRouter(prefix="/activities", tags=["Activities"])


def _can_access_record(user: User, record: ActivityRecord) -> bool:
    return user.is_admin or record.owner_id == user.id


def _filtered_query(
    db: Session,
    user: User,
    q: str,
    category: str,
    status: str,
    severity: str,
):
    clean_q = q.strip()
    clean_cat = category.strip()
    clean_status = status.strip()
    clean_sev = severity.strip()

    query = db.query(ActivityRecord)
    if not user.is_admin:
        query = query.filter(ActivityRecord.owner_id == user.id)
    if clean_q:
        like_q = f"%{clean_q}%"
        query = query.filter(
            or_(
                ActivityRecord.title.ilike(like_q),
                ActivityRecord.description.ilike(like_q),
            )
        )
    if clean_cat in ActivityRecord.VALID_CATEGORIES:
        query = query.filter(ActivityRecord.category == clean_cat)
    if clean_status in ActivityRecord.VALID_STATUSES:
        query = query.filter(ActivityRecord.status == clean_status)
    if clean_sev in ActivityRecord.VALID_SEVERITIES:
        query = query.filter(ActivityRecord.severity == clean_sev)

    return query, {
        "q": clean_q,
        "category": clean_cat,
        "status": clean_status,
        "severity": clean_sev,
    }


@router.get("", name="activities.index")
def index(
    request: Request,
    q: str = Query(""),
    category: str = Query(""),
    status: str = Query(""),
    severity: str = Query(""),
    page: int = Query(1, ge=1),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    query, filters = _filtered_query(db, user, q, category, status, severity)
    pagination = paginate_query(
        query.order_by(ActivityRecord.created_at.desc()), page=page, per_page=15
    )
    return render_page(
        request,
        "activities/index.html",
        {
            "records": pagination.items,
            "pagination": pagination,
            "filters": filters,
            "categories": ActivityRecord.VALID_CATEGORIES,
            "statuses": ActivityRecord.VALID_STATUSES,
            "severities": ActivityRecord.VALID_SEVERITIES,
        },
    )


@router.get("/create", name="activities.create_activity")
def create_activity_page(request: Request, user: User = Depends(require_user)):
    return render_page(
        request,
        "activities/form.html",
        {
            "mode": "create",
            "form_data": {
                "title": "",
                "category": "audit",
                "status": "open",
                "severity": "LOW",
                "description": "",
            },
            "categories": ActivityRecord.VALID_CATEGORIES,
            "statuses": ActivityRecord.VALID_STATUSES,
            "severities": ActivityRecord.VALID_SEVERITIES,
        },
    )


@router.post("/create", name="activities.create_activity", dependencies=[Depends(verify_csrf)])
def create_activity_submit(
    request: Request,
    title: str = Form(""),
    category: str = Form("audit"),
    status: str = Form("open"),
    severity: str = Form("LOW"),
    description: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    clean_title = title.strip()
    clean_cat = category.strip()
    clean_status = status.strip()
    clean_sev = severity.strip().upper()
    clean_desc = description.strip()
    inspect_suspicious_fields(logger, {"title": clean_title, "description": clean_desc})

    form_data = {
        "title": clean_title,
        "category": clean_cat,
        "status": clean_status,
        "severity": clean_sev,
        "description": clean_desc,
    }

    if (
        not clean_title
        or len(clean_title) > 160
        or not clean_desc
        or clean_cat not in ActivityRecord.VALID_CATEGORIES
        or clean_status not in ActivityRecord.VALID_STATUSES
        or clean_sev not in ActivityRecord.VALID_SEVERITIES
    ):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid activity record submission by '{user.username}'",
            severity="WARNING",
            status_code=400,
        )
        flash(request, "Please complete all required fields with valid selections.", "danger")
        return render_page(
            request,
            "activities/form.html",
            {
                "mode": "create",
                "form_data": form_data,
                "categories": ActivityRecord.VALID_CATEGORIES,
                "statuses": ActivityRecord.VALID_STATUSES,
                "severities": ActivityRecord.VALID_SEVERITIES,
            },
            status_code=400,
        )

    record = ActivityRecord(
        title=clean_title,
        category=clean_cat,
        status=clean_status,
        severity=clean_sev,
        description=clean_desc,
        source_ip=get_client_ip(request),
        owner_id=user.id,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    logger.log_event(
        "application",
        "RECORD_CREATED",
        f"User '{user.username}' created activity record #{record.id}: {record.title}",
        severity="INFO",
        status_code=201,
        details={
            "record_id": record.id,
            "category": record.category,
            "status": record.status,
            "record_severity": record.severity,
        },
    )
    flash(request, "Activity record created.", "success")
    return RedirectResponse(url="/activities", status_code=303)


@router.get("/{record_id}/edit", name="activities.edit_activity")
def edit_activity_page(
    request: Request,
    record_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    record = db.get(ActivityRecord, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Record not found")
    if not _can_access_record(user, record):
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized edit of record #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"record_id": record.id, "owner_id": record.owner_id},
        )
        raise HTTPException(status_code=403, detail="Access denied")

    return render_page(
        request,
        "activities/form.html",
        {
            "mode": "edit",
            "record": record,
            "form_data": {
                "title": record.title,
                "category": record.category,
                "status": record.status,
                "severity": record.severity,
                "description": record.description,
            },
            "categories": ActivityRecord.VALID_CATEGORIES,
            "statuses": ActivityRecord.VALID_STATUSES,
            "severities": ActivityRecord.VALID_SEVERITIES,
        },
    )


@router.post("/{record_id}/edit", name="activities.edit_activity", dependencies=[Depends(verify_csrf)])
def edit_activity_submit(
    request: Request,
    record_id: int,
    title: str = Form(""),
    category: str = Form("audit"),
    status: str = Form("open"),
    severity: str = Form("LOW"),
    description: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    record = db.get(ActivityRecord, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Record not found")
    if not _can_access_record(user, record):
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized edit of record #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"record_id": record.id, "owner_id": record.owner_id},
        )
        raise HTTPException(status_code=403, detail="Access denied")

    clean_title = title.strip()
    clean_cat = category.strip()
    clean_status = status.strip()
    clean_sev = severity.strip().upper()
    clean_desc = description.strip()
    inspect_suspicious_fields(logger, {"title": clean_title, "description": clean_desc})

    form_data = {
        "title": clean_title,
        "category": clean_cat,
        "status": clean_status,
        "severity": clean_sev,
        "description": clean_desc,
    }

    if (
        not clean_title
        or len(clean_title) > 160
        or not clean_desc
        or clean_cat not in ActivityRecord.VALID_CATEGORIES
        or clean_status not in ActivityRecord.VALID_STATUSES
        or clean_sev not in ActivityRecord.VALID_SEVERITIES
    ):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid update payload for record #{record.id}",
            severity="WARNING",
            status_code=400,
        )
        flash(request, "Please provide valid record values.", "danger")
        return render_page(
            request,
            "activities/form.html",
            {
                "mode": "edit",
                "record": record,
                "form_data": form_data,
                "categories": ActivityRecord.VALID_CATEGORIES,
                "statuses": ActivityRecord.VALID_STATUSES,
                "severities": ActivityRecord.VALID_SEVERITIES,
            },
            status_code=400,
        )

    record.title = clean_title
    record.category = clean_cat
    record.status = clean_status
    record.severity = clean_sev
    record.description = clean_desc
    db.commit()

    logger.log_event(
        "application",
        "RECORD_UPDATED",
        f"User '{user.username}' updated activity record #{record.id}",
        severity="INFO",
        status_code=200,
        details={"record_id": record.id, "category": record.category, "status": record.status},
    )
    flash(request, "Activity record updated.", "success")
    return RedirectResponse(url="/activities", status_code=303)


@router.post("/{record_id}/delete", name="activities.delete_activity", dependencies=[Depends(verify_csrf)])
def delete_activity(
    request: Request,
    record_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    record = db.get(ActivityRecord, record_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Record not found")
    if not _can_access_record(user, record):
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized deletion of record #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"record_id": record.id, "owner_id": record.owner_id},
        )
        raise HTTPException(status_code=403, detail="Access denied")

    rec_title = record.title
    db.delete(record)
    db.commit()

    logger.log_event(
        "application",
        "RECORD_DELETED",
        f"User '{user.username}' deleted activity record #{record_id}: {rec_title}",
        severity="WARNING",
        status_code=200,
        details={"record_id": record_id},
    )
    flash(request, "Activity record deleted.", "info")
    return RedirectResponse(url="/activities", status_code=303)


@router.get("/export", name="activities.export_activities")
def export_activities(
    request: Request,
    format: str = Query("csv"),
    q: str = Query(""),
    category: str = Query(""),
    status: str = Query(""),
    severity: str = Query(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    export_format = format.strip().lower()
    query, filters = _filtered_query(db, user, q, category, status, severity)
    records = query.order_by(ActivityRecord.created_at.desc()).all()

    get_siem_logger(request).log_event(
        "application",
        "RECORD_EXPORTED",
        f"User '{user.username}' exported {len(records)} activity records as {export_format}",
        severity="INFO",
        status_code=200,
        details={"format": export_format, "count": len(records), "filters": filters},
    )

    if export_format == "json":
        payload = json.dumps([r.to_dict() for r in records], indent=2)
        return Response(
            content=payload,
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=activity_records.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["id", "title", "category", "status", "severity", "owner", "source_ip", "created_at", "description"]
    )
    for rec in records:
        writer.writerow([
            rec.id,
            rec.title,
            rec.category,
            rec.status,
            rec.severity,
            rec.owner.username if rec.owner else "",
            rec.source_ip or "",
            rec.created_at.isoformat() if rec.created_at else "",
            rec.description,
        ])

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=activity_records.csv"},
    )
