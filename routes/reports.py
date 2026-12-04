"""Search and Reports endpoints with date/category filtering and CSV/JSON export."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging_config import get_portal_logger
from app.security import require_user
from models.record import CompanyRecord
from models.user import User
from services.record_service import query_records
from services.report_service import generate_records_report

router = APIRouter(prefix="/api/v1/reports", tags=["Reports"])


@router.get("")
def search_reports(
    q: str = Query(""),
    category: str = Query(""),
    status: str = Query(""),
    start_date: str = Query(""),
    end_date: str = Query(""),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=100),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    query = query_records(
        db,
        user,
        q=q.strip(),
        category=category.strip(),
        status=status.strip(),
        start_date=start_date.strip(),
        end_date=end_date.strip(),
    )
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    return {
        "items": [r.to_dict() for r in items],
        "count": len(items),
        "total": total,
        "page": page,
        "per_page": per_page,
        "categories": list(CompanyRecord.VALID_CATEGORIES),
        "statuses": list(CompanyRecord.VALID_STATUSES),
    }


@router.get("/export")
def export_reports(
    request: Request,
    format: str = Query("csv"),
    q: str = Query(""),
    category: str = Query(""),
    status: str = Query(""),
    start_date: str = Query(""),
    end_date: str = Query(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    export_format = format.strip().lower()
    payload, mimetype, filename, count = generate_records_report(
        db,
        user,
        q=q.strip(),
        category=category.strip(),
        status=status.strip(),
        start_date=start_date.strip(),
        end_date=end_date.strip(),
        export_format=export_format,
    )

    get_portal_logger(request).log_event(
        "application",
        "REPORT_EXPORTED",
        f"User '{user.username}' exported {count} records ({export_format})",
        severity="INFO",
        status_code=200,
        details={
            "format": export_format,
            "count": count,
            "category": category.strip(),
            "start_date": start_date.strip(),
            "end_date": end_date.strip(),
        },
    )

    return Response(
        content=payload,
        media_type=mimetype,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
