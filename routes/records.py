"""Company operational records REST endpoints (GET, POST, PUT, PATCH, DELETE)."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.hooks import inspect_suspicious_fields
from app.logging_config import get_portal_logger
from app.security import require_user, require_verified_user
from models.record import CompanyRecord
from models.user import User
from services.record_service import (
    create_record,
    delete_record,
    query_records,
    update_record,
)

router = APIRouter(prefix="/api/v1/records", tags=["Records"])


def _ensure_record_access(request: Request, user: User, rec: CompanyRecord) -> None:
    if not (user.is_admin or rec.owner_id == user.id):
        request.state.access_denied_logged = True
        get_portal_logger(request).log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized {request.method} on record #{rec.id}",
            severity="WARNING",
            username=user.username,
            status_code=403,
        )
        raise HTTPException(status_code=403, detail="Forbidden")


@router.get("")
def list_records(
    q: str = Query(""),
    category: str = Query(""),
    status: str = Query(""),
    start_date: str = Query(""),
    end_date: str = Query(""),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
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


@router.post("")
def add_record(
    request: Request,
    payload: dict = Body(...),
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    inspect_suspicious_fields(logger, payload)
    rec, err, status = create_record(db, payload, actor=user, logger=logger)
    if err or rec is None:
        return JSONResponse({"error": err}, status_code=status)
    return JSONResponse(rec.to_dict(), status_code=201)


@router.get("/{record_id}")
def get_record(
    request: Request,
    record_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    rec = db.get(CompanyRecord, record_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found")
    _ensure_record_access(request, user, rec)
    return rec.to_dict()


@router.put("/{record_id}")
@router.patch("/{record_id}")
def modify_record(
    request: Request,
    record_id: int,
    payload: dict = Body(...),
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    rec = db.get(CompanyRecord, record_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found")
    _ensure_record_access(request, user, rec)
    inspect_suspicious_fields(logger, payload)
    ok, err, status = update_record(
        db,
        rec,
        payload,
        actor=user,
        logger=logger,
        partial=(request.method.upper() == "PATCH"),
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=status)
    return rec.to_dict()


@router.delete("/{record_id}")
def remove_record(
    request: Request,
    record_id: int,
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    rec = db.get(CompanyRecord, record_id)
    if rec is None:
        raise HTTPException(status_code=404, detail="Record not found")
    _ensure_record_access(request, user, rec)
    delete_record(db, rec, actor=user, logger=get_portal_logger(request))
    return {"deleted": True, "id": record_id}
