"""User Management REST endpoints (Admin only)."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.hooks import inspect_suspicious_fields
from app.logging_config import get_portal_logger
from app.security import require_admin, require_verified_admin
from models.user import User
from services.user_service import (
    create_user_account,
    delete_user_account,
    query_users,
    update_user_account,
)

router = APIRouter(prefix="/api/v1/users", tags=["Users"])


@router.get("")
def list_users(
    q: str = Query(""),
    role: str = Query(""),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    query = query_users(db, q=q.strip(), role=role.strip())
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    return {
        "items": [u.to_dict() for u in items],
        "count": len(items),
        "total": total,
        "page": page,
        "per_page": per_page,
        "roles": list(User.VALID_ROLES),
    }


@router.post("")
def create_user(
    request: Request,
    payload: dict = Body(...),
    admin: User = Depends(require_verified_admin),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    inspect_suspicious_fields(logger, payload)
    user, err, status = create_user_account(
        db,
        username=payload.get("username", ""),
        email=payload.get("email", ""),
        full_name=payload.get("full_name", ""),
        password=payload.get("password", ""),
        role=payload.get("role", "staff"),
        is_active=bool(payload.get("is_active", True)),
        actor_username=admin.username,
        logger=logger,
    )
    if err or user is None:
        return JSONResponse({"error": err or "Could not create user"}, status_code=status)
    return JSONResponse(user.to_dict(), status_code=201)


@router.get("/{user_id}")
def get_user(
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    return user.to_dict()


@router.put("/{user_id}")
@router.patch("/{user_id}")
def modify_user(
    request: Request,
    user_id: int,
    payload: dict = Body(...),
    admin: User = Depends(require_verified_admin),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    inspect_suspicious_fields(logger, payload)

    ok, err, status = update_user_account(
        db,
        user,
        email=payload.get("email") if "email" in payload else None,
        full_name=payload.get("full_name") if "full_name" in payload else None,
        role=payload.get("role") if "role" in payload else None,
        is_active=payload.get("is_active") if "is_active" in payload else None,
        unlock_account=bool(payload.get("unlock_account", False)),
        password=payload.get("password") if payload.get("password") else None,
        actor_username=admin.username,
        actor_id=admin.id,
        logger=logger,
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=status)
    return user.to_dict()


@router.delete("/{user_id}")
def remove_user(
    request: Request,
    user_id: int,
    admin: User = Depends(require_verified_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    ok, err, status = delete_user_account(
        db,
        user,
        actor_username=admin.username,
        actor_id=admin.id,
        logger=get_portal_logger(request),
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=status)
    return {"deleted": True, "id": user_id}
