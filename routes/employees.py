"""Employee Directory REST endpoints (GET, POST, PUT, PATCH, DELETE)."""

from __future__ import annotations

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.hooks import inspect_suspicious_fields
from app.logging_config import get_portal_logger
from app.security import require_user, require_verified_user
from models.employee import Employee
from models.user import User
from services.employee_service import (
    create_employee,
    delete_employee,
    query_employees,
    update_employee,
)

router = APIRouter(prefix="/api/v1/employees", tags=["Employees"])


@router.get("")
def list_employees(
    q: str = Query(""),
    department: str = Query(""),
    status: str = Query(""),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    query = query_employees(db, q=q.strip(), department=department.strip(), status=status.strip())
    total = query.count()
    items = query.offset((page - 1) * per_page).limit(per_page).all()
    return {
        "items": [e.to_dict() for e in items],
        "count": len(items),
        "total": total,
        "page": page,
        "per_page": per_page,
        "departments": list(Employee.VALID_DEPARTMENTS),
        "statuses": list(Employee.VALID_STATUSES),
    }


@router.post("")
def add_employee(
    request: Request,
    payload: dict = Body(...),
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    inspect_suspicious_fields(logger, payload)
    emp, err, status = create_employee(
        db, payload, actor_username=user.username, actor_id=user.id, logger=logger
    )
    if err or emp is None:
        return JSONResponse({"error": err}, status_code=status)
    return JSONResponse(emp.to_dict(), status_code=201)


@router.get("/{employee_id}")
def get_employee(
    employee_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    emp = db.get(Employee, employee_id)
    if emp is None:
        raise HTTPException(status_code=404, detail="Employee not found")
    return emp.to_dict()


@router.put("/{employee_id}")
@router.patch("/{employee_id}")
def modify_employee(
    request: Request,
    employee_id: int,
    payload: dict = Body(...),
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    emp = db.get(Employee, employee_id)
    if emp is None:
        raise HTTPException(status_code=404, detail="Employee not found")
    inspect_suspicious_fields(logger, payload)
    ok, err, status = update_employee(
        db,
        emp,
        payload,
        actor_username=user.username,
        logger=logger,
        partial=(request.method.upper() == "PATCH"),
    )
    if not ok:
        return JSONResponse({"error": err}, status_code=status)
    return emp.to_dict()


@router.delete("/{employee_id}")
def remove_employee(
    request: Request,
    employee_id: int,
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    emp = db.get(Employee, employee_id)
    if emp is None:
        raise HTTPException(status_code=404, detail="Employee not found")
    delete_employee(db, emp, actor_username=user.username, logger=get_portal_logger(request))
    return {"deleted": True, "id": employee_id}
