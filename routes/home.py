"""Company Management Portal operational home summary endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.security import require_user
from models.employee import Employee
from models.file_asset import FileAsset
from models.record import CompanyRecord
from models.user import User

router = APIRouter(prefix="/api/v1", tags=["Overview"])


@router.get("/overview")
def overview(
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    active_employees = (
        db.query(Employee).filter(Employee.employment_status == "active").count()
    )
    records_query = db.query(CompanyRecord)
    files_query = db.query(FileAsset)
    if not user.is_admin:
        records_query = records_query.filter(CompanyRecord.owner_id == user.id)
        files_query = files_query.filter(FileAsset.uploaded_by_id == user.id)

    recent_employees = (
        db.query(Employee).order_by(Employee.created_at.desc()).limit(5).all()
    )
    recent_records = (
        records_query.order_by(CompanyRecord.created_at.desc()).limit(5).all()
    )

    return {
        "summary": {
            "active_employees": active_employees,
            "total_records": records_query.count(),
            "pending_records": records_query.filter(CompanyRecord.status == "pending").count(),
            "total_files": files_query.count(),
            "total_users": db.query(User).count() if user.is_admin else None,
        },
        "recent_employees": [e.to_dict() for e in recent_employees],
        "recent_records": [r.to_dict() for r in recent_records],
    }
