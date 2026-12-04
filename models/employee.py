"""Employee directory model."""

from __future__ import annotations

from datetime import date

from sqlalchemy import Column, Date, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import relationship

from app.database import Base
from models.user import ensure_utc, utcnow


class Employee(Base):
    """Company employee record managed through the portal and REST API."""

    __tablename__ = "employees"

    VALID_DEPARTMENTS = (
        "Engineering",
        "Operations",
        "Finance",
        "Human Resources",
        "IT",
        "Sales",
        "Legal",
    )
    VALID_STATUSES = ("active", "on_leave", "terminated")

    id = Column(Integer, primary_key=True)
    employee_code = Column(String(32), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(120), unique=True, nullable=False, index=True)
    department = Column(String(60), nullable=False, index=True)
    job_title = Column(String(100), nullable=False)
    employment_status = Column(String(24), nullable=False, default="active", index=True)
    phone = Column(String(32), nullable=True)
    hire_date = Column(Date, nullable=False, default=date.today)
    created_by_id = Column(
        Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    records = relationship("CompanyRecord", back_populates="employee", lazy="dynamic")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "employee_code": self.employee_code,
            "full_name": self.full_name,
            "email": self.email,
            "department": self.department,
            "job_title": self.job_title,
            "employment_status": self.employment_status,
            "phone": self.phone,
            "hire_date": self.hire_date.isoformat() if self.hire_date else None,
            "created_by_id": self.created_by_id,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
            "updated_at": ensure_utc(self.updated_at).isoformat() if self.updated_at else None,
        }
