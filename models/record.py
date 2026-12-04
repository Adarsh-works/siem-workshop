"""Company operational / business record model."""

from __future__ import annotations

from datetime import date

from sqlalchemy import Column, Date, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.database import Base
from models.user import ensure_utc, utcnow


class CompanyRecord(Base):
    """Operational business record (HR, finance, procurement, IT asset, compliance)."""

    __tablename__ = "company_records"

    VALID_CATEGORIES = ("hr", "finance", "it_asset", "procurement", "operations", "compliance")
    VALID_STATUSES = ("draft", "pending", "approved", "archived")

    id = Column(Integer, primary_key=True)
    reference_code = Column(String(40), unique=True, nullable=False, index=True)
    title = Column(String(160), nullable=False)
    category = Column(String(40), nullable=False, default="operations", index=True)
    status = Column(String(24), nullable=False, default="pending", index=True)
    record_date = Column(Date, nullable=False, default=date.today, index=True)
    amount = Column(Float, nullable=True)
    notes = Column(Text, nullable=False)
    employee_id = Column(
        Integer, ForeignKey("employees.id", ondelete="SET NULL"), nullable=True, index=True
    )
    owner_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    employee = relationship("Employee", back_populates="records")
    owner = relationship("User", back_populates="records")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "reference_code": self.reference_code,
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "record_date": self.record_date.isoformat() if self.record_date else None,
            "amount": self.amount,
            "notes": self.notes,
            "employee_id": self.employee_id,
            "employee_name": self.employee.full_name if self.employee else None,
            "owner_id": self.owner_id,
            "owner_username": self.owner.username if self.owner else None,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
            "updated_at": ensure_utc(self.updated_at).isoformat() if self.updated_at else None,
        }
