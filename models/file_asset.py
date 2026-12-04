"""Uploaded document / file asset model."""

from __future__ import annotations

from sqlalchemy import Column, DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import relationship

from app.database import Base
from models.user import ensure_utc, utcnow


class FileAsset(Base):
    """Metadata for documents uploaded to the Company Management Portal."""

    __tablename__ = "file_assets"

    VALID_CATEGORIES = ("general", "policy", "invoice", "report", "hr_doc")

    id = Column(Integer, primary_key=True)
    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), unique=True, nullable=False)
    content_type = Column(String(120), nullable=False, default="application/octet-stream")
    size_bytes = Column(Integer, nullable=False)
    sha256_hash = Column(String(64), nullable=False)
    category = Column(String(32), nullable=False, default="general", index=True)
    description = Column(String(255), nullable=True)
    uploaded_by_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    uploader = relationship("User", back_populates="files")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "original_filename": self.original_filename,
            "content_type": self.content_type,
            "size_bytes": self.size_bytes,
            "sha256_hash": self.sha256_hash,
            "category": self.category,
            "description": self.description,
            "uploaded_by_id": self.uploaded_by_id,
            "uploader_username": self.uploader.username if self.uploader else None,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
        }
