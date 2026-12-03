"""SQLAlchemy ORM models for SIEM Lab Portal."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship
from werkzeug.security import check_password_hash, generate_password_hash

from app.database import Base


def utcnow() -> datetime:
    """Return timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive SQLite datetimes to UTC for safe comparison."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class User(Base):
    """Application user supporting role-based access and lockout tracking."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(120), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="user", index=True)
    is_active = Column(Boolean, nullable=False, default=True)
    failed_login_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    last_login_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    activities = relationship(
        "ActivityRecord",
        back_populates="owner",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    files = relationship(
        "UploadedFile",
        back_populates="uploader",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def set_password(self, raw_password: str) -> None:
        """Hash and store password securely using Werkzeug."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify plaintext password against stored hash."""
        return check_password_hash(self.password_hash, raw_password)

    def is_locked(self, now: datetime | None = None) -> bool:
        """Return True if account is currently locked out."""
        if not self.locked_until:
            return False
        current = now or utcnow()
        return ensure_utc(self.locked_until) > current

    def to_safe_dict(self) -> dict:
        """Serialize non-sensitive user fields for display or logs."""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "role": self.role,
            "is_active": self.is_active,
            "failed_login_attempts": self.failed_login_attempts,
            "is_locked": self.is_locked(),
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r} role={self.role!r}>"


class ActivityRecord(Base):
    """Operational activity/case record managed by users and admins."""

    __tablename__ = "activity_records"

    VALID_CATEGORIES = ("incident", "audit", "change", "investigation", "maintenance")
    VALID_STATUSES = ("open", "in_progress", "resolved", "closed")
    VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    id = Column(Integer, primary_key=True)
    title = Column(String(160), nullable=False)
    category = Column(String(40), nullable=False, default="audit", index=True)
    status = Column(String(30), nullable=False, default="open", index=True)
    severity = Column(String(20), nullable=False, default="LOW", index=True)
    description = Column(Text, nullable=False)
    source_ip = Column(String(64), nullable=True)
    owner_id = Column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(
        DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    owner = relationship("User", back_populates="activities")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "status": self.status,
            "severity": self.severity,
            "description": self.description,
            "source_ip": self.source_ip,
            "owner_id": self.owner_id,
            "owner_username": self.owner.username if self.owner else None,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
            "updated_at": ensure_utc(self.updated_at).isoformat() if self.updated_at else None,
        }


class UploadedFile(Base):
    """Metadata for safely uploaded lab artifacts."""

    __tablename__ = "uploaded_files"

    id = Column(Integer, primary_key=True)
    original_filename = Column(String(255), nullable=False)
    stored_filename = Column(String(255), unique=True, nullable=False)
    content_type = Column(String(120), nullable=False, default="application/octet-stream")
    size_bytes = Column(Integer, nullable=False)
    sha256_hash = Column(String(64), nullable=False)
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
            "description": self.description,
            "uploaded_by_id": self.uploaded_by_id,
            "uploader_username": self.uploader.username if self.uploader else None,
            "created_at": ensure_utc(self.created_at).isoformat() if self.created_at else None,
        }
