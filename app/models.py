"""SQLAlchemy ORM models for SIEM Lab Portal."""

from __future__ import annotations

from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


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


class User(UserMixin, db.Model):
    """Application user supporting role-based access and lockout tracking."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user", index=True)
    _is_active = db.Column("is_active", db.Boolean, nullable=False, default=True)
    failed_login_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)
    last_login_ip = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    activities = db.relationship(
        "ActivityRecord",
        back_populates="owner",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )
    files = db.relationship(
        "UploadedFile",
        back_populates="uploader",
        cascade="all, delete-orphan",
        lazy="dynamic",
    )

    @property
    def is_active(self) -> bool:
        return bool(self._is_active)

    @is_active.setter
    def is_active(self, value: bool) -> None:
        self._is_active = bool(value)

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


class ActivityRecord(db.Model):
    """Operational activity/case record managed by users and admins."""

    __tablename__ = "activity_records"

    VALID_CATEGORIES = ("incident", "audit", "change", "investigation", "maintenance")
    VALID_STATUSES = ("open", "in_progress", "resolved", "closed")
    VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(160), nullable=False)
    category = db.Column(db.String(40), nullable=False, default="audit", index=True)
    status = db.Column(db.String(30), nullable=False, default="open", index=True)
    severity = db.Column(db.String(20), nullable=False, default="LOW", index=True)
    description = db.Column(db.Text, nullable=False)
    source_ip = db.Column(db.String(64), nullable=True)
    owner_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    owner = db.relationship("User", back_populates="activities")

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


class UploadedFile(db.Model):
    """Metadata for safely uploaded lab artifacts."""

    __tablename__ = "uploaded_files"

    id = db.Column(db.Integer, primary_key=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), unique=True, nullable=False)
    content_type = db.Column(db.String(120), nullable=False, default="application/octet-stream")
    size_bytes = db.Column(db.Integer, nullable=False)
    sha256_hash = db.Column(db.String(64), nullable=False)
    description = db.Column(db.String(255), nullable=True)
    uploaded_by_id = db.Column(
        db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    uploader = db.relationship("User", back_populates="files")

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
