"""Secure file upload, validation, and deletion service."""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

from sqlalchemy.orm import Session
from werkzeug.utils import secure_filename

from app.logging_config import PortalLogger
from models.file_asset import FileAsset
from models.user import User


def is_allowed_extension(filename: str, allowed_extensions: set[str]) -> bool:
    if "." not in filename:
        return False
    return filename.rsplit(".", 1)[1].lower() in allowed_extensions


def save_uploaded_file(
    db: Session,
    *,
    raw_filename: str | None,
    content_type: str | None,
    data: bytes,
    user: User,
    upload_folder: str | Path,
    allowed_extensions: set[str],
    max_bytes: int,
    category: str = "general",
    description: str = "",
    logger: PortalLogger,
) -> tuple[FileAsset | None, str | None, int]:
    if not raw_filename:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "File upload submitted without a file",
            severity="WARNING",
            status_code=400,
        )
        return None, "Please select a file to upload.", 400

    if ".." in raw_filename or "/" in raw_filename or "\\" in raw_filename:
        logger.log_event(
            "security",
            "SUSPICIOUS_ACTIVITY",
            f"Path traversal pattern detected in uploaded filename by '{user.username}'",
            severity="WARNING",
            status_code=400,
            details={"indicator": "FILENAME_PATH_TRAVERSAL", "raw_filename": raw_filename[:120]},
        )

    safe_name = secure_filename(raw_filename)
    if not safe_name:
        return None, "Invalid filename.", 400

    if not is_allowed_extension(safe_name, allowed_extensions):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Disallowed file type uploaded: {safe_name}",
            severity="WARNING",
            status_code=400,
            details={"filename": safe_name},
        )
        logger.log_event(
            "file_operations",
            "FILE_UPLOAD",
            f"File upload rejected (disallowed extension): {safe_name}",
            severity="WARNING",
            status_code=400,
            details={"filename": safe_name, "user_id": user.id, "outcome": "rejected"},
        )
        return None, f"File type not allowed. Approved types: {', '.join(sorted(allowed_extensions))}.", 400

    size_bytes = len(data)
    if size_bytes == 0:
        return None, "Uploaded file is empty.", 400

    if size_bytes > max_bytes:
        logger.log_event(
            "file_operations",
            "FILE_UPLOAD",
            f"Oversized file upload rejected: {safe_name} ({size_bytes} bytes)",
            severity="WARNING",
            status_code=413,
            details={"filename": safe_name, "user_id": user.id, "size_bytes": size_bytes, "outcome": "rejected_size"},
        )
        return None, f"File exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB).", 413

    clean_cat = category if category in FileAsset.VALID_CATEGORIES else "general"
    sha256_hash = hashlib.sha256(data).hexdigest()
    stored_name = f"{uuid.uuid4().hex}_{safe_name}"

    upload_dir = Path(upload_folder)
    upload_dir.mkdir(parents=True, exist_ok=True)
    target_path = (upload_dir / stored_name).resolve()
    if upload_dir.resolve() not in target_path.parents:
        return None, "Invalid storage path.", 400

    with open(target_path, "wb") as handle:
        handle.write(data)

    record = FileAsset(
        original_filename=safe_name,
        stored_filename=stored_name,
        content_type=(content_type or "application/octet-stream")[:120],
        size_bytes=size_bytes,
        sha256_hash=sha256_hash,
        category=clean_cat,
        description=(description or "").strip()[:255] or None,
        uploaded_by_id=user.id,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    logger.log_event(
        "file_operations",
        "FILE_UPLOAD",
        f"Uploaded file '{safe_name}' ({size_bytes} bytes)",
        severity="INFO",
        status_code=201,
        details={
            "file_id": record.id,
            "filename": safe_name,
            "category": clean_cat,
            "user_id": user.id,
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
            "outcome": "success",
        },
    )
    return record, None, 201


def delete_uploaded_file(
    db: Session,
    record: FileAsset,
    actor: User,
    upload_folder: str | Path,
    *,
    logger: PortalLogger,
) -> bool:
    upload_dir = Path(upload_folder).resolve()
    target_path = (upload_dir / record.stored_filename).resolve()

    filename = record.original_filename
    file_id = record.id

    try:
        if upload_dir in target_path.parents and target_path.exists():
            os.remove(target_path)
    except OSError as exc:
        logger.log_event(
            "file_operations",
            "FILE_DELETE",
            f"Failed deleting file '{filename}': {exc}",
            severity="ERROR",
            status_code=500,
            details={"file_id": file_id, "filename": filename, "user_id": actor.id, "outcome": "error"},
        )
        return False

    db.delete(record)
    db.commit()

    logger.log_event(
        "file_operations",
        "FILE_DELETE",
        f"Deleted file '{filename}'",
        severity="INFO",
        status_code=200,
        details={"file_id": file_id, "filename": filename, "user_id": actor.id, "outcome": "success"},
    )
    return True
