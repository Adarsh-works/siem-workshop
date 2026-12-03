"""Secure file upload, validation, download, and deletion service."""

from __future__ import annotations

import hashlib
import os
import uuid
from pathlib import Path

from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from app.extensions import db
from app.logging.logger import get_siem_logger
from app.models import UploadedFile, User


def is_allowed_extension(filename: str, allowed_extensions: set[str]) -> bool:
    if "." not in filename:
        return False
    ext = filename.rsplit(".", 1)[1].lower()
    return ext in allowed_extensions


def save_uploaded_file(
    file_storage: FileStorage | None,
    user: User,
    upload_folder: str | Path,
    allowed_extensions: set[str],
    max_bytes: int,
    description: str = "",
) -> tuple[UploadedFile | None, str | None]:
    """Validate and safely store an uploaded file, logging outcome and metadata."""
    logger = get_siem_logger()

    if file_storage is None or not file_storage.filename:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "File upload submitted without a file",
            severity="WARNING",
            status_code=400,
        )
        return None, "Please select a file to upload."

    raw_filename = file_storage.filename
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
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "Uploaded filename rejected after sanitization",
            severity="WARNING",
            status_code=400,
        )
        return None, "Invalid filename."

    if not is_allowed_extension(safe_name, allowed_extensions):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Disallowed file type uploaded: {safe_name}",
            severity="WARNING",
            status_code=400,
            details={"filename": safe_name, "allowed_extensions": sorted(allowed_extensions)},
        )
        logger.log_event(
            "file_operations",
            "FILE_UPLOAD",
            f"File upload rejected (disallowed extension): {safe_name}",
            severity="WARNING",
            status_code=400,
            details={"filename": safe_name, "user_id": user.id, "outcome": "rejected"},
        )
        return None, f"File type not allowed. Approved types: {', '.join(sorted(allowed_extensions))}."

    data = file_storage.read()
    size_bytes = len(data)
    if size_bytes == 0:
        logger.log_event(
            "file_operations",
            "FILE_UPLOAD",
            f"Empty file upload rejected: {safe_name}",
            severity="WARNING",
            status_code=400,
            details={"filename": safe_name, "user_id": user.id, "outcome": "rejected_empty"},
        )
        return None, "Uploaded file is empty."

    if size_bytes > max_bytes:
        logger.log_event(
            "file_operations",
            "FILE_UPLOAD",
            f"Oversized file upload rejected: {safe_name} ({size_bytes} bytes)",
            severity="WARNING",
            status_code=413,
            details={"filename": safe_name, "user_id": user.id, "size_bytes": size_bytes, "outcome": "rejected_size"},
        )
        return None, f"File exceeds maximum allowed size ({max_bytes // (1024 * 1024)} MB)."

    sha256_hash = hashlib.sha256(data).hexdigest()
    stored_name = f"{uuid.uuid4().hex}_{safe_name}"

    upload_dir = Path(upload_folder)
    upload_dir.mkdir(parents=True, exist_ok=True)
    target_path = (upload_dir / stored_name).resolve()
    if upload_dir.resolve() not in target_path.parents:
        return None, "Invalid storage path."

    with open(target_path, "wb") as handle:
        handle.write(data)

    record = UploadedFile(
        original_filename=safe_name,
        stored_filename=stored_name,
        content_type=(file_storage.mimetype or "application/octet-stream")[:120],
        size_bytes=size_bytes,
        sha256_hash=sha256_hash,
        description=(description or "").strip()[:255] or None,
        uploaded_by_id=user.id,
    )
    db.session.add(record)
    db.session.commit()

    logger.log_event(
        "file_operations",
        "FILE_UPLOAD",
        f"Uploaded file '{safe_name}' ({size_bytes} bytes)",
        severity="INFO",
        status_code=201,
        details={
            "file_id": record.id,
            "filename": safe_name,
            "user_id": user.id,
            "size_bytes": size_bytes,
            "sha256": sha256_hash,
            "outcome": "success",
        },
    )
    return record, None


def delete_uploaded_file(
    record: UploadedFile, actor: User, upload_folder: str | Path
) -> bool:
    """Safely delete file from disk and database, logging outcome."""
    logger = get_siem_logger()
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
            f"Failed deleting file '{filename}' from disk: {exc}",
            severity="ERROR",
            status_code=500,
            details={"file_id": file_id, "filename": filename, "user_id": actor.id, "outcome": "error"},
        )
        return False

    db.session.delete(record)
    db.session.commit()

    logger.log_event(
        "file_operations",
        "FILE_DELETE",
        f"Deleted file '{filename}'",
        severity="INFO",
        status_code=200,
        details={"file_id": file_id, "filename": filename, "user_id": actor.id, "outcome": "success"},
    )
    return True
