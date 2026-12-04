"""File management REST endpoints (list, upload, download, delete)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging_config import get_portal_logger
from app.security import require_user, require_verified_user
from models.file_asset import FileAsset
from models.user import User
from services.file_service import delete_uploaded_file, save_uploaded_file

router = APIRouter(prefix="/api/v1/files", tags=["Files"])


def _can_access_file(user: User, file_rec: FileAsset) -> bool:
    return user.is_admin or file_rec.uploaded_by_id == user.id


@router.get("")
def list_files(
    request: Request,
    q: str = Query(""),
    category: str = Query(""),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=100),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    clean_q = q.strip()
    clean_cat = category.strip()

    query = db.query(FileAsset)
    if not user.is_admin:
        query = query.filter(FileAsset.uploaded_by_id == user.id)
    if clean_q:
        like_q = f"%{clean_q}%"
        query = query.filter(
            or_(
                FileAsset.original_filename.ilike(like_q),
                FileAsset.description.ilike(like_q),
            )
        )
    if clean_cat in FileAsset.VALID_CATEGORIES:
        query = query.filter(FileAsset.category == clean_cat)

    total = query.count()
    items = (
        query.order_by(FileAsset.created_at.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )
    settings = request.app.state.settings
    return {
        "items": [f.to_dict() for f in items],
        "count": len(items),
        "total": total,
        "page": page,
        "per_page": per_page,
        "categories": list(FileAsset.VALID_CATEGORIES),
        "allowed_extensions": sorted(settings.ALLOWED_EXTENSIONS),
        "max_size_mb": settings.MAX_CONTENT_LENGTH // (1024 * 1024),
    }


@router.post("/upload")
async def upload_file(
    request: Request,
    file: UploadFile | None = File(None),
    category: str = Form("general"),
    description: str = Form(""),
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    settings = request.app.state.settings
    logger = get_portal_logger(request)
    data = await file.read() if file is not None else b""

    record, error, status = save_uploaded_file(
        db,
        raw_filename=file.filename if file is not None else None,
        content_type=file.content_type if file is not None else None,
        data=data,
        user=user,
        upload_folder=settings.UPLOAD_FOLDER,
        allowed_extensions=settings.ALLOWED_EXTENSIONS,
        max_bytes=settings.MAX_CONTENT_LENGTH,
        category=category,
        description=description,
        logger=logger,
    )
    if error or record is None:
        return JSONResponse({"error": error or "Upload failed."}, status_code=status)
    return JSONResponse(record.to_dict(), status_code=201)


@router.get("/{file_id}/download")
def download_file(
    request: Request,
    file_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    record = db.get(FileAsset, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found")
    if not _can_access_file(user, record):
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized download of file #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"file_id": record.id, "filename": record.original_filename},
        )
        raise HTTPException(status_code=403, detail="Forbidden")

    settings = request.app.state.settings
    upload_dir = Path(settings.UPLOAD_FOLDER).resolve()
    target = (upload_dir / record.stored_filename).resolve()
    if upload_dir not in target.parents or not target.exists():
        logger.log_event(
            "file_operations",
            "FILE_DOWNLOAD",
            f"Download failed: '{record.original_filename}' missing from storage",
            severity="ERROR",
            status_code=404,
            details={"file_id": record.id, "filename": record.original_filename, "outcome": "missing"},
        )
        raise HTTPException(status_code=404, detail="File missing from storage")

    logger.log_event(
        "file_operations",
        "FILE_DOWNLOAD",
        f"Downloaded file '{record.original_filename}' ({record.size_bytes} bytes)",
        severity="INFO",
        status_code=200,
        details={
            "file_id": record.id,
            "filename": record.original_filename,
            "user_id": user.id,
            "size_bytes": record.size_bytes,
            "outcome": "success",
        },
    )
    return FileResponse(
        path=str(target),
        filename=record.original_filename,
        media_type=record.content_type or "application/octet-stream",
    )


@router.delete("/{file_id}")
def remove_file(
    request: Request,
    file_id: int,
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    record = db.get(FileAsset, file_id)
    if record is None:
        raise HTTPException(status_code=404, detail="File not found")
    if not _can_access_file(user, record):
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{user.username}' attempted unauthorized deletion of file #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"file_id": record.id, "filename": record.original_filename},
        )
        raise HTTPException(status_code=403, detail="Forbidden")

    settings = request.app.state.settings
    ok = delete_uploaded_file(
        db, record, user, settings.UPLOAD_FOLDER, logger=logger
    )
    if not ok:
        raise HTTPException(status_code=500, detail="Failed to delete file")
    return {"deleted": True, "id": file_id}
