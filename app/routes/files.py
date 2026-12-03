"""Secure File Management routes."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.logger import get_siem_logger
from app.models import UploadedFile, User
from app.security import flash, require_user, verify_csrf
from app.services.file_service import delete_uploaded_file, save_uploaded_file
from app.templating import paginate_query, render_page

router = APIRouter(prefix="/files", tags=["Files"])


def _can_access_file(user: User, file_rec: UploadedFile) -> bool:
    return user.is_admin or file_rec.uploaded_by_id == user.id


@router.get("", name="files.index")
def index(
    request: Request,
    q: str = Query(""),
    page: int = Query(1, ge=1),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    clean_q = q.strip()
    query = db.query(UploadedFile)
    if not user.is_admin:
        query = query.filter(UploadedFile.uploaded_by_id == user.id)
    if clean_q:
        like_q = f"%{clean_q}%"
        query = query.filter(
            or_(
                UploadedFile.original_filename.ilike(like_q),
                UploadedFile.description.ilike(like_q),
            )
        )

    pagination = paginate_query(
        query.order_by(UploadedFile.created_at.desc()), page=page, per_page=15
    )
    settings = request.app.state.settings
    return render_page(
        request,
        "files/index.html",
        {
            "files": pagination.items,
            "pagination": pagination,
            "q": clean_q,
            "allowed_extensions": sorted(settings.ALLOWED_EXTENSIONS),
            "max_size_mb": settings.MAX_CONTENT_LENGTH // (1024 * 1024),
        },
    )


@router.post("/upload", name="files.upload_file", dependencies=[Depends(verify_csrf)])
async def upload_file(
    request: Request,
    file: UploadFile | None = File(None),
    description: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    settings = request.app.state.settings
    logger = get_siem_logger(request)
    data = await file.read() if file is not None else b""

    record, error = save_uploaded_file(
        db,
        raw_filename=file.filename if file is not None else None,
        content_type=file.content_type if file is not None else None,
        data=data,
        user=user,
        upload_folder=settings.UPLOAD_FOLDER,
        allowed_extensions=settings.ALLOWED_EXTENSIONS,
        max_bytes=settings.MAX_CONTENT_LENGTH,
        description=description,
        logger=logger,
    )
    if error or record is None:
        flash(request, error or "Upload failed.", "danger")
    else:
        flash(request, f"File '{record.original_filename}' uploaded securely.", "success")
    return RedirectResponse(url="/files", status_code=303)


@router.get("/{file_id}/download", name="files.download_file")
def download_file(
    request: Request,
    file_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    record = db.get(UploadedFile, file_id)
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
        raise HTTPException(status_code=403, detail="Access denied")

    settings = request.app.state.settings
    upload_dir = Path(settings.UPLOAD_FOLDER).resolve()
    target = (upload_dir / record.stored_filename).resolve()
    if upload_dir not in target.parents or not target.exists():
        logger.log_event(
            "file_operations",
            "FILE_DOWNLOAD",
            f"Download failed: file '{record.original_filename}' missing from storage",
            severity="ERROR",
            status_code=404,
            details={
                "file_id": record.id,
                "filename": record.original_filename,
                "user_id": user.id,
                "outcome": "missing",
            },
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


@router.post("/{file_id}/delete", name="files.delete_file", dependencies=[Depends(verify_csrf)])
def delete_file(
    request: Request,
    file_id: int,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    record = db.get(UploadedFile, file_id)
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
        raise HTTPException(status_code=403, detail="Access denied")

    settings = request.app.state.settings
    filename = record.original_filename
    ok = delete_uploaded_file(
        db, record, user, settings.UPLOAD_FOLDER, logger=logger
    )
    flash(
        request,
        f"File '{filename}' deleted." if ok else f"Failed to delete '{filename}'.",
        "info" if ok else "danger",
    )
    return RedirectResponse(url="/files", status_code=303)
