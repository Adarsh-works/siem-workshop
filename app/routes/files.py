"""Secure File Management routes."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, send_from_directory, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.logging.logger import get_siem_logger
from app.models import UploadedFile
from app.services.file_service import delete_uploaded_file, save_uploaded_file

files_bp = Blueprint("files", __name__, url_prefix="/files")


def _can_access_file(file_rec: UploadedFile) -> bool:
    return current_user.is_admin or file_rec.uploaded_by_id == current_user.id


@files_bp.route("")
@login_required
def index():
    q = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))

    query = UploadedFile.query
    if not current_user.is_admin:
        query = query.filter(UploadedFile.uploaded_by_id == current_user.id)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            (UploadedFile.original_filename.ilike(like_q))
            | (UploadedFile.description.ilike(like_q))
        )

    pagination = query.order_by(UploadedFile.created_at.desc()).paginate(
        page=page, per_page=15, error_out=False
    )

    return render_template(
        "files/index.html",
        files=pagination.items,
        pagination=pagination,
        q=q,
        allowed_extensions=sorted(current_app.config["ALLOWED_EXTENSIONS"]),
        max_size_mb=current_app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024),
    )


@files_bp.route("/upload", methods=["POST"])
@login_required
def upload_file():
    file_storage = request.files.get("file")
    description = request.form.get("description", "")

    record, error = save_uploaded_file(
        file_storage=file_storage,
        user=current_user,
        upload_folder=current_app.config["UPLOAD_FOLDER"],
        allowed_extensions=current_app.config["ALLOWED_EXTENSIONS"],
        max_bytes=current_app.config["MAX_CONTENT_LENGTH"],
        description=description,
    )
    if error or record is None:
        flash(error or "Upload failed.", "danger")
    else:
        flash(f"File '{record.original_filename}' uploaded securely.", "success")
    return redirect(url_for("files.index"))


@files_bp.route("/<int:file_id>/download")
@login_required
def download_file(file_id: int):
    logger = get_siem_logger()
    record = db.get_or_404(UploadedFile, file_id)
    if not _can_access_file(record):
        g._access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{current_user.username}' attempted unauthorized download of file #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"file_id": record.id, "filename": record.original_filename},
        )
        abort(403)

    upload_dir = Path(current_app.config["UPLOAD_FOLDER"]).resolve()
    target = upload_dir / record.stored_filename
    if not target.exists():
        logger.log_event(
            "file_operations",
            "FILE_DOWNLOAD",
            f"Download failed: file '{record.original_filename}' missing from storage",
            severity="ERROR",
            status_code=404,
            details={"file_id": record.id, "filename": record.original_filename, "user_id": current_user.id, "outcome": "missing"},
        )
        abort(404)

    logger.log_event(
        "file_operations",
        "FILE_DOWNLOAD",
        f"Downloaded file '{record.original_filename}' ({record.size_bytes} bytes)",
        severity="INFO",
        status_code=200,
        details={
            "file_id": record.id,
            "filename": record.original_filename,
            "user_id": current_user.id,
            "size_bytes": record.size_bytes,
            "outcome": "success",
        },
    )
    return send_from_directory(
        upload_dir,
        record.stored_filename,
        as_attachment=True,
        download_name=record.original_filename,
    )


@files_bp.route("/<int:file_id>/delete", methods=["POST"])
@login_required
def delete_file(file_id: int):
    logger = get_siem_logger()
    record = db.get_or_404(UploadedFile, file_id)
    if not _can_access_file(record):
        g._access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{current_user.username}' attempted unauthorized deletion of file #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"file_id": record.id, "filename": record.original_filename},
        )
        abort(403)

    filename = record.original_filename
    ok = delete_uploaded_file(record, current_user, current_app.config["UPLOAD_FOLDER"])
    flash(
        f"File '{filename}' deleted." if ok else f"Failed to delete '{filename}'.",
        "info" if ok else "danger",
    )
    return redirect(url_for("files.index"))
