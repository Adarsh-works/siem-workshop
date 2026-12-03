"""Activity Management CRUD, search, and export routes."""

from __future__ import annotations

import csv
import io
import json

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.logging.logger import get_client_ip, get_siem_logger
from app.models import ActivityRecord

activities_bp = Blueprint("activities", __name__, url_prefix="/activities")


def _can_access_record(record: ActivityRecord) -> bool:
    return current_user.is_admin or record.owner_id == current_user.id


def _filtered_query():
    q = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()
    status = request.args.get("status", "").strip()
    severity = request.args.get("severity", "").strip()

    query = ActivityRecord.query
    if not current_user.is_admin:
        query = query.filter(ActivityRecord.owner_id == current_user.id)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            (ActivityRecord.title.ilike(like_q)) | (ActivityRecord.description.ilike(like_q))
        )
    if category in ActivityRecord.VALID_CATEGORIES:
        query = query.filter(ActivityRecord.category == category)
    if status in ActivityRecord.VALID_STATUSES:
        query = query.filter(ActivityRecord.status == status)
    if severity in ActivityRecord.VALID_SEVERITIES:
        query = query.filter(ActivityRecord.severity == severity)

    return query, {"q": q, "category": category, "status": status, "severity": severity}


@activities_bp.route("")
@login_required
def index():
    page = max(1, request.args.get("page", 1, type=int))
    query, filters = _filtered_query()
    pagination = query.order_by(ActivityRecord.created_at.desc()).paginate(
        page=page, per_page=15, error_out=False
    )
    return render_template(
        "activities/index.html",
        records=pagination.items,
        pagination=pagination,
        filters=filters,
        categories=ActivityRecord.VALID_CATEGORIES,
        statuses=ActivityRecord.VALID_STATUSES,
        severities=ActivityRecord.VALID_SEVERITIES,
    )


@activities_bp.route("/create", methods=["GET", "POST"])
@login_required
def create_activity():
    logger = get_siem_logger()
    form_data = {
        "title": "",
        "category": "audit",
        "status": "open",
        "severity": "LOW",
        "description": "",
    }

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "audit").strip()
        status = request.form.get("status", "open").strip()
        severity = request.form.get("severity", "LOW").strip().upper()
        description = request.form.get("description", "").strip()
        form_data = {
            "title": title,
            "category": category,
            "status": status,
            "severity": severity,
            "description": description,
        }

        if (
            not title
            or len(title) > 160
            or not description
            or category not in ActivityRecord.VALID_CATEGORIES
            or status not in ActivityRecord.VALID_STATUSES
            or severity not in ActivityRecord.VALID_SEVERITIES
        ):
            logger.log_event(
                "security",
                "INVALID_INPUT",
                f"Invalid activity record submission by '{current_user.username}'",
                severity="WARNING",
                status_code=400,
            )
            flash("Please complete all required fields with valid selections.", "danger")
            return render_template(
                "activities/form.html",
                mode="create",
                form_data=form_data,
                categories=ActivityRecord.VALID_CATEGORIES,
                statuses=ActivityRecord.VALID_STATUSES,
                severities=ActivityRecord.VALID_SEVERITIES,
            ), 400

        record = ActivityRecord(
            title=title,
            category=category,
            status=status,
            severity=severity,
            description=description,
            source_ip=get_client_ip(),
            owner_id=current_user.id,
        )
        db.session.add(record)
        db.session.commit()

        logger.log_event(
            "application",
            "RECORD_CREATED",
            f"User '{current_user.username}' created activity record #{record.id}: {record.title}",
            severity="INFO",
            status_code=201,
            details={
                "record_id": record.id,
                "category": record.category,
                "status": record.status,
                "record_severity": record.severity,
            },
        )
        flash("Activity record created.", "success")
        return redirect(url_for("activities.index"))

    return render_template(
        "activities/form.html",
        mode="create",
        form_data=form_data,
        categories=ActivityRecord.VALID_CATEGORIES,
        statuses=ActivityRecord.VALID_STATUSES,
        severities=ActivityRecord.VALID_SEVERITIES,
    )


@activities_bp.route("/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
def edit_activity(record_id: int):
    logger = get_siem_logger()
    record = db.get_or_404(ActivityRecord, record_id)
    if not _can_access_record(record):
        g._access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{current_user.username}' attempted unauthorized edit of record #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"record_id": record.id, "owner_id": record.owner_id},
        )
        abort(403)

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", record.category).strip()
        status = request.form.get("status", record.status).strip()
        severity = request.form.get("severity", record.severity).strip().upper()
        description = request.form.get("description", "").strip()

        if (
            not title
            or len(title) > 160
            or not description
            or category not in ActivityRecord.VALID_CATEGORIES
            or status not in ActivityRecord.VALID_STATUSES
            or severity not in ActivityRecord.VALID_SEVERITIES
        ):
            logger.log_event(
                "security",
                "INVALID_INPUT",
                f"Invalid update payload for record #{record.id}",
                severity="WARNING",
                status_code=400,
            )
            flash("Please provide valid record values.", "danger")
            return render_template(
                "activities/form.html",
                mode="edit",
                record=record,
                form_data=request.form,
                categories=ActivityRecord.VALID_CATEGORIES,
                statuses=ActivityRecord.VALID_STATUSES,
                severities=ActivityRecord.VALID_SEVERITIES,
            ), 400

        record.title = title
        record.category = category
        record.status = status
        record.severity = severity
        record.description = description
        db.session.commit()

        logger.log_event(
            "application",
            "RECORD_UPDATED",
            f"User '{current_user.username}' updated activity record #{record.id}",
            severity="INFO",
            status_code=200,
            details={"record_id": record.id, "category": record.category, "status": record.status},
        )
        flash("Activity record updated.", "success")
        return redirect(url_for("activities.index"))

    form_data = {
        "title": record.title,
        "category": record.category,
        "status": record.status,
        "severity": record.severity,
        "description": record.description,
    }
    return render_template(
        "activities/form.html",
        mode="edit",
        record=record,
        form_data=form_data,
        categories=ActivityRecord.VALID_CATEGORIES,
        statuses=ActivityRecord.VALID_STATUSES,
        severities=ActivityRecord.VALID_SEVERITIES,
    )


@activities_bp.route("/<int:record_id>/delete", methods=["POST"])
@login_required
def delete_activity(record_id: int):
    logger = get_siem_logger()
    record = db.get_or_404(ActivityRecord, record_id)
    if not _can_access_record(record):
        g._access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"User '{current_user.username}' attempted unauthorized deletion of record #{record.id}",
            severity="WARNING",
            status_code=403,
            details={"record_id": record.id, "owner_id": record.owner_id},
        )
        abort(403)

    rec_title = record.title
    db.session.delete(record)
    db.session.commit()

    logger.log_event(
        "application",
        "RECORD_DELETED",
        f"User '{current_user.username}' deleted activity record #{record_id}: {rec_title}",
        severity="WARNING",
        status_code=200,
        details={"record_id": record_id},
    )
    flash("Activity record deleted.", "info")
    return redirect(url_for("activities.index"))


@activities_bp.route("/export")
@login_required
def export_activities():
    export_format = request.args.get("format", "csv").strip().lower()
    query, filters = _filtered_query()
    records = query.order_by(ActivityRecord.created_at.desc()).all()

    get_siem_logger().log_event(
        "application",
        "RECORD_EXPORTED",
        f"User '{current_user.username}' exported {len(records)} activity records as {export_format}",
        severity="INFO",
        status_code=200,
        details={"format": export_format, "count": len(records), "filters": filters},
    )

    if export_format == "json":
        payload = json.dumps([r.to_dict() for r in records], indent=2)
        return Response(
            payload,
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=activity_records.json"},
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "title", "category", "status", "severity", "owner", "source_ip", "created_at", "description"])
    for rec in records:
        writer.writerow([
            rec.id,
            rec.title,
            rec.category,
            rec.status,
            rec.severity,
            rec.owner.username if rec.owner else "",
            rec.source_ip or "",
            rec.created_at.isoformat() if rec.created_at else "",
            rec.description,
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=activity_records.csv"},
    )
