"""Dedicated Security Monitoring page displaying real logged security telemetry."""

from __future__ import annotations

from flask import Blueprint, current_app, render_template, request
from flask_login import login_required

from app.routes import admin_required
from app.services.stats_service import get_security_monitoring_events

security_bp = Blueprint("security", __name__, url_prefix="/security")


@security_bp.route("")
@login_required
@admin_required
def index():
    category = request.args.get("category", "").strip()
    severity = request.args.get("severity", "").strip()
    event_type = request.args.get("event_type", "").strip()
    q = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))

    data = get_security_monitoring_events(
        log_dir=current_app.config["LOG_DIR"],
        category_filter=category,
        severity_filter=severity,
        event_type_filter=event_type,
        search_q=q,
        page=page,
        per_page=25,
    )

    return render_template(
        "security/index.html",
        data=data,
        filters={
            "category": category,
            "severity": severity,
            "event_type": event_type,
            "q": q,
        },
    )
