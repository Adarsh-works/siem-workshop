"""Admin Dashboard routes."""

from __future__ import annotations

from flask import Blueprint, current_app, render_template
from flask_login import login_required

from app.routes import admin_required
from app.services.stats_service import get_dashboard_stats

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
@login_required
@admin_required
def index():
    stats = get_dashboard_stats(current_app.config["LOG_DIR"])
    gen_manager = current_app.extensions.get("log_generator_manager")
    generator_status = gen_manager.status() if gen_manager else {"running": False}
    return render_template(
        "dashboard/index.html",
        stats=stats,
        generator_status=generator_status,
    )
