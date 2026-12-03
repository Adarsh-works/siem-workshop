"""JSON API routes for health checks, live dashboard metrics, and log generator controls."""

from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request
from flask_login import current_user, login_required
from sqlalchemy import text

from app.extensions import db
from app.logging.logger import get_siem_logger
from app.routes import admin_required
from app.services.stats_service import get_dashboard_stats

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/health")
def health():
    """Health probe verifying database connectivity."""
    try:
        db.session.execute(text("SELECT 1"))
        return jsonify({"status": "healthy", "database": "connected"}), 200
    except Exception as exc:
        get_siem_logger().log_event(
            "database",
            "DB_CONNECTION_FAILURE",
            f"Health check database failure: {type(exc).__name__}",
            severity="CRITICAL",
            status_code=503,
        )
        return jsonify({"status": "unhealthy", "database": "disconnected"}), 503


@api_bp.route("/dashboard/metrics")
@login_required
@admin_required
def dashboard_metrics():
    stats = get_dashboard_stats(current_app.config["LOG_DIR"])
    return jsonify(stats), 200


@api_bp.route("/generator/status")
@login_required
@admin_required
def generator_status():
    manager = current_app.extensions.get("log_generator_manager")
    if manager is None:
        return jsonify({"running": False, "error": "Generator manager unavailable"}), 500
    return jsonify(manager.status()), 200


@api_bp.route("/generator/start", methods=["POST"])
@login_required
@admin_required
def generator_start():
    manager = current_app.extensions.get("log_generator_manager")
    if manager is None:
        return jsonify({"error": "Generator manager unavailable"}), 500

    payload = request.get_json(silent=True) or {}
    category = str(payload.get("category", "all")).strip().lower()
    mode = str(payload.get("mode", "mixed")).strip().lower()

    try:
        rate = float(payload.get("rate", 10))
        duration = float(payload.get("duration", 30)) if payload.get("duration") not in (None, "") else None
        count = int(payload.get("count")) if payload.get("count") not in (None, "") else None
        suspicious_ratio = float(payload.get("suspicious_ratio", 0.25))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid numeric parameter for rate, duration, or count."}), 400

    if rate <= 0 or rate > 500:
        return jsonify({"error": "Rate must be between 0.1 and 500 events/sec."}), 400
    if duration is not None and (duration <= 0 or duration > 3600):
        return jsonify({"error": "Duration must be between 1 and 3600 seconds."}), 400
    if count is not None and (count <= 0 or count > 50000):
        return jsonify({"error": "Count must be between 1 and 50000 events."}), 400

    source_ips = payload.get("source_ips") or None
    if isinstance(source_ips, str):
        source_ips = [ip.strip() for ip in source_ips.split(",") if ip.strip()]
    usernames = payload.get("usernames") or None
    if isinstance(usernames, str):
        usernames = [u.strip() for u in usernames.split(",") if u.strip()]
    severity_override = str(payload.get("severity", "")).strip().upper() or None

    started, msg = manager.start(
        category=category,
        rate=rate,
        duration=duration,
        count=count,
        mode=mode,
        suspicious_ratio=suspicious_ratio,
        source_ips=source_ips,
        usernames=usernames,
        severity_override=severity_override,
        actor=current_user.username,
    )
    status_code = 200 if started else 409
    return jsonify({"started": started, "message": msg, "status": manager.status()}), status_code


@api_bp.route("/generator/stop", methods=["POST"])
@login_required
@admin_required
def generator_stop():
    manager = current_app.extensions.get("log_generator_manager")
    if manager is None:
        return jsonify({"error": "Generator manager unavailable"}), 500
    stopped = manager.stop(actor=current_user.username)
    return jsonify({"stopped": stopped, "status": manager.status()}), 200
