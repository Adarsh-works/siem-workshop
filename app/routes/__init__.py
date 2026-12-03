"""Route blueprints and role-based access control decorators."""

from __future__ import annotations

from functools import wraps

from flask import Flask, abort, g, request
from flask_login import current_user

from app.logging.logger import get_siem_logger


def admin_required(view_func):
    """Require authenticated user with 'admin' role; log ACCESS_DENIED otherwise."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated or not getattr(current_user, "is_admin", False):
            g._access_denied_logged = True
            get_siem_logger().log_event(
                "security",
                "ACCESS_DENIED",
                f"Non-admin access denied to {request.path}",
                severity="WARNING",
                status_code=403,
                details={"required_role": "admin"},
            )
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped


def register_blueprints(app: Flask) -> None:
    """Register all application blueprints."""
    from app.routes.activities import activities_bp
    from app.routes.api import api_bp
    from app.routes.auth import auth_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.files import files_bp
    from app.routes.security import security_bp
    from app.routes.users import users_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(activities_bp)
    app.register_blueprint(files_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(api_bp)
