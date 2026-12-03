"""Flask application factory for SIEM Lab Portal."""

from __future__ import annotations

from pathlib import Path
from typing import Type

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from app.config import Config
from app.extensions import csrf, db, limiter, login_manager, migrate
from app.generators.engine import LogGenerationManager
from app.logging.hooks import attach_sqlalchemy_hooks, register_flask_hooks
from app.logging.logger import SiemLogger
from app.routes import register_blueprints
from app.services.hec_service import SplunkHECForwarder


def create_app(config_class: Type[Config] | dict = Config) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__, instance_relative_config=True)

    if isinstance(config_class, dict):
        app.config.from_object(Config)
        app.config.update(config_class)
    else:
        app.config.from_object(config_class)

    if app.config.get("PROXY_FIX_ENABLED"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["LOG_DIR"]).mkdir(parents=True, exist_ok=True)

    hec_forwarder = SplunkHECForwarder.from_config(app.config)
    siem_logger = SiemLogger(
        log_dir=app.config["LOG_DIR"],
        app_name=app.config["APP_NAME"],
        environment=app.config["ENVIRONMENT"],
        host=app.config["APP_HOST"],
        max_bytes=app.config["LOG_MAX_BYTES"],
        backup_count=app.config["LOG_BACKUP_COUNT"],
        hec_forwarder=hec_forwarder,
    )
    app.extensions["siem_logger"] = siem_logger
    app.extensions["log_generator_manager"] = LogGenerationManager(siem_logger)

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    from app.models import User  # noqa: F401

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    register_flask_hooks(app)
    register_blueprints(app)

    with app.app_context():
        try:
            attach_sqlalchemy_hooks(db.engine, app)
            db.create_all()
        except Exception as exc:
            siem_logger.log_event(
                "database",
                "DB_CONNECTION_FAILURE",
                f"Initial database setup failed: {type(exc).__name__}",
                severity="CRITICAL",
                details={"error_type": type(exc).__name__},
            )

    @app.context_processor
    def inject_globals():
        return {
            "app_name": app.config["APP_NAME"],
            "app_environment": app.config["ENVIRONMENT"],
            "app_host": app.config["APP_HOST"],
        }

    return app
