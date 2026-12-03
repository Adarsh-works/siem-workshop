"""FastAPI application factory for SIEM Lab Portal."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Type

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from slowapi.middleware import SlowAPIMiddleware
from starlette.middleware.sessions import SessionMiddleware

from app.config import Config
from app.database import Base, create_db_engine, create_session_factory
from app.generators.engine import LogGenerationManager
from app.logging.hooks import attach_sqlalchemy_hooks, register_fastapi_hooks
from app.logging.logger import SiemLogger, set_default_siem_logger
from app.routes import register_routers
from app.security import UnauthenticatedRedirect, build_limiter, redirect_to_login
from app.services.hec_service import SplunkHECForwarder
from app.templating import build_templates


def _resolve_settings(config_override: Type[Config] | dict[str, Any] | None):
    if config_override is None:
        return Config()
    if isinstance(config_override, dict):
        cfg = Config()
        for k, v in config_override.items():
            setattr(cfg, k, v)
        return cfg
    return config_override()


def create_app(config_class: Type[Config] | dict[str, Any] | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = _resolve_settings(config_class)

    Path(settings.UPLOAD_FOLDER).mkdir(parents=True, exist_ok=True)
    Path(settings.LOG_DIR).mkdir(parents=True, exist_ok=True)

    app = FastAPI(
        title="SIEM Lab Portal",
        description="Controlled cybersecurity SIEM log generation & monitoring portal.",
        version="2.0.0",
    )

    hec_forwarder = SplunkHECForwarder.from_config(
        {
            "SPLUNK_HEC_ENABLED": settings.SPLUNK_HEC_ENABLED,
            "SPLUNK_HEC_URL": settings.SPLUNK_HEC_URL,
            "SPLUNK_HEC_TOKEN": settings.SPLUNK_HEC_TOKEN,
            "SPLUNK_HEC_INDEX": settings.SPLUNK_HEC_INDEX,
            "SPLUNK_HEC_VERIFY_SSL": settings.SPLUNK_HEC_VERIFY_SSL,
            "SPLUNK_HEC_TIMEOUT": settings.SPLUNK_HEC_TIMEOUT,
        }
    )
    siem_logger = SiemLogger(
        log_dir=settings.LOG_DIR,
        app_name=settings.APP_NAME,
        environment=settings.ENVIRONMENT,
        host=settings.APP_HOST,
        max_bytes=settings.LOG_MAX_BYTES,
        backup_count=settings.LOG_BACKUP_COUNT,
        hec_forwarder=hec_forwarder,
    )
    set_default_siem_logger(siem_logger)

    engine = create_db_engine(settings.SQLALCHEMY_DATABASE_URI)
    session_factory = create_session_factory(engine)

    app.state.settings = settings
    app.state.siem_logger = siem_logger
    app.state.log_generator_manager = LogGenerationManager(siem_logger)
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.templates = build_templates(settings)
    app.state.limiter = build_limiter(settings)

    static_dir = Path(__file__).resolve().parent / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    # Add SlowAPI inside siem_request_middleware so request_id/context is always set
    if settings.RATELIMIT_ENABLED:
        app.add_middleware(SlowAPIMiddleware)

    # Register HTTP logging hooks and exception handlers before outer SessionMiddleware
    register_fastapi_hooks(app, siem_logger)

    @app.exception_handler(UnauthenticatedRedirect)
    async def _redirect_to_login(request: Request, exc: UnauthenticatedRedirect):
        return RedirectResponse(url=redirect_to_login(exc.next_url), status_code=303)

    # SessionMiddleware must wrap inner middlewares/routes so request.session is available everywhere
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.SECRET_KEY,
        session_cookie="siem_session",
        max_age=settings.PERMANENT_SESSION_LIFETIME_MINUTES * 60,
        same_site=settings.SESSION_COOKIE_SAMESITE,
        https_only=settings.SESSION_COOKIE_SECURE,
    )

    register_routers(app)

    try:
        from app import models  # noqa: F401

        attach_sqlalchemy_hooks(engine, settings, siem_logger)
        Base.metadata.create_all(bind=engine)
    except Exception as exc:
        siem_logger.log_event(
            "database",
            "DB_CONNECTION_FAILURE",
            f"Initial database setup failed: {type(exc).__name__}",
            severity="CRITICAL",
            details={"error_type": type(exc).__name__},
        )

    return app
