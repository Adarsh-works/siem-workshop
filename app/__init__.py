"""FastAPI application factory for Company Management Portal."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Type

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from slowapi.middleware import SlowAPIMiddleware
from starlette.middleware.sessions import SessionMiddleware

from app.config import Config
from app.database import Base, create_db_engine, create_session_factory
from app.hooks import attach_sqlalchemy_hooks, register_fastapi_hooks
from app.logging_config import PortalLogger, set_default_portal_logger
from app.security import build_limiter
from routes import register_routers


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
    settings = _resolve_settings(config_class)
    base_dir = Path(__file__).resolve().parent.parent

    Path(settings.UPLOAD_FOLDER).mkdir(parents=True, exist_ok=True)
    Path(settings.LOG_DIR).mkdir(parents=True, exist_ok=True)

    app = FastAPI(
        title="Company Management Portal API",
        description="Corporate operations portal (FastAPI + React) for SIEM workshop log generation.",
        version="2.0.0",
    )

    portal_logger = PortalLogger(
        log_dir=settings.LOG_DIR,
        app_name=settings.APP_NAME,
        environment=settings.ENVIRONMENT,
        hostname=settings.APP_HOST,
        max_bytes=settings.LOG_MAX_BYTES,
        backup_count=settings.LOG_BACKUP_COUNT,
    )
    set_default_portal_logger(portal_logger)

    engine = create_db_engine(settings.SQLALCHEMY_DATABASE_URI)
    session_factory = create_session_factory(engine)

    app.state.settings = settings
    app.state.portal_logger = portal_logger
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.limiter = build_limiter(settings)

    if settings.RATELIMIT_ENABLED:
        app.add_middleware(SlowAPIMiddleware)

    register_fastapi_hooks(app, portal_logger)

    if settings.CORS_ORIGINS:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.CORS_ORIGINS,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.SECRET_KEY,
        session_cookie="portal_session",
        max_age=settings.PERMANENT_SESSION_LIFETIME_MINUTES * 60,
        same_site=settings.SESSION_COOKIE_SAMESITE,
        https_only=settings.SESSION_COOKIE_SECURE,
    )

    register_routers(app)

    # Serve built React SPA assets if frontend/dist exists
    dist_dir = base_dir / "frontend" / "dist"
    assets_dir = dist_dir / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        index_file = dist_dir / "index.html"
        if index_file.exists():
            return FileResponse(str(index_file))
        raise HTTPException(
            status_code=404,
            detail="Frontend bundle not built. Run 'npm run build' inside frontend/ or start Vite dev server.",
        )

    try:
        from models import CompanyRecord, Employee, FileAsset, User  # noqa: F401

        attach_sqlalchemy_hooks(engine, settings, portal_logger)
        Base.metadata.create_all(bind=engine)
    except Exception as exc:
        portal_logger.log_event(
            "database",
            "DB_CONNECTION_FAILURE",
            f"Initial database setup failed: {type(exc).__name__}",
            severity="CRITICAL",
            details={"error_type": type(exc).__name__},
        )

    return app
