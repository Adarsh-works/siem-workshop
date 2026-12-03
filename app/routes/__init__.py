"""FastAPI router registration."""

from __future__ import annotations

from fastapi import FastAPI


def register_routers(app: FastAPI) -> None:
    """Include all application APIRouters."""
    from app.routes.activities import router as activities_router
    from app.routes.api import router as api_router
    from app.routes.auth import router as auth_router
    from app.routes.dashboard import router as dashboard_router
    from app.routes.files import router as files_router
    from app.routes.security import router as security_router
    from app.routes.users import router as users_router

    app.include_router(auth_router)
    app.include_router(dashboard_router)
    app.include_router(users_router)
    app.include_router(activities_router)
    app.include_router(files_router)
    app.include_router(security_router)
    app.include_router(api_router)
