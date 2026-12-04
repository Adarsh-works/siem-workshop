"""FastAPI router registration."""

from __future__ import annotations

from fastapi import FastAPI


def register_routers(app: FastAPI) -> None:
    from routes.auth import router as auth_router
    from routes.employees import router as employees_router
    from routes.files import router as files_router
    from routes.health import router as health_router
    from routes.home import router as home_router
    from routes.records import router as records_router
    from routes.reports import router as reports_router
    from routes.users import router as users_router

    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(home_router)
    app.include_router(users_router)
    app.include_router(employees_router)
    app.include_router(records_router)
    app.include_router(files_router)
    app.include_router(reports_router)
