"""JSON API routes for health checks, live dashboard metrics, and log generator controls."""

from __future__ import annotations

from typing import Union

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.logger import get_siem_logger
from app.models import User
from app.security import require_admin, verify_csrf
from app.services.stats_service import get_dashboard_stats

router = APIRouter(prefix="/api", tags=["API"])


class GeneratorStartRequest(BaseModel):
    category: str = Field(default="all")
    mode: str = Field(default="mixed")
    rate: float = Field(default=10.0, gt=0, le=500)
    duration: float | None = Field(default=30.0, gt=0, le=3600)
    count: int | None = Field(default=None, gt=0, le=50000)
    suspicious_ratio: float = Field(default=0.25, ge=0.0, le=1.0)
    source_ips: Union[list[str], str, None] = None
    usernames: Union[list[str], str, None] = None
    severity: str = ""


@router.get("/health", name="api.health")
def health(request: Request, db: Session = Depends(get_db)):
    """Health probe verifying database connectivity."""
    try:
        db.execute(text("SELECT 1"))
        return JSONResponse({"status": "healthy", "database": "connected"}, status_code=200)
    except Exception as exc:
        get_siem_logger(request).log_event(
            "database",
            "DB_CONNECTION_FAILURE",
            f"Health check database failure: {type(exc).__name__}",
            severity="CRITICAL",
            status_code=503,
        )
        return JSONResponse({"status": "unhealthy", "database": "disconnected"}, status_code=503)


@router.get("/dashboard/metrics", name="api.dashboard_metrics")
def dashboard_metrics(
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    settings = request.app.state.settings
    return get_dashboard_stats(db, settings.LOG_DIR)


@router.get("/generator/status", name="api.generator_status")
def generator_status(request: Request, admin: User = Depends(require_admin)):
    manager = getattr(request.app.state, "log_generator_manager", None)
    if manager is None:
        raise HTTPException(status_code=500, detail="Generator manager unavailable")
    return manager.status()


@router.post("/generator/start", name="api.generator_start", dependencies=[Depends(verify_csrf)])
def generator_start(
    request: Request,
    payload: GeneratorStartRequest,
    admin: User = Depends(require_admin),
):
    manager = getattr(request.app.state, "log_generator_manager", None)
    if manager is None:
        raise HTTPException(status_code=500, detail="Generator manager unavailable")

    source_ips = payload.source_ips or None
    if isinstance(source_ips, str):
        source_ips = [ip.strip() for ip in source_ips.split(",") if ip.strip()] or None
    usernames = payload.usernames or None
    if isinstance(usernames, str):
        usernames = [u.strip() for u in usernames.split(",") if u.strip()] or None
    severity_override = payload.severity.strip().upper() or None

    started, msg = manager.start(
        category=payload.category.strip().lower(),
        rate=payload.rate,
        duration=payload.duration,
        count=payload.count,
        mode=payload.mode.strip().lower(),
        suspicious_ratio=payload.suspicious_ratio,
        source_ips=source_ips,
        usernames=usernames,
        severity_override=severity_override,
        actor=admin.username,
    )
    status_code = 200 if started else 409
    return JSONResponse(
        {"started": started, "message": msg, "status": manager.status()},
        status_code=status_code,
    )


@router.post("/generator/stop", name="api.generator_stop", dependencies=[Depends(verify_csrf)])
def generator_stop(request: Request, admin: User = Depends(require_admin)):
    manager = getattr(request.app.state, "log_generator_manager", None)
    if manager is None:
        raise HTTPException(status_code=500, detail="Generator manager unavailable")
    stopped = manager.stop(actor=admin.username)
    return {"stopped": stopped, "status": manager.status()}
