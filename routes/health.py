"""Database health probe endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging_config import get_portal_logger

router = APIRouter(prefix="/api/v1", tags=["Health"])


@router.get("/health")
def health(request: Request, db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        return JSONResponse({"status": "healthy", "database": "connected"}, status_code=200)
    except Exception as exc:
        get_portal_logger(request).log_event(
            "database",
            "DB_CONNECTION_FAILURE",
            f"Health check database failure: {type(exc).__name__}",
            severity="CRITICAL",
            status_code=503,
        )
        return JSONResponse({"status": "unhealthy", "database": "disconnected"}, status_code=503)
