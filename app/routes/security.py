"""Dedicated Security Monitoring page displaying real logged security telemetry."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request

from app.models import User
from app.security import require_admin
from app.services.stats_service import get_security_monitoring_events
from app.templating import render_page

router = APIRouter(prefix="/security", tags=["Security Monitoring"])


@router.get("", name="security.index")
def index(
    request: Request,
    category: str = Query(""),
    severity: str = Query(""),
    event_type: str = Query(""),
    q: str = Query(""),
    page: int = Query(1, ge=1),
    admin: User = Depends(require_admin),
):
    settings = request.app.state.settings
    data = get_security_monitoring_events(
        log_dir=settings.LOG_DIR,
        category_filter=category.strip(),
        severity_filter=severity.strip(),
        event_type_filter=event_type.strip(),
        search_q=q.strip(),
        page=page,
        per_page=25,
    )
    return render_page(
        request,
        "security/index.html",
        {
            "data": data,
            "filters": {
                "category": category.strip(),
                "severity": severity.strip(),
                "event_type": event_type.strip(),
                "q": q.strip(),
            },
        },
    )
