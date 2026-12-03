"""Admin Dashboard route."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.security import require_admin
from app.services.stats_service import get_dashboard_stats
from app.templating import render_page

router = APIRouter(tags=["Dashboard"])


@router.get("/dashboard", name="dashboard.index")
def index(
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    settings = request.app.state.settings
    stats = get_dashboard_stats(db, settings.LOG_DIR)
    gen_manager = getattr(request.app.state, "log_generator_manager", None)
    generator_status = gen_manager.status() if gen_manager else {"running": False}
    return render_page(
        request,
        "dashboard/index.html",
        {"stats": stats, "generator_status": generator_status},
    )
