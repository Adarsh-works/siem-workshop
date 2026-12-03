"""Session auth, RBAC dependencies, CSRF protection, flash messages, and rate limiter."""

from __future__ import annotations

import secrets
from urllib.parse import quote

from fastapi import Depends, HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.logger import get_siem_logger, update_request_log_username
from app.models import User


class UnauthenticatedRedirect(Exception):
    """Raised when an HTML route requires authentication."""

    def __init__(self, next_url: str = "/") -> None:
        self.next_url = next_url


def build_limiter(settings) -> Limiter:
    """Create SlowAPI Limiter configured from application settings."""
    default_limits = [settings.RATELIMIT_DEFAULT] if settings.RATELIMIT_ENABLED else []
    return Limiter(
        key_func=get_remote_address,
        default_limits=default_limits,
        enabled=bool(settings.RATELIMIT_ENABLED),
        storage_uri=settings.RATELIMIT_STORAGE_URI,
        headers_enabled=True,
    )


def get_csrf_token(request: Request) -> str:
    """Return or initialize the per-session CSRF token."""
    token = request.session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["_csrf_token"] = token
    return token


async def verify_csrf(request: Request) -> None:
    """Verify CSRF token on mutating requests when CSRF_ENABLED is active."""
    settings = request.app.state.settings
    if not getattr(settings, "CSRF_ENABLED", True):
        return
    if request.method.upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
        return

    expected = request.session.get("_csrf_token")
    provided = request.headers.get("x-csrf-token")

    if not provided:
        content_type = request.headers.get("content-type", "").lower()
        if "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
            form = await request.form()
            provided = form.get("csrf_token")

    if not expected or not provided or not secrets.compare_digest(str(provided), str(expected)):
        logger = get_siem_logger(request)
        request.state.access_denied_logged = True
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"CSRF validation failed on {request.method} {request.url.path}",
            severity="WARNING",
            status_code=400,
            details={"reason": "invalid_or_missing_csrf_token"},
        )
        raise HTTPException(
            status_code=400,
            detail="CSRF validation failed. Please refresh and try again.",
        )


def flash(request: Request, message: str, category: str = "info") -> None:
    """Store a flash notification in the signed session."""
    flashes = list(request.session.get("_flashes", []))
    flashes.append([category, message])
    request.session["_flashes"] = flashes


def pop_flashed_messages(request: Request, with_categories: bool = False) -> list:
    """Pop and return flash messages from the session."""
    flashes = request.session.pop("_flashes", []) if "_flashes" in request.session else []
    if with_categories:
        return [(item[0], item[1]) for item in flashes]
    return [item[1] for item in flashes]


def get_optional_user(
    request: Request, db: Session = Depends(get_db)
) -> User | None:
    """Resolve currently signed-in user from session cookie, or None."""
    user_id = request.session.get("user_id")
    if not user_id:
        request.state.current_user = None
        return None
    try:
        user = db.get(User, int(user_id))
    except (TypeError, ValueError):
        user = None

    if user is None or not user.is_active or user.is_locked():
        request.session.pop("user_id", None)
        request.state.current_user = None
        return None

    request.state.current_user = user
    update_request_log_username(user.username)
    return user


def require_user(
    request: Request,
    user: User | None = Depends(get_optional_user),
) -> User:
    """Require an authenticated user; redirect HTML clients or return 401 for APIs."""
    if user is None:
        if request.url.path.startswith("/api/"):
            raise HTTPException(status_code=401, detail="Authentication required.")
        next_target = request.url.path
        if request.url.query:
            next_target = f"{next_target}?{request.url.query}"
        raise UnauthenticatedRedirect(next_url=next_target)
    return user


def require_admin(
    request: Request,
    user: User = Depends(require_user),
) -> User:
    """Require administrator role; log ACCESS_DENIED and raise 403 otherwise."""
    if not user.is_admin:
        request.state.access_denied_logged = True
        get_siem_logger(request).log_event(
            "security",
            "ACCESS_DENIED",
            f"Non-admin access denied to {request.url.path}",
            severity="WARNING",
            status_code=403,
            details={"required_role": "admin"},
        )
        raise HTTPException(status_code=403, detail="Administrator privileges required.")
    return user


def redirect_to_login(next_url: str = "/") -> str:
    return f"/login?next={quote(next_url, safe='/?=&')}"
