"""Session auth, HTTP Basic Auth, CSRF verification, rate limiter, and RBAC dependencies."""

from __future__ import annotations

import base64
import secrets

from fastapi import Depends, HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging_config import get_client_ip, get_portal_logger, update_request_log_username
from models.user import User
from services.auth_service import authenticate_user


def build_limiter(settings) -> Limiter:
    default_limits = [settings.RATELIMIT_DEFAULT] if settings.RATELIMIT_ENABLED else []
    return Limiter(
        key_func=get_remote_address,
        default_limits=default_limits,
        enabled=bool(settings.RATELIMIT_ENABLED),
        storage_uri=settings.RATELIMIT_STORAGE_URI,
        headers_enabled=False,
    )


def get_csrf_token(request: Request) -> str:
    token = request.session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["_csrf_token"] = token
    return token


async def verify_csrf(request: Request) -> None:
    """Validate CSRF token on browser cookie-based mutating requests."""
    settings = request.app.state.settings
    if not getattr(settings, "CSRF_ENABLED", True):
        return
    if request.method.upper() not in {"POST", "PUT", "PATCH", "DELETE"}:
        return

    # Stateless API callers authenticating with Basic Auth header are exempt from browser CSRF
    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Basic "):
        return

    expected = request.session.get("_csrf_token")
    provided = request.headers.get("x-csrf-token") or request.headers.get("x-csrftoken")

    if not expected or not provided or not secrets.compare_digest(str(provided), str(expected)):
        logger = get_portal_logger(request)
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


def get_optional_user(
    request: Request, db: Session = Depends(get_db)
) -> User | None:
    """Resolve authenticated user from session cookie or HTTP Basic Auth."""
    user_id = request.session.get("user_id")
    if user_id:
        try:
            user = db.get(User, int(user_id))
        except (TypeError, ValueError):
            user = None
        if user is not None and user.is_active and not user.is_locked():
            request.state.current_user = user
            update_request_log_username(user.username)
            return user
        request.session.pop("user_id", None)

    auth_header = request.headers.get("authorization", "")
    if auth_header.startswith("Basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            username, password = decoded.split(":", 1)
        except Exception:
            get_portal_logger(request).log_event(
                "security",
                "INVALID_INPUT",
                "Malformed Basic Authorization header",
                severity="WARNING",
                status_code=401,
            )
            return None

        settings = request.app.state.settings
        user, _err = authenticate_user(
            db,
            username,
            password,
            client_ip=get_client_ip(request),
            max_failed_logins=settings.MAX_FAILED_LOGINS,
            lockout_minutes=settings.LOCKOUT_DURATION_MINUTES,
            logger=get_portal_logger(request),
        )
        if user is not None:
            request.state.current_user = user
            update_request_log_username(user.username)
            return user

    request.state.current_user = None
    return None


def require_user(
    request: Request,
    user: User | None = Depends(get_optional_user),
) -> User:
    if user is None:
        request.state.access_denied_logged = True
        get_portal_logger(request).log_event(
            "security",
            "ACCESS_DENIED",
            f"Unauthenticated access blocked on {request.method} {request.url.path}",
            severity="WARNING",
            status_code=401,
        )
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def require_admin(
    request: Request,
    user: User = Depends(require_user),
) -> User:
    if not user.is_admin:
        request.state.access_denied_logged = True
        get_portal_logger(request).log_event(
            "security",
            "ACCESS_DENIED",
            f"Non-admin access denied for '{user.username}' on {request.url.path}",
            severity="WARNING",
            username=user.username,
            status_code=403,
            details={"required_role": "admin"},
        )
        raise HTTPException(status_code=403, detail="Administrator role required")
    return user


async def require_verified_user(
    request: Request,
    user: User = Depends(require_user),
) -> User:
    """Ensure the caller is authenticated before enforcing CSRF on mutating routes."""
    await verify_csrf(request)
    return user


async def require_verified_admin(
    request: Request,
    admin: User = Depends(require_admin),
) -> User:
    """Ensure the caller is an authenticated admin before enforcing CSRF."""
    await verify_csrf(request)
    return admin
