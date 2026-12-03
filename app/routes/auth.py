"""Authentication, registration, logout, and user profile routes."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.hooks import inspect_suspicious_fields
from app.logging.logger import get_client_ip, get_siem_logger
from app.models import User
from app.security import flash, get_optional_user, require_user, verify_csrf
from app.services.auth_service import authenticate_user, register_user, update_user_profile
from app.templating import render_page

router = APIRouter(tags=["Authentication"])


def _is_safe_next_url(request: Request, target: str | None) -> bool:
    if not target:
        return False
    base = str(request.base_url)
    ref_url = urlparse(base)
    test_url = urlparse(urljoin(base, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


@router.get("/", name="auth.home")
def home(user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(
            url="/dashboard" if user.is_admin else "/activities", status_code=303
        )
    return RedirectResponse(url="/login", status_code=303)


@router.get("/login", name="auth.login")
def login_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return render_page(request, "auth/login.html", {"identifier": ""})


@router.post("/login", name="auth.login", dependencies=[Depends(verify_csrf)])
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    remember: bool = Form(False),
    next_form: str | None = Form(None, alias="next"),
    next_query: str | None = Query(None, alias="next"),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    settings = request.app.state.settings
    inspect_suspicious_fields(logger, {"username": username})

    user, error = authenticate_user(
        db,
        username,
        password,
        client_ip=get_client_ip(request),
        max_failed_logins=settings.MAX_FAILED_LOGINS,
        lockout_minutes=settings.LOCKOUT_DURATION_MINUTES,
        logger=logger,
    )
    if error or user is None:
        flash(request, error or "Authentication failed.", "danger")
        return render_page(
            request, "auth/login.html", {"identifier": username}, status_code=401
        )

    request.session["user_id"] = user.id
    request.session["remember"] = bool(remember)

    next_url = next_query or next_form
    if next_url and _is_safe_next_url(request, next_url):
        return RedirectResponse(url=next_url, status_code=303)

    flash(request, f"Signed in as {user.username}.", "success")
    return RedirectResponse(
        url="/dashboard" if user.is_admin else "/activities", status_code=303
    )


@router.get("/register", name="auth.register")
def register_page(request: Request, user: User | None = Depends(get_optional_user)):
    if user is not None:
        return RedirectResponse(url="/", status_code=303)
    return render_page(
        request,
        "auth/register.html",
        {"form_data": {"username": "", "email": "", "full_name": ""}},
    )


@router.post("/register", name="auth.register", dependencies=[Depends(verify_csrf)])
def register_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    full_name: str = Form(""),
    password: str = Form(""),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    inspect_suspicious_fields(
        logger, {"username": username, "email": email, "full_name": full_name}
    )
    form_data = {"username": username, "email": email, "full_name": full_name}

    user, error = register_user(
        db, username, email, full_name, password, logger=logger
    )
    if error or user is None:
        flash(request, error or "Registration failed.", "danger")
        return render_page(
            request, "auth/register.html", {"form_data": form_data}, status_code=400
        )

    flash(request, "Account created successfully. You may now sign in.", "success")
    return RedirectResponse(url="/login", status_code=303)


@router.post("/logout", name="auth.logout", dependencies=[Depends(verify_csrf)])
def logout(request: Request, user: User = Depends(require_user)):
    username = user.username
    request.session.clear()
    get_siem_logger(request).log_event(
        "authentication",
        "LOGOUT",
        f"User '{username}' logged out",
        severity="INFO",
        username=username,
        status_code=200,
    )
    flash(request, "You have been signed out.", "info")
    return RedirectResponse(url="/login", status_code=303)


@router.get("/profile", name="auth.profile")
def profile_page(request: Request, user: User = Depends(require_user)):
    return render_page(request, "auth/profile.html")


@router.post("/profile", name="auth.profile", dependencies=[Depends(verify_csrf)])
def profile_submit(
    request: Request,
    full_name: str = Form(""),
    email: str = Form(""),
    current_password: str = Form(""),
    new_password: str = Form(""),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    inspect_suspicious_fields(logger, {"full_name": full_name, "email": email})
    ok, message = update_user_profile(
        db,
        user,
        full_name=full_name,
        email=email,
        current_password=current_password,
        new_password=new_password,
        logger=logger,
    )
    flash(request, message, "success" if ok else "danger")
    if ok:
        return RedirectResponse(url="/profile", status_code=303)
    return render_page(request, "auth/profile.html", status_code=400)
