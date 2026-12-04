"""Authentication, registration, logout, and profile REST endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.hooks import inspect_suspicious_fields
from app.logging_config import get_client_ip, get_portal_logger
from app.security import get_csrf_token, get_optional_user, require_verified_user, verify_csrf
from models.user import User
from services.auth_service import authenticate_user, register_user, update_user_profile

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


class LoginPayload(BaseModel):
    username: str = ""
    password: str = ""
    remember: bool = False


class RegisterPayload(BaseModel):
    username: str = ""
    email: str = ""
    full_name: str = ""
    password: str = ""


class ProfilePayload(BaseModel):
    full_name: str = ""
    email: str = ""
    current_password: str = ""
    new_password: str = ""


@router.get("/me")
def me(request: Request, user: User | None = Depends(get_optional_user)):
    csrf_token = get_csrf_token(request)
    if user is None:
        return {"authenticated": False, "user": None, "csrf_token": csrf_token}
    return {"authenticated": True, "user": user.to_dict(), "csrf_token": csrf_token}


@router.post("/login", dependencies=[Depends(verify_csrf)])
def login(
    request: Request,
    payload: LoginPayload,
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    settings = request.app.state.settings
    inspect_suspicious_fields(logger, {"username": payload.username})

    user, error = authenticate_user(
        db,
        payload.username,
        payload.password,
        client_ip=get_client_ip(request),
        max_failed_logins=settings.MAX_FAILED_LOGINS,
        lockout_minutes=settings.LOCKOUT_DURATION_MINUTES,
        logger=logger,
    )
    if error or user is None:
        return JSONResponse({"error": error or "Authentication failed"}, status_code=401)

    request.session["user_id"] = user.id
    request.session["remember"] = bool(payload.remember)
    return {"authenticated": True, "user": user.to_dict(), "csrf_token": get_csrf_token(request)}


@router.post("/register", dependencies=[Depends(verify_csrf)])
def register(
    request: Request,
    payload: RegisterPayload,
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    inspect_suspicious_fields(
        logger,
        {"username": payload.username, "email": payload.email, "full_name": payload.full_name},
    )
    user, error, status = register_user(
        db, payload.username, payload.email, payload.full_name, payload.password, logger=logger
    )
    if error or user is None:
        return JSONResponse({"error": error or "Registration failed"}, status_code=status)
    return JSONResponse({"user": user.to_dict(), "message": "Account created successfully."}, status_code=201)


@router.post("/logout")
def logout(request: Request, user: User = Depends(require_verified_user)):
    username = user.username
    request.session.clear()
    get_portal_logger(request).log_event(
        "authentication",
        "LOGOUT",
        f"User '{username}' logged out",
        severity="INFO",
        username=username,
        status_code=200,
    )
    return {"authenticated": False, "csrf_token": get_csrf_token(request)}


@router.put("/profile")
def update_profile(
    request: Request,
    payload: ProfilePayload,
    user: User = Depends(require_verified_user),
    db: Session = Depends(get_db),
):
    logger = get_portal_logger(request)
    inspect_suspicious_fields(logger, {"full_name": payload.full_name, "email": payload.email})
    ok, message, status = update_user_profile(
        db,
        user,
        full_name=payload.full_name,
        email=payload.email,
        current_password=payload.current_password,
        new_password=payload.new_password,
        logger=logger,
    )
    if not ok:
        return JSONResponse({"error": message}, status_code=status)
    return {"message": message, "user": user.to_dict()}
