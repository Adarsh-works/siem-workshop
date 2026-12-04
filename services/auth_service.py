"""Authentication, password validation, lockout, and profile service."""

from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.logging_config import PortalLogger
from models.user import User, utcnow

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_username(username: str) -> bool:
    return bool(_USERNAME_RE.match(username or ""))


def validate_email(email: str) -> bool:
    return bool(email and len(email) <= 120 and _EMAIL_RE.match(email))


def validate_password_strength(password: str) -> tuple[bool, str | None]:
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not any(c.isupper() for c in password) or not any(c.islower() for c in password) or not any(c.isdigit() for c in password):
        return False, "Password must include uppercase, lowercase, and numeric characters."
    return True, None


def authenticate_user(
    db: Session,
    identifier: str,
    password: str,
    *,
    client_ip: str,
    max_failed_logins: int,
    lockout_minutes: int,
    logger: PortalLogger,
) -> tuple[User | None, str | None]:
    cleaned_id = (identifier or "").strip()
    if not cleaned_id or not password:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "Login attempted with missing credentials",
            severity="WARNING",
            username=cleaned_id or "anonymous",
            status_code=400,
        )
        return None, "Username/email and password are required."

    user = (
        db.query(User)
        .filter(or_(User.username == cleaned_id, User.email == cleaned_id.lower()))
        .first()
    )

    if user is None:
        logger.log_event(
            "authentication",
            "LOGIN_FAILED",
            f"Authentication failed for unknown account '{cleaned_id}'",
            severity="WARNING",
            username=cleaned_id,
            status_code=401,
            details={"reason": "unknown_user"},
        )
        return None, "Invalid username/email or password."

    if not user.is_active:
        logger.log_event(
            "authentication",
            "LOGIN_FAILED",
            f"Authentication blocked for disabled account '{user.username}'",
            severity="WARNING",
            username=user.username,
            status_code=403,
            details={"reason": "account_disabled"},
        )
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"Disabled account '{user.username}' attempted login",
            severity="WARNING",
            username=user.username,
            status_code=403,
        )
        return None, "Account is disabled. Please contact an administrator."

    now = utcnow()
    if user.is_locked(now):
        logger.log_event(
            "authentication",
            "LOGIN_FAILED",
            f"Authentication rejected for locked account '{user.username}'",
            severity="WARNING",
            username=user.username,
            status_code=423,
            details={"reason": "account_locked"},
        )
        return None, "Account is temporarily locked due to repeated failed login attempts."

    if not user.check_password(password):
        user.failed_login_attempts += 1

        if user.failed_login_attempts >= max_failed_logins:
            user.locked_until = now + timedelta(minutes=lockout_minutes)
            db.commit()
            logger.log_event(
                "authentication",
                "LOGIN_FAILED",
                f"Authentication failed for '{user.username}' (lockout threshold reached)",
                severity="WARNING",
                username=user.username,
                status_code=401,
                details={"failed_attempts": user.failed_login_attempts},
            )
            logger.log_event(
                "authentication",
                "ACCOUNT_LOCKED",
                f"Account '{user.username}' locked for {lockout_minutes} minutes",
                severity="CRITICAL",
                username=user.username,
                status_code=423,
                details={"failed_attempts": user.failed_login_attempts, "lockout_minutes": lockout_minutes},
            )
            logger.log_event(
                "security",
                "ACCOUNT_LOCKED",
                f"Repeated failed login lockout triggered for '{user.username}'",
                severity="WARNING",
                username=user.username,
                status_code=423,
                details={"failed_attempts": user.failed_login_attempts},
            )
            return None, f"Account locked for {lockout_minutes} minutes due to repeated failed logins."

        db.commit()
        logger.log_event(
            "authentication",
            "LOGIN_FAILED",
            f"Authentication failed for '{user.username}' (attempt {user.failed_login_attempts}/{max_failed_logins})",
            severity="WARNING",
            username=user.username,
            status_code=401,
            details={"failed_attempts": user.failed_login_attempts, "max_attempts": max_failed_logins},
        )
        return None, "Invalid username/email or password."

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = client_ip
    db.commit()

    logger.log_event(
        "authentication",
        "LOGIN_SUCCESS",
        f"User '{user.username}' authenticated successfully",
        severity="INFO",
        username=user.username,
        status_code=200,
        details={"role": user.role, "user_id": user.id},
    )
    return user, None


def register_user(
    db: Session,
    username: str,
    email: str,
    full_name: str,
    password: str,
    *,
    logger: PortalLogger,
) -> tuple[User | None, str | None, int]:
    clean_username = (username or "").strip()
    clean_email = (email or "").strip().lower()
    clean_name = (full_name or "").strip()

    if not validate_username(clean_username):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "Registration rejected: invalid username format",
            severity="WARNING",
            username=clean_username or "anonymous",
            status_code=400,
        )
        return None, "Username must be 3-64 characters (letters, numbers, ., _, -).", 400

    if not validate_email(clean_email):
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "Registration rejected: invalid email format",
            severity="WARNING",
            username=clean_username,
            status_code=400,
        )
        return None, "Please enter a valid email address.", 400

    if not clean_name or len(clean_name) > 120:
        return None, "Full name is required (max 120 characters).", 400

    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            "Registration rejected: password complexity check failed",
            severity="WARNING",
            username=clean_username,
            status_code=400,
        )
        return None, pw_err, 400

    existing = (
        db.query(User)
        .filter(or_(User.username == clean_username, User.email == clean_email))
        .first()
    )
    if existing is not None:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Registration rejected: duplicate username or email for '{clean_username}'",
            severity="WARNING",
            username=clean_username,
            status_code=409,
        )
        return None, "Username or email is already registered.", 409

    user = User(
        username=clean_username,
        email=clean_email,
        full_name=clean_name,
        role="staff",
        is_active=True,
    )
    user.set_password(password)
    db.add(user)
    db.commit()
    db.refresh(user)

    logger.log_event(
        "authentication",
        "USER_REGISTERED",
        f"New user account '{user.username}' registered",
        severity="INFO",
        username=user.username,
        status_code=201,
        details={"user_id": user.id, "role": user.role},
    )
    return user, None, 201


def update_user_profile(
    db: Session,
    user: User,
    full_name: str,
    email: str,
    current_password: str = "",
    new_password: str = "",
    *,
    logger: PortalLogger,
) -> tuple[bool, str, int]:
    clean_name = (full_name or "").strip()
    clean_email = (email or "").strip().lower()

    if not clean_name or len(clean_name) > 120:
        return False, "Full name must be between 1 and 120 characters.", 400
    if not validate_email(clean_email):
        return False, "Please provide a valid email address.", 400

    conflict = db.query(User).filter(User.email == clean_email, User.id != user.id).first()
    if conflict is not None:
        return False, "Email address is already in use by another account.", 409

    password_changed = False
    if new_password:
        if not current_password or not user.check_password(current_password):
            logger.log_event(
                "authentication",
                "LOGIN_FAILED",
                f"Password change rejected due to incorrect current password for '{user.username}'",
                severity="WARNING",
                status_code=401,
                details={"context": "profile_password_change"},
            )
            return False, "Current password is incorrect.", 401
        ok_pw, pw_err = validate_password_strength(new_password)
        if not ok_pw:
            return False, pw_err or "Invalid new password.", 400
        user.set_password(new_password)
        password_changed = True

    user.full_name = clean_name
    user.email = clean_email
    db.commit()

    logger.log_event(
        "application",
        "USER_UPDATED",
        f"User '{user.username}' updated their profile",
        severity="INFO",
        status_code=200,
        details={"actor": user.username, "target_user": user.username, "password_changed": password_changed},
    )
    if password_changed:
        logger.log_event(
            "authentication",
            "PASSWORD_CHANGED",
            f"User '{user.username}' changed their password",
            severity="INFO",
            status_code=200,
        )
    return True, "Profile updated successfully.", 200
