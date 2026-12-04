"""User management service."""

from __future__ import annotations

from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.logging_config import PortalLogger
from models.user import User
from services.auth_service import validate_email, validate_password_strength, validate_username


def query_users(db: Session, q: str = "", role: str = ""):
    query = db.query(User)
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            or_(
                User.username.ilike(like_q),
                User.email.ilike(like_q),
                User.full_name.ilike(like_q),
            )
        )
    if role in User.VALID_ROLES:
        query = query.filter(User.role == role)
    return query.order_by(User.created_at.desc())


def create_user_account(
    db: Session,
    *,
    username: str,
    email: str,
    full_name: str,
    password: str,
    role: str = "staff",
    is_active: bool = True,
    actor_username: str,
    logger: PortalLogger,
) -> tuple[User | None, str | None, int]:
    clean_username = (username or "").strip()
    clean_email = (email or "").strip().lower()
    clean_name = (full_name or "").strip()
    clean_role = (role or "staff").strip().lower()

    if not validate_username(clean_username) or not validate_email(clean_email) or not clean_name:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid user creation fields submitted by '{actor_username}'",
            severity="WARNING",
            status_code=400,
        )
        return None, "Valid username, email, and full name are required.", 400

    if clean_role not in User.VALID_ROLES:
        clean_role = "staff"

    ok_pw, pw_err = validate_password_strength(password)
    if not ok_pw:
        return None, pw_err, 400

    if db.query(User).filter(or_(User.username == clean_username, User.email == clean_email)).first():
        return None, "Username or email already exists.", 409

    user = User(
        username=clean_username,
        email=clean_email,
        full_name=clean_name,
        role=clean_role,
        is_active=bool(is_active),
    )
    user.set_password(password)
    db.add(user)
    db.commit()
    db.refresh(user)

    logger.log_event(
        "application",
        "USER_CREATED",
        f"Actor '{actor_username}' created user '{user.username}' (role={user.role})",
        severity="INFO",
        status_code=201,
        details={"actor": actor_username, "target_user": user.username, "target_user_id": user.id, "role": user.role},
    )
    return user, None, 201


def update_user_account(
    db: Session,
    user: User,
    *,
    email: str | None = None,
    full_name: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
    unlock_account: bool = False,
    password: str | None = None,
    actor_username: str,
    actor_id: int,
    logger: PortalLogger,
) -> tuple[bool, str | None, int]:
    changes: list[str] = []

    if email is not None:
        clean_email = email.strip().lower()
        if not validate_email(clean_email):
            return False, "Invalid email address.", 400
        conflict = db.query(User).filter(User.email == clean_email, User.id != user.id).first()
        if conflict:
            return False, "Email is already used by another user.", 409
        if user.email != clean_email:
            user.email = clean_email
            changes.append("email")

    if full_name is not None:
        clean_name = full_name.strip()
        if not clean_name or len(clean_name) > 120:
            return False, "Full name is required (max 120 chars).", 400
        if user.full_name != clean_name:
            user.full_name = clean_name
            changes.append("full_name")

    if role is not None and role.strip().lower() in User.VALID_ROLES:
        clean_role = role.strip().lower()
        if user.role != clean_role:
            changes.append(f"role:{user.role}->{clean_role}")
            user.role = clean_role

    if is_active is not None:
        if user.id == actor_id and not is_active:
            return False, "You cannot deactivate your own active admin account.", 400
        if user.is_active != bool(is_active):
            user.is_active = bool(is_active)
            changes.append(f"is_active:{user.is_active}")

    if unlock_account:
        user.failed_login_attempts = 0
        user.locked_until = None
        changes.append("unlocked")

    if password:
        ok_pw, pw_err = validate_password_strength(password)
        if not ok_pw:
            return False, pw_err, 400
        user.set_password(password)
        changes.append("password_reset")

    db.commit()
    logger.log_event(
        "application",
        "USER_UPDATED",
        f"Actor '{actor_username}' updated user '{user.username}'",
        severity="INFO",
        status_code=200,
        details={"actor": actor_username, "target_user": user.username, "target_user_id": user.id, "changes": changes},
    )
    return True, None, 200


def delete_user_account(
    db: Session,
    user: User,
    *,
    actor_username: str,
    actor_id: int,
    logger: PortalLogger,
) -> tuple[bool, str | None, int]:
    if user.id == actor_id:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"User '{actor_username}' attempted self-deletion",
            severity="WARNING",
            status_code=400,
        )
        return False, "You cannot delete your own active account.", 400

    target_username = user.username
    target_id = user.id
    db.delete(user)
    db.commit()

    logger.log_event(
        "application",
        "USER_DELETED",
        f"Actor '{actor_username}' deleted user '{target_username}'",
        severity="WARNING",
        status_code=200,
        details={"actor": actor_username, "target_user": target_username, "target_user_id": target_id},
    )
    return True, None, 200
