"""Admin User Management CRUD routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.logging.hooks import inspect_suspicious_fields
from app.logging.logger import get_siem_logger
from app.models import ActivityRecord, UploadedFile, User, utcnow
from app.security import flash, require_admin, verify_csrf
from app.services.auth_service import validate_email, validate_username
from app.templating import paginate_query, render_page

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("", name="users.index")
def index(
    request: Request,
    q: str = Query(""),
    role: str = Query(""),
    status: str = Query(""),
    page: int = Query(1, ge=1),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    clean_q = q.strip()
    role_filter = role.strip()
    status_filter = status.strip()

    query = db.query(User)
    if clean_q:
        like_q = f"%{clean_q}%"
        query = query.filter(
            or_(
                User.username.ilike(like_q),
                User.email.ilike(like_q),
                User.full_name.ilike(like_q),
            )
        )
    if role_filter in {"admin", "user"}:
        query = query.filter(User.role == role_filter)
    if status_filter == "active":
        query = query.filter(User.is_active.is_(True))
    elif status_filter == "inactive":
        query = query.filter(User.is_active.is_(False))
    elif status_filter == "locked":
        query = query.filter(User.locked_until.isnot(None), User.locked_until > utcnow())

    pagination = paginate_query(query.order_by(User.created_at.desc()), page=page, per_page=15)
    return render_page(
        request,
        "users/index.html",
        {
            "users": pagination.items,
            "pagination": pagination,
            "q": clean_q,
            "role_filter": role_filter,
            "status_filter": status_filter,
        },
    )


@router.get("/create", name="users.create_user")
def create_user_page(request: Request, admin: User = Depends(require_admin)):
    return render_page(
        request,
        "users/form.html",
        {
            "mode": "create",
            "form_data": {
                "username": "",
                "email": "",
                "full_name": "",
                "role": "user",
                "is_active": True,
            },
        },
    )


@router.post("/create", name="users.create_user", dependencies=[Depends(verify_csrf)])
def create_user_submit(
    request: Request,
    username: str = Form(""),
    email: str = Form(""),
    full_name: str = Form(""),
    role: str = Form("user"),
    is_active: bool = Form(False),
    password: str = Form(""),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    clean_username = username.strip()
    clean_email = email.strip().lower()
    clean_name = full_name.strip()
    clean_role = role.strip()
    inspect_suspicious_fields(
        logger, {"username": clean_username, "email": clean_email, "full_name": clean_name}
    )

    form_data = {
        "username": clean_username,
        "email": clean_email,
        "full_name": clean_name,
        "role": clean_role,
        "is_active": is_active,
    }

    if not validate_username(clean_username) or not validate_email(clean_email) or not clean_name:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Admin '{admin.username}' submitted invalid user creation fields",
            severity="WARNING",
            status_code=400,
        )
        flash(request, "Please provide valid username, email, and full name.", "danger")
        return render_page(
            request, "users/form.html", {"mode": "create", "form_data": form_data}, status_code=400
        )

    if clean_role not in {"admin", "user"}:
        clean_role = "user"

    if len(password) < 8:
        flash(request, "Password must be at least 8 characters.", "danger")
        return render_page(
            request, "users/form.html", {"mode": "create", "form_data": form_data}, status_code=400
        )

    if db.query(User).filter(or_(User.username == clean_username, User.email == clean_email)).first():
        flash(request, "Username or email already exists.", "danger")
        return render_page(
            request, "users/form.html", {"mode": "create", "form_data": form_data}, status_code=409
        )

    user = User(
        username=clean_username,
        email=clean_email,
        full_name=clean_name,
        role=clean_role,
        is_active=is_active,
    )
    user.set_password(password)
    db.add(user)
    db.commit()
    db.refresh(user)

    logger.log_event(
        "application",
        "USER_CREATED",
        f"Admin '{admin.username}' created user '{user.username}' (role={user.role})",
        severity="INFO",
        status_code=201,
        details={
            "actor": admin.username,
            "target_user": user.username,
            "target_user_id": user.id,
            "role": user.role,
            "is_active": user.is_active,
        },
    )
    flash(request, f"User '{user.username}' created.", "success")
    return RedirectResponse(url="/users", status_code=303)


@router.get("/{user_id}", name="users.view_user")
def view_user(
    request: Request,
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    recent_activities = (
        user.activities.order_by(desc(ActivityRecord.created_at)).limit(10).all()
    )
    recent_files = user.files.order_by(desc(UploadedFile.created_at)).limit(10).all()
    return render_page(
        request,
        "users/detail.html",
        {
            "target_user": user,
            "recent_activities": recent_activities,
            "recent_files": recent_files,
        },
    )


@router.get("/{user_id}/edit", name="users.edit_user")
def edit_user_page(
    request: Request,
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    form_data = {
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
    }
    return render_page(
        request,
        "users/form.html",
        {"mode": "edit", "user_obj": user, "form_data": form_data},
    )


@router.post("/{user_id}/edit", name="users.edit_user", dependencies=[Depends(verify_csrf)])
def edit_user_submit(
    request: Request,
    user_id: int,
    email: str = Form(""),
    full_name: str = Form(""),
    role: str = Form("user"),
    is_active: bool = Form(False),
    unlock_account: bool = Form(False),
    password: str = Form(""),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    clean_email = email.strip().lower()
    clean_name = full_name.strip()
    clean_role = role.strip()
    inspect_suspicious_fields(logger, {"email": clean_email, "full_name": clean_name})

    form_data = {
        "username": user.username,
        "email": clean_email,
        "full_name": clean_name,
        "role": clean_role,
        "is_active": is_active,
    }

    if not validate_email(clean_email) or not clean_name:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Invalid update data for user '{user.username}'",
            severity="WARNING",
            status_code=400,
        )
        flash(request, "Valid email and full name are required.", "danger")
        return render_page(
            request,
            "users/form.html",
            {"mode": "edit", "user_obj": user, "form_data": form_data},
            status_code=400,
        )

    conflict = db.query(User).filter(User.email == clean_email, User.id != user.id).first()
    if conflict:
        flash(request, "Email is already used by another user.", "danger")
        return render_page(
            request,
            "users/form.html",
            {"mode": "edit", "user_obj": user, "form_data": form_data},
            status_code=409,
        )

    if clean_role not in {"admin", "user"}:
        clean_role = user.role

    if user.id == admin.id and not is_active:
        flash(request, "You cannot deactivate your own admin account.", "warning")
        is_active = True

    changes: list[str] = []
    if user.email != clean_email:
        changes.append("email")
        user.email = clean_email
    if user.full_name != clean_name:
        changes.append("full_name")
        user.full_name = clean_name
    if user.role != clean_role:
        changes.append(f"role:{user.role}->{clean_role}")
        user.role = clean_role
    if user.is_active != is_active:
        changes.append(f"is_active:{user.is_active}->{is_active}")
        user.is_active = is_active
    if unlock_account:
        user.failed_login_attempts = 0
        user.locked_until = None
        changes.append("unlocked")
    if password:
        if len(password) < 8:
            flash(request, "New password must be at least 8 characters.", "danger")
            return render_page(
                request,
                "users/form.html",
                {"mode": "edit", "user_obj": user, "form_data": form_data},
                status_code=400,
            )
        user.set_password(password)
        changes.append("password_reset")

    db.commit()

    logger.log_event(
        "application",
        "USER_UPDATED",
        f"Admin '{admin.username}' updated user '{user.username}'",
        severity="INFO",
        status_code=200,
        details={
            "actor": admin.username,
            "target_user": user.username,
            "target_user_id": user.id,
            "changes": changes,
        },
    )
    flash(request, f"User '{user.username}' updated.", "success")
    return RedirectResponse(url="/users", status_code=303)


@router.post("/{user_id}/delete", name="users.delete_user", dependencies=[Depends(verify_csrf)])
def delete_user(
    request: Request,
    user_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    logger = get_siem_logger(request)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    if user.id == admin.id:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Admin '{admin.username}' attempted self-deletion",
            severity="WARNING",
            status_code=400,
        )
        flash(request, "You cannot delete your own active admin account.", "warning")
        return RedirectResponse(url="/users", status_code=303)

    target_username = user.username
    target_id = user.id
    db.delete(user)
    db.commit()

    logger.log_event(
        "application",
        "USER_DELETED",
        f"Admin '{admin.username}' deleted user '{target_username}'",
        severity="WARNING",
        status_code=200,
        details={
            "actor": admin.username,
            "target_user": target_username,
            "target_user_id": target_id,
        },
    )
    flash(request, f"User '{target_username}' deleted.", "info")
    return RedirectResponse(url="/users", status_code=303)
