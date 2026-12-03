"""Admin User Management CRUD routes."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.logging.logger import get_siem_logger
from app.models import User, utcnow
from app.routes import admin_required
from app.services.auth_service import validate_email, validate_username

users_bp = Blueprint("users", __name__, url_prefix="/users")


@users_bp.route("")
@login_required
@admin_required
def index():
    q = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "").strip()
    status_filter = request.args.get("status", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = 15

    query = User.query
    if q:
        like_q = f"%{q}%"
        query = query.filter(
            (User.username.ilike(like_q))
            | (User.email.ilike(like_q))
            | (User.full_name.ilike(like_q))
        )
    if role_filter in {"admin", "user"}:
        query = query.filter(User.role == role_filter)
    if status_filter == "active":
        query = query.filter(User._is_active.is_(True))
    elif status_filter == "inactive":
        query = query.filter(User._is_active.is_(False))
    elif status_filter == "locked":
        query = query.filter(User.locked_until.isnot(None), User.locked_until > utcnow())

    pagination = query.order_by(User.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return render_template(
        "users/index.html",
        users=pagination.items,
        pagination=pagination,
        q=q,
        role_filter=role_filter,
        status_filter=status_filter,
    )


@users_bp.route("/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_user():
    logger = get_siem_logger()
    form_data = {"username": "", "email": "", "full_name": "", "role": "user", "is_active": True}

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        role = request.form.get("role", "user").strip()
        is_active = bool(request.form.get("is_active"))
        password = request.form.get("password", "")

        form_data = {
            "username": username,
            "email": email,
            "full_name": full_name,
            "role": role,
            "is_active": is_active,
        }

        if not validate_username(username) or not validate_email(email) or not full_name:
            logger.log_event(
                "security",
                "INVALID_INPUT",
                f"Admin '{current_user.username}' submitted invalid user creation fields",
                severity="WARNING",
                status_code=400,
            )
            flash("Please provide valid username, email, and full name.", "danger")
            return render_template("users/form.html", mode="create", form_data=form_data), 400

        if role not in {"admin", "user"}:
            role = "user"

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return render_template("users/form.html", mode="create", form_data=form_data), 400

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("Username or email already exists.", "danger")
            return render_template("users/form.html", mode="create", form_data=form_data), 409

        user = User(
            username=username,
            email=email,
            full_name=full_name,
            role=role,
            is_active=is_active,
        )
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        logger.log_event(
            "application",
            "USER_CREATED",
            f"Admin '{current_user.username}' created user '{user.username}' (role={user.role})",
            severity="INFO",
            status_code=201,
            details={
                "actor": current_user.username,
                "target_user": user.username,
                "target_user_id": user.id,
                "role": user.role,
                "is_active": user.is_active,
            },
        )
        flash(f"User '{user.username}' created.", "success")
        return redirect(url_for("users.index"))

    return render_template("users/form.html", mode="create", form_data=form_data)


@users_bp.route("/<int:user_id>")
@login_required
@admin_required
def view_user(user_id: int):
    user = db.get_or_404(User, user_id)
    recent_activities = user.activities.order_by(db.desc("created_at")).limit(10).all()
    recent_files = user.files.order_by(db.desc("created_at")).limit(10).all()
    return render_template(
        "users/detail.html",
        target_user=user,
        recent_activities=recent_activities,
        recent_files=recent_files,
    )


@users_bp.route("/<int:user_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def edit_user(user_id: int):
    logger = get_siem_logger()
    user = db.get_or_404(User, user_id)

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        full_name = request.form.get("full_name", "").strip()
        role = request.form.get("role", user.role).strip()
        is_active = bool(request.form.get("is_active"))
        unlock_account = bool(request.form.get("unlock_account"))
        new_password = request.form.get("password", "")

        if not validate_email(email) or not full_name:
            logger.log_event(
                "security",
                "INVALID_INPUT",
                f"Invalid update data for user '{user.username}'",
                severity="WARNING",
                status_code=400,
            )
            flash("Valid email and full name are required.", "danger")
            return render_template("users/form.html", mode="edit", user_obj=user, form_data=request.form), 400

        conflict = User.query.filter(User.email == email, User.id != user.id).first()
        if conflict:
            flash("Email is already used by another user.", "danger")
            return render_template("users/form.html", mode="edit", user_obj=user, form_data=request.form), 409

        if role not in {"admin", "user"}:
            role = user.role

        if user.id == current_user.id and not is_active:
            flash("You cannot deactivate your own admin account.", "warning")
            is_active = True

        changes: list[str] = []
        if user.email != email:
            changes.append("email")
            user.email = email
        if user.full_name != full_name:
            changes.append("full_name")
            user.full_name = full_name
        if user.role != role:
            changes.append(f"role:{user.role}->{role}")
            user.role = role
        if user.is_active != is_active:
            changes.append(f"is_active:{user.is_active}->{is_active}")
            user.is_active = is_active
        if unlock_account:
            user.failed_login_attempts = 0
            user.locked_until = None
            changes.append("unlocked")
        if new_password:
            if len(new_password) < 8:
                flash("New password must be at least 8 characters.", "danger")
                return render_template("users/form.html", mode="edit", user_obj=user, form_data=request.form), 400
            user.set_password(new_password)
            changes.append("password_reset")

        db.session.commit()

        logger.log_event(
            "application",
            "USER_UPDATED",
            f"Admin '{current_user.username}' updated user '{user.username}'",
            severity="INFO",
            status_code=200,
            details={
                "actor": current_user.username,
                "target_user": user.username,
                "target_user_id": user.id,
                "changes": changes,
            },
        )
        flash(f"User '{user.username}' updated.", "success")
        return redirect(url_for("users.index"))

    form_data = {
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
    }
    return render_template("users/form.html", mode="edit", user_obj=user, form_data=form_data)


@users_bp.route("/<int:user_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_user(user_id: int):
    logger = get_siem_logger()
    user = db.get_or_404(User, user_id)

    if user.id == current_user.id:
        logger.log_event(
            "security",
            "INVALID_INPUT",
            f"Admin '{current_user.username}' attempted self-deletion",
            severity="WARNING",
            status_code=400,
        )
        flash("You cannot delete your own active admin account.", "warning")
        return redirect(url_for("users.index"))

    target_username = user.username
    target_id = user.id
    db.session.delete(user)
    db.session.commit()

    logger.log_event(
        "application",
        "USER_DELETED",
        f"Admin '{current_user.username}' deleted user '{target_username}'",
        severity="WARNING",
        status_code=200,
        details={
            "actor": current_user.username,
            "target_user": target_username,
            "target_user_id": target_id,
        },
    )
    flash(f"User '{target_username}' deleted.", "info")
    return redirect(url_for("users.index"))
