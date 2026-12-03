"""Authentication, registration, logout, and user profile routes."""

from __future__ import annotations

from urllib.parse import urljoin, urlparse

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from app.extensions import limiter
from app.logging.logger import get_siem_logger
from app.services.auth_service import authenticate_user, register_user, update_user_profile

auth_bp = Blueprint("auth", __name__)


def _is_safe_next_url(target: str | None) -> bool:
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return test_url.scheme in ("http", "https") and ref_url.netloc == test_url.netloc


@auth_bp.route("/")
def home():
    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("dashboard.index"))
        return redirect(url_for("activities.index"))
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config.get("RATELIMIT_LOGIN", "10 per minute"), methods=["POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("auth.home"))

    if request.method == "POST":
        identifier = request.form.get("username", "")
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))

        user, error = authenticate_user(identifier, password)
        if error or user is None:
            flash(error or "Authentication failed.", "danger")
            return render_template("auth/login.html", identifier=identifier), 401

        login_user(user, remember=remember)
        session.permanent = True

        next_url = request.args.get("next") or request.form.get("next")
        if next_url and _is_safe_next_url(next_url):
            return redirect(next_url)

        flash(f"Signed in as {user.username}.", "success")
        if user.is_admin:
            return redirect(url_for("dashboard.index"))
        return redirect(url_for("activities.index"))

    return render_template("auth/login.html", identifier="")


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config.get("RATELIMIT_REGISTER", "5 per minute"), methods=["POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("auth.home"))

    form_data = {"username": "", "email": "", "full_name": ""}
    if request.method == "POST":
        username = request.form.get("username", "")
        email = request.form.get("email", "")
        full_name = request.form.get("full_name", "")
        password = request.form.get("password", "")
        form_data = {"username": username, "email": email, "full_name": full_name}

        user, error = register_user(username, email, full_name, password)
        if error or user is None:
            flash(error or "Registration failed.", "danger")
            return render_template("auth/register.html", form_data=form_data), 400

        flash("Account created successfully. You may now sign in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form_data=form_data)


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    username = current_user.username
    logout_user()
    session.clear()
    get_siem_logger().log_event(
        "authentication",
        "LOGOUT",
        f"User '{username}' logged out",
        severity="INFO",
        username=username,
        status_code=200,
    )
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        full_name = request.form.get("full_name", "")
        email = request.form.get("email", "")
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")

        ok, message = update_user_profile(
            current_user,
            full_name=full_name,
            email=email,
            current_password=current_password,
            new_password=new_password,
        )
        flash(message, "success" if ok else "danger")
        if ok:
            return redirect(url_for("auth.profile"))

    return render_template("auth/profile.html")
