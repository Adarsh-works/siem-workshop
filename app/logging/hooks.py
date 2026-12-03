"""Flask request/error hooks and SQLAlchemy engine hooks for real event logging."""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from flask import Flask, g, render_template, request
from flask_wtf.csrf import CSRFError
from sqlalchemy import event
from sqlalchemy.engine import Engine
from werkzeug.exceptions import HTTPException

from app.logging.logger import get_client_ip, get_siem_logger

# Patterns monitored on incoming HTTP requests for SUSPICIOUS_ACTIVITY telemetry.
_SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SQL_INJECTION_PROBE", re.compile(r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|;\s*drop\s+table)", re.IGNORECASE)),
    ("XSS_PROBE", re.compile(r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)),
    ("PATH_TRAVERSAL_PROBE", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|win\.ini)", re.IGNORECASE)),
    ("COMMAND_INJECTION_PROBE", re.compile(r"(;\s*(cat|ls|whoami|id|uname|curl|wget)\b|\$\(.*\))", re.IGNORECASE)),
]

_HTML_PAGE_ENDPOINTS = {
    "dashboard.index",
    "auth.login",
    "auth.register",
    "auth.profile",
    "users.index",
    "users.create_user",
    "users.edit_user",
    "activities.index",
    "activities.create_activity",
    "activities.edit_activity",
    "files.index",
    "security.index",
}


def _inspect_suspicious_request() -> None:
    """Inspect non-secret request parameters for suspicious attack patterns."""
    if request.path.startswith("/static/"):
        return

    candidates: list[tuple[str, str]] = []
    if request.query_string:
        candidates.append(("query_string", request.query_string.decode("utf-8", errors="ignore")))

    for key, val in request.args.items():
        candidates.append((f"arg:{key}", str(val)))

    if request.form:
        for key, val in request.form.items():
            lower_key = key.lower()
            if "password" in lower_key or "secret" in lower_key or "csrf" in lower_key:
                continue
            candidates.append((f"form:{key}", str(val)))

    ua = request.headers.get("User-Agent", "")
    if any(tool in ua.lower() for tool in ("sqlmap", "nikto", "nessus", "nuclei", "hydra", "gobuster")):
        get_siem_logger().log_event(
            "security",
            "SUSPICIOUS_ACTIVITY",
            f"Scanner-like User-Agent observed on {request.path}",
            severity="WARNING",
            status_code=None,
            details={"indicator": "SCANNER_USER_AGENT", "user_agent": ua[:120]},
        )

    for location, raw_val in candidates:
        for indicator, pattern in _SUSPICIOUS_PATTERNS:
            if pattern.search(raw_val):
                get_siem_logger().log_event(
                    "security",
                    "SUSPICIOUS_ACTIVITY",
                    f"Suspicious pattern ({indicator}) detected in {location}",
                    severity="WARNING",
                    status_code=None,
                    details={
                        "indicator": indicator,
                        "location": location,
                        "sample": raw_val[:120],
                    },
                )
                return


def register_flask_hooks(app: Flask) -> None:
    """Attach before/after request hooks and security/HTTP error handlers."""

    @app.before_request
    def _before_request() -> None:
        g.request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        g.request_start_time = time.perf_counter()
        g._access_denied_logged = False
        try:
            _inspect_suspicious_request()
        except Exception:
            pass

    @app.after_request
    def _after_request(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        req_id = getattr(g, "request_id", None)
        if req_id:
            response.headers["X-Request-ID"] = req_id

        if request.path.startswith("/static/"):
            return response

        elapsed_ms = None
        if hasattr(g, "request_start_time"):
            elapsed_ms = round((time.perf_counter() - g.request_start_time) * 1000.0, 2)

        logger = get_siem_logger()
        method = request.method.upper()
        status = response.status_code

        # Error handlers emit specific HTTP_403/HTTP_404/HTTP_500 events; avoid duplicates.
        if status not in (403, 404, 500):
            event_type = f"HTTP_{method}" if method in ("GET", "POST", "PUT", "PATCH", "DELETE") else "HTTP_REQUEST"
            severity = "WARNING" if status >= 400 else "INFO"
            logger.log_event(
                "web",
                event_type,
                f"{method} {request.path} -> {status}",
                severity=severity,
                status_code=status,
                details={"duration_ms": elapsed_ms, "user_agent": request.headers.get("User-Agent", "")[:120]},
            )

        if (
            method == "GET"
            and status == 200
            and request.endpoint in _HTML_PAGE_ENDPOINTS
        ):
            logger.log_event(
                "application",
                "PAGE_ACCESS",
                f"Page accessed: {request.path}",
                severity="INFO",
                status_code=status,
                details={"endpoint_name": request.endpoint, "duration_ms": elapsed_ms},
            )

        return response

    @app.errorhandler(403)
    def _handle_403(error: HTTPException):
        logger = get_siem_logger()
        logger.log_event(
            "web",
            "HTTP_403",
            f"HTTP 403 Forbidden on {request.method} {request.path}",
            severity="WARNING",
            status_code=403,
        )
        if not getattr(g, "_access_denied_logged", False):
            g._access_denied_logged = True
            logger.log_event(
                "security",
                "ACCESS_DENIED",
                f"Access denied to {request.path}",
                severity="WARNING",
                status_code=403,
                details={"reason": getattr(error, "description", "Forbidden")},
            )
        if request.path.startswith("/api/"):
            return {"error": "Access denied", "status": 403}, 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def _handle_404(error: HTTPException):
        get_siem_logger().log_event(
            "web",
            "HTTP_404",
            f"HTTP 404 Not Found on {request.method} {request.path}",
            severity="WARNING",
            status_code=404,
        )
        if request.path.startswith("/api/"):
            return {"error": "Not found", "status": 404}, 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def _handle_429(error: HTTPException):
        logger = get_siem_logger()
        logger.log_event(
            "security",
            "RATE_LIMIT_TRIGGERED",
            f"Rate limit exceeded on {request.method} {request.path} from {get_client_ip()}",
            severity="WARNING",
            status_code=429,
            details={"limit": str(getattr(error, "description", "rate limit exceeded"))},
        )
        logger.log_event(
            "web",
            "HTTP_429",
            f"HTTP 429 Too Many Requests on {request.method} {request.path}",
            severity="WARNING",
            status_code=429,
        )
        if request.path.startswith("/api/"):
            return {"error": "Rate limit exceeded", "status": 429}, 429
        return render_template("errors/429.html"), 429

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(error: CSRFError):
        logger = get_siem_logger()
        logger.log_event(
            "security",
            "ACCESS_DENIED",
            f"CSRF validation failed on {request.method} {request.path}",
            severity="WARNING",
            status_code=400,
            details={"reason": error.description},
        )
        if request.path.startswith("/api/"):
            return {"error": "CSRF token missing or invalid", "status": 400}, 400
        return render_template("errors/403.html", reason="CSRF validation failed. Please refresh and try again."), 400

    @app.errorhandler(500)
    def _handle_500(error: Exception):
        logger = get_siem_logger()
        logger.log_event(
            "web",
            "HTTP_500",
            f"HTTP 500 Internal Server Error on {request.method} {request.path}",
            severity="ERROR",
            status_code=500,
            details={"error_type": type(error).__name__},
        )
        logger.log_event(
            "application",
            "APPLICATION_ERROR",
            f"Unhandled application exception on {request.path}: {type(error).__name__}",
            severity="ERROR",
            status_code=500,
            details={"error_type": type(error).__name__},
        )
        if request.path.startswith("/api/"):
            return {"error": "Internal server error", "status": 500}, 500
        return render_template("errors/500.html"), 500


def _summarize_sql(statement: str) -> tuple[str, str]:
    """Return SQL verb and compact sanitized query preview without bound params."""
    compact = " ".join(statement.split())
    verb = compact.split(" ", 1)[0].upper() if compact else "SQL"
    return verb, compact[:180]


def attach_sqlalchemy_hooks(engine: Engine, app: Flask) -> None:
    """Attach real SQLAlchemy telemetry hooks once per engine instance."""
    if getattr(engine, "_siem_hooks_attached", False):
        return
    setattr(engine, "_siem_hooks_attached", True)

    slow_ms = float(app.config.get("DB_SLOW_QUERY_THRESHOLD_MS", 100.0))

    def _logger():
        return app.extensions.get("siem_logger") or get_siem_logger()

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, connection_record: Any) -> None:
        _logger().log_event(
            "database",
            "DB_CONNECTION_SUCCESS",
            f"Database connection established ({engine.dialect.name})",
            severity="INFO",
            details={"dialect": engine.dialect.name},
        )

    @event.listens_for(engine, "before_cursor_execute")
    def _before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        conn.info.setdefault("siem_query_starts", []).append(time.perf_counter())

    @event.listens_for(engine, "after_cursor_execute")
    def _after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        starts = conn.info.get("siem_query_starts")
        if not starts:
            return
        duration_ms = round((time.perf_counter() - starts.pop()) * 1000.0, 2)
        verb, preview = _summarize_sql(statement)
        if duration_ms >= slow_ms:
            _logger().log_event(
                "database",
                "DB_SLOW_QUERY",
                f"Slow database query ({duration_ms} ms): {verb}",
                severity="WARNING",
                details={"operation": verb, "duration_ms": duration_ms, "statement": preview},
            )
        else:
            _logger().log_event(
                "database",
                "DB_QUERY_EXECUTED",
                f"Executed {verb} query in {duration_ms} ms",
                severity="INFO",
                details={"operation": verb, "duration_ms": duration_ms, "statement": preview},
            )

    @event.listens_for(engine, "handle_error")
    def _on_db_error(exception_context) -> None:
        exc = exception_context.original_exception or exception_context.sqlalchemy_exception
        exc_msg = str(exc) if exc else "Unknown database error"
        lowered = exc_msg.lower()
        is_conn_or_auth = any(
            kw in lowered
            for kw in (
                "password authentication failed",
                "authentication failed",
                "connection refused",
                "could not connect",
                "timeout expired",
                "no such file or directory",
                "role ",
            )
        ) or getattr(exception_context, "is_disconnect", False)

        verb, preview = _summarize_sql(exception_context.statement or "")
        if is_conn_or_auth:
            _logger().log_event(
                "database",
                "DB_CONNECTION_FAILURE",
                f"Database connection/authentication failure: {type(exc).__name__}",
                severity="CRITICAL",
                details={"error_type": type(exc).__name__, "dialect": engine.dialect.name},
            )
        else:
            _logger().log_event(
                "database",
                "DB_QUERY_ERROR",
                f"Database query error during {verb}: {type(exc).__name__}",
                severity="ERROR",
                details={"operation": verb, "error_type": type(exc).__name__, "statement": preview},
            )
