"""FastAPI middleware, security exception handlers, and SQLAlchemy telemetry hooks."""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from sqlalchemy import event
from sqlalchemy.engine import Engine
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import Config
from app.logging_config import (
    PortalLogger,
    get_client_ip,
    reset_request_log_context,
    set_request_log_context,
)

_SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("SQL_INJECTION_PROBE", re.compile(r"(\bunion\s+select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|;\s*drop\s+table)", re.IGNORECASE)),
    ("XSS_PROBE", re.compile(r"(<\s*script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE)),
    ("PATH_TRAVERSAL_PROBE", re.compile(r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|win\.ini)", re.IGNORECASE)),
    ("COMMAND_INJECTION_PROBE", re.compile(r"(;\s*(cat|ls|whoami|id|uname|curl|wget)\b|\$\(.*\))", re.IGNORECASE)),
]


def inspect_suspicious_fields(logger: PortalLogger, fields: dict[str, Any]) -> None:
    """Inspect non-secret submitted body/form fields for attack signatures."""
    for key, raw_val in fields.items():
        lower_key = str(key).lower()
        if "password" in lower_key or "secret" in lower_key or "csrf" in lower_key:
            continue
        val = str(raw_val)
        for indicator, pattern in _SUSPICIOUS_PATTERNS:
            if pattern.search(val):
                logger.log_event(
                    "security",
                    "SUSPICIOUS_ACTIVITY",
                    f"Suspicious pattern ({indicator}) detected in field '{key}'",
                    severity="WARNING",
                    details={"indicator": indicator, "location": f"field:{key}", "sample": val[:120]},
                )
                return


def _inspect_request_metadata(request: Request, logger: PortalLogger) -> None:
    path = request.url.path
    if path.startswith("/assets/") or path.startswith("/static/"):
        return

    candidates: list[tuple[str, str]] = []
    if request.url.query:
        candidates.append(("query_string", request.url.query))
    for k, v in request.query_params.items():
        candidates.append((f"arg:{k}", str(v)))

    for location, raw_val in candidates:
        for indicator, pattern in _SUSPICIOUS_PATTERNS:
            if pattern.search(raw_val):
                logger.log_event(
                    "security",
                    "SUSPICIOUS_ACTIVITY",
                    f"Suspicious pattern ({indicator}) detected in {location}",
                    severity="WARNING",
                    details={"indicator": indicator, "location": location, "sample": raw_val[:120]},
                )
                return


def register_fastapi_hooks(app: FastAPI, logger: PortalLogger) -> None:
    """Attach HTTP/API logging middleware and error handlers."""

    @app.middleware("http")
    async def portal_request_middleware(request: Request, call_next):
        req_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        start_time = time.perf_counter()
        request.state.request_id = req_id
        request.state.access_denied_logged = False

        token = set_request_log_context(
            request_id=req_id,
            username=None,
            source_ip=get_client_ip(request),
            http_method=request.method.upper(),
            endpoint=request.url.path,
        )

        try:
            _inspect_request_metadata(request, logger)
            response = await call_next(request)
        except Exception as exc:
            logger.log_event(
                "application",
                "APPLICATION_ERROR",
                f"Unhandled exception on {request.method} {request.url.path}: {type(exc).__name__}",
                severity="ERROR",
                status_code=500,
                details={"error_type": type(exc).__name__},
            )
            reset_request_log_context(token)
            return JSONResponse({"error": "Internal server error", "status": 500}, status_code=500)

        try:
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
            response.headers["X-Request-ID"] = req_id

            path = request.url.path
            if path.startswith("/assets/") or path.startswith("/static/"):
                return response

            elapsed_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            method = request.method.upper()
            status = response.status_code

            if path.startswith("/api/"):
                severity = "ERROR" if status >= 500 else ("WARNING" if status >= 400 else "INFO")
                logger.log_event(
                    "api",
                    "API_REQUEST",
                    f"API {method} {path} -> {status}",
                    severity=severity,
                    status_code=status,
                    details={"duration_ms": elapsed_ms},
                )
            elif status not in (403, 404, 429, 500):
                severity = "WARNING" if status >= 400 else "INFO"
                event_type = "PAGE_ACCESS" if method == "GET" and status == 200 else f"HTTP_{method}"
                logger.log_event(
                    "application",
                    event_type,
                    f"{method} {path} -> {status}",
                    severity=severity,
                    status_code=status,
                    details={"duration_ms": elapsed_ms},
                )
        finally:
            reset_request_log_context(token)

        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException):
        status = exc.status_code
        if status in (401, 403) and not getattr(request.state, "access_denied_logged", False):
            request.state.access_denied_logged = True
            logger.log_event(
                "security",
                "ACCESS_DENIED",
                f"Access denied on {request.method} {request.url.path}",
                severity="WARNING",
                status_code=status,
                details={"reason": str(exc.detail)},
            )
        elif status == 404 and not request.url.path.startswith("/api/"):
            logger.log_event(
                "application",
                "HTTP_404",
                f"HTTP 404 Not Found on {request.method} {request.url.path}",
                severity="WARNING",
                status_code=404,
            )
        return JSONResponse({"error": str(exc.detail), "status": status}, status_code=status)

    @app.exception_handler(RateLimitExceeded)
    def rate_limit_handler(request: Request, exc: RateLimitExceeded):
        logger.log_event(
            "security",
            "RATE_LIMIT_TRIGGERED",
            f"Rate limit exceeded on {request.method} {request.url.path} from {get_client_ip(request)}",
            severity="WARNING",
            http_method=request.method.upper(),
            endpoint=request.url.path,
            source_ip=get_client_ip(request),
            status_code=429,
            details={"limit": str(getattr(exc, "detail", "rate limit exceeded"))},
        )
        return JSONResponse({"error": "Rate limit exceeded", "status": 429}, status_code=429)


def _summarize_sql(statement: str) -> tuple[str, str]:
    compact = " ".join(statement.split())
    verb = compact.split(" ", 1)[0].upper() if compact else "SQL"
    return verb, compact[:180]


def attach_sqlalchemy_hooks(engine: Engine, settings: type[Config] | Config, logger: PortalLogger) -> None:
    if getattr(engine, "_portal_hooks_attached", False):
        return
    setattr(engine, "_portal_hooks_attached", True)

    slow_ms = float(getattr(settings, "DB_SLOW_QUERY_THRESHOLD_MS", 100.0))

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: Any, connection_record: Any) -> None:
        logger.log_event(
            "database",
            "DB_CONNECTION_SUCCESS",
            f"Database connection established ({engine.dialect.name})",
            severity="INFO",
            details={"dialect": engine.dialect.name},
        )

    @event.listens_for(engine, "before_cursor_execute")
    def _before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        conn.info.setdefault("portal_query_starts", []).append(time.perf_counter())

    @event.listens_for(engine, "after_cursor_execute")
    def _after_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        starts = conn.info.get("portal_query_starts")
        if not starts:
            return
        duration_ms = round((time.perf_counter() - starts.pop()) * 1000.0, 2)
        verb, preview = _summarize_sql(statement)
        if duration_ms >= slow_ms:
            logger.log_event(
                "database",
                "DB_SLOW_QUERY",
                f"Slow database query ({duration_ms} ms): {verb}",
                severity="WARNING",
                details={"operation": verb, "duration_ms": duration_ms, "statement": preview},
            )
        else:
            logger.log_event(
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
            logger.log_event(
                "database",
                "DB_CONNECTION_FAILURE",
                f"Database connection/authentication failure: {type(exc).__name__}",
                severity="CRITICAL",
                details={"error_type": type(exc).__name__, "dialect": engine.dialect.name},
            )
        else:
            logger.log_event(
                "database",
                "DB_QUERY_ERROR",
                f"Database query error during {verb}: {type(exc).__name__}",
                severity="ERROR",
                details={"operation": verb, "error_type": type(exc).__name__, "statement": preview},
            )
