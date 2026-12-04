"""Centralized 6-stream JSON Lines (JSONL) logging with contextvars & secret redaction."""

from __future__ import annotations

import contextvars
import json
import logging
import re
import socket
import sys
import uuid
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from fastapi import Request

CATEGORY_FILES: dict[str, str] = {
    "application": "application.jsonl",
    "authentication": "authentication.jsonl",
    "database": "database.jsonl",
    "file_operations": "file_operations.jsonl",
    "api": "api.jsonl",
    "security": "security.jsonl",
}

SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "session",
    "authorization",
    "api_key",
    "apikey",
    "dsn",
    "credential",
    "private_key",
    "csrf",
)

_DSN_CRED_RE = re.compile(r"([a-zA-Z0-9_+.-]+://[^:\s/]+:)([^@\s/]+)(@)")
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_BASIC_AUTH_RE = re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|secret|token|api_key|session_id)\s*[=:]\s*)([^\s,;\"']+)",
    re.IGNORECASE,
)

_request_ctx_var: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "portal_request_ctx", default=None
)
_active_portal_logger: "PortalLogger | None" = None


def set_request_log_context(
    *,
    request_id: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    http_method: str | None = None,
    endpoint: str | None = None,
) -> contextvars.Token:
    ctx = {
        "request_id": request_id,
        "username": username,
        "source_ip": source_ip,
        "http_method": http_method,
        "endpoint": endpoint,
    }
    return _request_ctx_var.set(ctx)


def update_request_log_username(username: str | None) -> None:
    """Mutate active request context in-place so worker threadpools and middleware share it."""
    current = _request_ctx_var.get()
    if current is not None:
        current["username"] = username


def reset_request_log_context(token: contextvars.Token) -> None:
    _request_ctx_var.reset(token)


def utc_timestamp_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sanitize_text(text: str) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ")
    cleaned = _DSN_CRED_RE.sub(r"\1***REDACTED***\3", cleaned)
    cleaned = _BEARER_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _BASIC_AUTH_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1***REDACTED***", cleaned)
    return cleaned


def redact_secrets(value: Any, _depth: int = 0) -> Any:
    if _depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lowered = key_str.lower()
            if any(frag in lowered for frag in SENSITIVE_KEY_FRAGMENTS):
                sanitized[key_str] = "***REDACTED***"
            else:
                sanitized[key_str] = redact_secrets(v, _depth + 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [redact_secrets(item, _depth + 1) for item in value[:50]]
    if isinstance(value, str):
        return sanitize_text(value)
    return value


def get_client_ip(request: Request | None = None) -> str:
    if request is not None:
        forwarded_for = request.headers.get("x-forwarded-for", "").strip()
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()[:64]
        if request.client and request.client.host:
            return str(request.client.host)[:64]
        return "127.0.0.1"
    ctx = _request_ctx_var.get()
    if ctx and ctx.get("source_ip"):
        return str(ctx["source_ip"])[:64]
    return "127.0.0.1"


class JsonLinesFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "portal_payload", None)
        if isinstance(payload, dict):
            return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        fallback = {
            "timestamp": utc_timestamp_iso(),
            "hostname": socket.gethostname(),
            "application": "company-management-portal",
            "event_category": "application",
            "event_type": "INTERNAL_LOG",
            "severity": record.levelname,
            "username": None,
            "source_ip": None,
            "http_method": None,
            "endpoint": None,
            "status_code": None,
            "message": sanitize_text(record.getMessage()),
            "request_id": uuid.uuid4().hex[:16],
        }
        return json.dumps(fallback, ensure_ascii=False, separators=(",", ":"), default=str)


class SafeRotatingFileHandler(RotatingFileHandler):
    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except Exception as exc:  # pragma: no cover
            print(
                f"[PORTAL LOGGER WARNING] Failed writing to {self.baseFilename}: {exc}",
                file=sys.stderr,
            )

    def handleError(self, record: logging.LogRecord) -> None:
        pass


class PortalLogger:
    """Centralized structured JSONL logger managing the 6 log categories."""

    def __init__(
        self,
        log_dir: str | Path = "logs",
        app_name: str = "company-management-portal",
        environment: str = "development",
        hostname: str | None = None,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ) -> None:
        self.log_dir = Path(log_dir)
        self.app_name = app_name
        self.environment = environment
        self.hostname = hostname or socket.gethostname()
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._category_loggers: dict[str, logging.Logger] = {}
        self._init_handlers()

    def _init_handlers(self) -> None:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            print(
                f"[PORTAL LOGGER WARNING] Could not create log_dir {self.log_dir}: {exc}",
                file=sys.stderr,
            )
            return

        formatter = JsonLinesFormatter()
        instance_tag = f"{id(self)}"
        for category, filename in CATEGORY_FILES.items():
            logger_name = f"portal.{instance_tag}.{category}"
            cat_logger = logging.getLogger(logger_name)
            cat_logger.setLevel(logging.INFO)
            cat_logger.propagate = False
            for existing in list(cat_logger.handlers):
                cat_logger.removeHandler(existing)
                try:
                    existing.close()
                except Exception:
                    pass

            try:
                handler = SafeRotatingFileHandler(
                    self.log_dir / filename,
                    maxBytes=self.max_bytes,
                    backupCount=self.backup_count,
                    encoding="utf-8",
                )
                handler.setFormatter(formatter)
                cat_logger.addHandler(handler)
            except Exception as exc:
                print(
                    f"[PORTAL LOGGER WARNING] Could not open {filename}: {exc}",
                    file=sys.stderr,
                )
            self._category_loggers[category] = cat_logger

    def close(self) -> None:
        for cat_logger in self._category_loggers.values():
            for handler in list(cat_logger.handlers):
                try:
                    handler.flush()
                    handler.close()
                except Exception:
                    pass
                cat_logger.removeHandler(handler)

    def _resolve_context(self) -> dict[str, Any]:
        ctx = _request_ctx_var.get()
        if not ctx:
            return {
                "username": None,
                "source_ip": None,
                "http_method": None,
                "endpoint": None,
                "request_id": uuid.uuid4().hex[:16],
            }
        return {
            "username": ctx.get("username"),
            "source_ip": ctx.get("source_ip"),
            "http_method": ctx.get("http_method"),
            "endpoint": ctx.get("endpoint"),
            "request_id": ctx.get("request_id") or uuid.uuid4().hex[:16],
        }

    def log_event(
        self,
        event_category: str,
        event_type: str,
        message: str,
        *,
        severity: str = "INFO",
        username: str | None = None,
        source_ip: str | None = None,
        http_method: str | None = None,
        endpoint: str | None = None,
        status_code: int | None = None,
        request_id: str | None = None,
        timestamp: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        try:
            target_cat = event_category if event_category in CATEGORY_FILES else "application"
            ctx = self._resolve_context()

            payload: dict[str, Any] = {
                "timestamp": timestamp or utc_timestamp_iso(),
                "hostname": self.hostname,
                "application": self.app_name,
                "environment": self.environment,
                "event_category": target_cat,
                "event_type": str(event_type).upper(),
                "severity": str(severity).upper(),
                "username": username if username is not None else ctx["username"],
                "source_ip": source_ip if source_ip is not None else ctx["source_ip"],
                "http_method": http_method if http_method is not None else ctx["http_method"],
                "endpoint": endpoint if endpoint is not None else ctx["endpoint"],
                "status_code": status_code,
                "message": sanitize_text(str(message)),
                "request_id": request_id or ctx["request_id"],
            }

            if details:
                payload["details"] = redact_secrets(details)

            cat_logger = self._category_loggers.get(target_cat)
            if cat_logger is not None:
                level = getattr(logging, payload["severity"], logging.INFO)
                if not isinstance(level, int):
                    level = logging.INFO
                cat_logger.log(level, payload["message"], extra={"portal_payload": payload})

            return payload
        except Exception as exc:  # pragma: no cover
            print(f"[PORTAL LOGGER WARNING] log_event failed: {exc}", file=sys.stderr)
            return None


def set_default_portal_logger(logger: PortalLogger) -> None:
    global _active_portal_logger
    _active_portal_logger = logger


def get_portal_logger(request: Request | None = None) -> PortalLogger:
    if request is not None and hasattr(request.app, "state"):
        logger = getattr(request.app.state, "portal_logger", None)
        if logger is not None:
            return logger
    if _active_portal_logger is not None:
        return _active_portal_logger
    return PortalLogger()
