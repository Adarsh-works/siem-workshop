"""Centralized structured JSON Lines (JSONL) logger with contextvars & secret redaction."""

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

from app.services.hec_service import SplunkHECForwarder

CATEGORY_FILES: dict[str, str] = {
    "application": "application.jsonl",
    "authentication": "authentication.jsonl",
    "security": "security.jsonl",
    "database": "database.jsonl",
    "web": "web.jsonl",
    "file_operations": "file_operations.jsonl",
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
_KV_SECRET_RE = re.compile(
    r"((?:password|passwd|secret|token|api_key|session_id)\s*[=:]\s*)([^\s,;\"']+)",
    re.IGNORECASE,
)

# Async-safe per-request context populated by FastAPI middleware & auth dependencies
_request_ctx_var: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "siem_request_ctx", default=None
)
_active_siem_logger: "SiemLogger | None" = None


def set_request_log_context(
    *,
    request_id: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    http_method: str | None = None,
    endpoint: str | None = None,
) -> contextvars.Token:
    """Set request metadata in the current async/thread context."""
    ctx = {
        "request_id": request_id,
        "username": username,
        "source_ip": source_ip,
        "http_method": http_method,
        "endpoint": endpoint,
    }
    return _request_ctx_var.set(ctx)


def update_request_log_username(username: str | None) -> None:
    """Update username in the active request context dict in-place across threadpools."""
    current = _request_ctx_var.get()
    if current is not None:
        current["username"] = username


def reset_request_log_context(token: contextvars.Token) -> None:
    """Restore previous contextvar state after request completes."""
    _request_ctx_var.reset(token)


def utc_timestamp_iso() -> str:
    """Return strict UTC ISO-8601 timestamp ending in Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def sanitize_text(text: str) -> str:
    """Redact credentials/tokens and strip line breaks to keep JSONL single-line."""
    cleaned = text.replace("\r", " ").replace("\n", " ")
    cleaned = _DSN_CRED_RE.sub(r"\1***REDACTED***\3", cleaned)
    cleaned = _BEARER_RE.sub(r"\1***REDACTED***", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1***REDACTED***", cleaned)
    return cleaned


def redact_secrets(value: Any, _depth: int = 0) -> Any:
    """Recursively redact sensitive keys and credential patterns."""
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
    """Resolve client IP safely from FastAPI request or active context."""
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
    """Formats structured log payload as a single-line JSON string."""

    def format(self, record: logging.LogRecord) -> str:
        payload = getattr(record, "siem_payload", None)
        if isinstance(payload, dict):
            return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
        fallback = {
            "timestamp": utc_timestamp_iso(),
            "application": "siem-lab-portal",
            "environment": "unknown",
            "event_type": "INTERNAL_LOG",
            "severity": record.levelname,
            "source": "application",
            "message": sanitize_text(record.getMessage()),
            "request_id": uuid.uuid4().hex[:16],
        }
        return json.dumps(fallback, ensure_ascii=False, separators=(",", ":"), default=str)


class SafeRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler that swallows I/O failures so logging never crashes the app."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except Exception as exc:  # pragma: no cover - defensive fault tolerance
            print(
                f"[SIEM LOGGER WARNING] Failed writing to {self.baseFilename}: {exc}",
                file=sys.stderr,
            )

    def handleError(self, record: logging.LogRecord) -> None:
        pass


class SiemLogger:
    """Centralized structured JSONL logger managing category-specific log files."""

    def __init__(
        self,
        log_dir: str | Path = "logs",
        app_name: str = "siem-lab-portal",
        environment: str = "development",
        host: str | None = None,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
        hec_forwarder: SplunkHECForwarder | None = None,
    ) -> None:
        self.log_dir = Path(log_dir)
        self.app_name = app_name
        self.environment = environment
        self.host = host or socket.gethostname()
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.hec_forwarder = hec_forwarder
        self._category_loggers: dict[str, logging.Logger] = {}
        self._init_handlers()

    def _init_handlers(self) -> None:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            print(f"[SIEM LOGGER WARNING] Could not create log_dir {self.log_dir}: {exc}", file=sys.stderr)
            return

        formatter = JsonLinesFormatter()
        instance_tag = f"{id(self)}"
        for category, filename in CATEGORY_FILES.items():
            logger_name = f"siem.{instance_tag}.{category}"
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
                    f"[SIEM LOGGER WARNING] Could not open {filename}: {exc}",
                    file=sys.stderr,
                )
            self._category_loggers[category] = cat_logger

    def close(self) -> None:
        """Close all open file handlers cleanly."""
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
        category: str,
        event_type: str,
        message: str,
        *,
        severity: str = "INFO",
        source: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        http_method: str | None = None,
        endpoint: str | None = None,
        status_code: int | None = None,
        request_id: str | None = None,
        timestamp: str | None = None,
        details: dict[str, Any] | None = None,
        simulated: bool = False,
    ) -> dict[str, Any] | None:
        """Emit a single structured JSON event to the category JSONL file."""
        try:
            target_category = category if category in CATEGORY_FILES else "application"
            ctx = self._resolve_context()

            payload: dict[str, Any] = {
                "timestamp": timestamp or utc_timestamp_iso(),
                "application": self.app_name,
                "environment": self.environment,
                "host": self.host,
                "event_type": str(event_type).upper(),
                "severity": str(severity).upper(),
                "source": source or target_category,
                "username": username if username is not None else ctx["username"],
                "source_ip": source_ip if source_ip is not None else ctx["source_ip"],
                "http_method": http_method if http_method is not None else ctx["http_method"],
                "endpoint": endpoint if endpoint is not None else ctx["endpoint"],
                "status_code": status_code,
                "message": sanitize_text(str(message)),
                "request_id": request_id or ctx["request_id"],
            }

            if simulated:
                payload["simulated"] = True

            if details:
                payload["details"] = redact_secrets(details)

            cat_logger = self._category_loggers.get(target_category)
            if cat_logger is not None:
                level = getattr(logging, payload["severity"], logging.INFO)
                if not isinstance(level, int):
                    level = logging.INFO
                cat_logger.log(level, payload["message"], extra={"siem_payload": payload})

            if self.hec_forwarder and self.hec_forwarder.enabled:
                self.hec_forwarder.send_event(
                    payload, sourcetype=f"siem_lab:{target_category}"
                )

            return payload
        except Exception as exc:  # pragma: no cover - never crash caller on log failure
            print(f"[SIEM LOGGER WARNING] log_event failed: {exc}", file=sys.stderr)
            return None


def set_default_siem_logger(logger: SiemLogger) -> None:
    """Register the active application SiemLogger fallback."""
    global _active_siem_logger
    _active_siem_logger = logger


def get_siem_logger(request: Request | None = None) -> SiemLogger:
    """Retrieve the active SiemLogger from FastAPI app.state or fallback."""
    if request is not None and hasattr(request.app, "state"):
        logger = getattr(request.app.state, "siem_logger", None)
        if logger is not None:
            return logger
    if _active_siem_logger is not None:
        return _active_siem_logger
    return SiemLogger()
