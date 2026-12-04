"""Application configuration for Company Management Portal (FastAPI + React)."""

from __future__ import annotations

import os
import socket
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _default_database_uri() -> str:
    env_uri = os.getenv("DATABASE_URL", "").strip()
    if env_uri:
        return env_uri
    instance_dir = BASE_DIR / "instance"
    instance_dir.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{instance_dir / 'company_portal.db'}"


class Config:
    """Base configuration loaded from environment variables."""

    APP_NAME: str = os.getenv("APP_NAME", "company-management-portal")
    ENVIRONMENT: str = os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development"))
    APP_HOST: str = os.getenv("APP_HOST", socket.gethostname())
    TESTING: bool = False

    SECRET_KEY: str = os.getenv(
        "SECRET_KEY",
        "dev-only-insecure-key-change-in-env-before-deployment",
    )

    CORS_ORIGINS: list[str] = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173"
        ).split(",")
        if o.strip()
    ]

    # Database
    SQLALCHEMY_DATABASE_URI: str = _default_database_uri()
    DB_SLOW_QUERY_THRESHOLD_MS: float = float(
        os.getenv("DB_SLOW_QUERY_THRESHOLD_MS", "100")
    )

    # Sessions & Auth Security
    SESSION_COOKIE_HTTPONLY: bool = _parse_bool(
        os.getenv("SESSION_COOKIE_HTTPONLY"), True
    )
    SESSION_COOKIE_SECURE: bool = _parse_bool(
        os.getenv("SESSION_COOKIE_SECURE"), False
    )
    SESSION_COOKIE_SAMESITE: str = os.getenv("SESSION_COOKIE_SAMESITE", "lax").lower()
    PERMANENT_SESSION_LIFETIME_MINUTES: int = int(
        os.getenv("PERMANENT_SESSION_LIFETIME_MINUTES", "60")
    )
    MAX_FAILED_LOGINS: int = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    LOCKOUT_DURATION_MINUTES: int = int(os.getenv("LOCKOUT_DURATION_MINUTES", "15"))

    # CSRF Protection
    CSRF_ENABLED: bool = True

    # Rate Limiting
    RATELIMIT_ENABLED: bool = _parse_bool(os.getenv("RATELIMIT_ENABLED"), True)
    RATELIMIT_DEFAULT: str = os.getenv("RATELIMIT_DEFAULT", "200 per minute")
    RATELIMIT_STORAGE_URI: str = os.getenv("RATELIMIT_STORAGE_URI", "memory://")

    # File Uploads
    UPLOAD_FOLDER: str = os.getenv("UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
    MAX_CONTENT_LENGTH: int = int(os.getenv("MAX_CONTENT_LENGTH_MB", "10")) * 1024 * 1024
    ALLOWED_EXTENSIONS: set[str] = {
        ext.strip().lower()
        for ext in os.getenv(
            "ALLOWED_EXTENSIONS",
            "txt,log,csv,json,pdf,png,jpg,jpeg,docx,xlsx,yaml,yml,xml",
        ).split(",")
        if ext.strip()
    }

    # Structured Logging
    LOG_DIR: str = os.getenv("LOG_DIR", str(BASE_DIR / "logs"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()
    LOG_MAX_BYTES: int = int(os.getenv("LOG_MAX_BYTES", str(10 * 1024 * 1024)))
    LOG_BACKUP_COUNT: int = int(os.getenv("LOG_BACKUP_COUNT", "5"))

    # Proxy configuration
    PROXY_FIX_ENABLED: bool = _parse_bool(os.getenv("PROXY_FIX_ENABLED"), False)


class TestingConfig(Config):
    """Test suite configuration."""

    TESTING: bool = True
    ENVIRONMENT: str = "testing"
    CSRF_ENABLED: bool = False
    RATELIMIT_ENABLED: bool = False
    SESSION_COOKIE_SECURE: bool = False
