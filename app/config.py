"""Application configuration with PostgreSQL primary and SQLite fallback."""

from __future__ import annotations

import os
import socket
from datetime import timedelta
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
    return f"sqlite:///{instance_dir / 'siem_lab.db'}"


class Config:
    """Base configuration loaded from environment variables."""

    APP_NAME: str = os.getenv("APP_NAME", "siem-lab-portal")
    ENVIRONMENT: str = os.getenv("FLASK_ENV", "development")
    APP_HOST: str = os.getenv("APP_HOST", socket.gethostname())

    SECRET_KEY: str = os.getenv(
        "SECRET_KEY",
        "dev-only-insecure-key-change-in-env-before-deployment",
    )

    # Database
    SQLALCHEMY_DATABASE_URI: str = _default_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS: bool = False
    SQLALCHEMY_ENGINE_OPTIONS: dict = {
        "pool_pre_ping": True,
    }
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
    SESSION_COOKIE_SAMESITE: str = os.getenv("SESSION_COOKIE_SAMESITE", "Lax")
    REMEMBER_COOKIE_HTTPONLY: bool = True
    REMEMBER_COOKIE_SAMESITE: str = "Lax"
    PERMANENT_SESSION_LIFETIME: timedelta = timedelta(
        minutes=int(os.getenv("PERMANENT_SESSION_LIFETIME_MINUTES", "60"))
    )
    MAX_FAILED_LOGINS: int = int(os.getenv("MAX_FAILED_LOGINS", "5"))
    LOCKOUT_DURATION_MINUTES: int = int(os.getenv("LOCKOUT_DURATION_MINUTES", "15"))

    # CSRF & Forms
    WTF_CSRF_ENABLED: bool = True
    WTF_CSRF_TIME_LIMIT: int = 3600

    # Rate Limiting
    RATELIMIT_ENABLED: bool = _parse_bool(os.getenv("RATELIMIT_ENABLED"), True)
    RATELIMIT_DEFAULT: str = os.getenv("RATELIMIT_DEFAULT", "200 per minute")
    RATELIMIT_LOGIN: str = os.getenv("RATELIMIT_LOGIN", "10 per minute")
    RATELIMIT_REGISTER: str = os.getenv("RATELIMIT_REGISTER", "5 per minute")
    RATELIMIT_STORAGE_URI: str = os.getenv("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_HEADERS_ENABLED: bool = True

    # File Uploads
    UPLOAD_FOLDER: str = os.getenv("UPLOAD_FOLDER", str(BASE_DIR / "uploads"))
    MAX_CONTENT_LENGTH: int = int(os.getenv("MAX_CONTENT_LENGTH_MB", "5")) * 1024 * 1024
    ALLOWED_EXTENSIONS: set[str] = {
        ext.strip().lower()
        for ext in os.getenv(
            "ALLOWED_EXTENSIONS",
            "txt,log,csv,json,pdf,png,jpg,jpeg,yaml,yml,xml,conf",
        ).split(",")
        if ext.strip()
    }

    # Structured Logging
    LOG_DIR: str = os.getenv("LOG_DIR", str(BASE_DIR / "logs"))
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()
    LOG_MAX_BYTES: int = int(os.getenv("LOG_MAX_BYTES", str(10 * 1024 * 1024)))
    LOG_BACKUP_COUNT: int = int(os.getenv("LOG_BACKUP_COUNT", "5"))

    # Optional Splunk HTTP Event Collector (HEC)
    SPLUNK_HEC_ENABLED: bool = _parse_bool(os.getenv("SPLUNK_HEC_ENABLED"), False)
    SPLUNK_HEC_URL: str = os.getenv("SPLUNK_HEC_URL", "")
    SPLUNK_HEC_TOKEN: str = os.getenv("SPLUNK_HEC_TOKEN", "")
    SPLUNK_HEC_INDEX: str = os.getenv("SPLUNK_HEC_INDEX", "siem_lab")
    SPLUNK_HEC_VERIFY_SSL: bool = _parse_bool(
        os.getenv("SPLUNK_HEC_VERIFY_SSL"), True
    )
    SPLUNK_HEC_TIMEOUT: float = float(os.getenv("SPLUNK_HEC_TIMEOUT", "2"))

    # Proxy configuration
    PROXY_FIX_ENABLED: bool = _parse_bool(os.getenv("PROXY_FIX_ENABLED"), False)


class TestingConfig(Config):
    """Test suite configuration."""

    TESTING: bool = True
    ENVIRONMENT: str = "testing"
    WTF_CSRF_ENABLED: bool = False
    RATELIMIT_ENABLED: bool = False
    SESSION_COOKIE_SECURE: bool = False
