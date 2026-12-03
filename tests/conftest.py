"""Pytest fixtures for isolated FastAPI SIEM Lab Portal tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import create_app
from app.config import TestingConfig
from app.logging.logger import CATEGORY_FILES
from app.models import User


@pytest.fixture()
def app(tmp_path):
    log_dir = tmp_path / "logs"
    upload_dir = tmp_path / "uploads"
    db_path = tmp_path / "test_siem.db"

    class LocalTestConfig(TestingConfig):
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_path}"
        LOG_DIR = str(log_dir)
        UPLOAD_FOLDER = str(upload_dir)
        MAX_FAILED_LOGINS = 3
        LOCKOUT_DURATION_MINUTES = 10
        MAX_CONTENT_LENGTH = 1024 * 1024  # 1 MB for tests

    fastapi_app = create_app(LocalTestConfig)
    yield fastapi_app

    fastapi_app.state.engine.dispose()
    fastapi_app.state.siem_logger.close()


@pytest.fixture()
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def admin_user(app):
    with app.state.session_factory() as db:
        user = User(
            username="secadmin",
            email="secadmin@lab.local",
            full_name="Security Admin",
            role="admin",
            is_active=True,
        )
        user.set_password("AdminPass#2026")
        db.add(user)
        db.commit()
        return user.id


@pytest.fixture()
def normal_user(app):
    with app.state.session_factory() as db:
        user = User(
            username="analyst1",
            email="analyst1@lab.local",
            full_name="SOC Analyst One",
            role="user",
            is_active=True,
        )
        user.set_password("AnalystPass#2026")
        db.add(user)
        db.commit()
        return user.id


@pytest.fixture()
def read_logs(app):
    def _read(category: str) -> list[dict]:
        path = Path(app.state.settings.LOG_DIR) / CATEGORY_FILES[category]
        if not path.exists():
            return []
        records = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                records.append(json.loads(line))
        return records

    return _read


def login_client(client: TestClient, username: str, password: str):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=False,
    )
