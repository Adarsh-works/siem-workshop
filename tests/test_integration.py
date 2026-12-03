"""End-to-end integration tests for Dashboard, Security Monitoring, Generator API, OpenAPI, and CSRF."""

from __future__ import annotations

import re
import time

from fastapi.testclient import TestClient

from app import create_app
from app.config import TestingConfig
from app.models import User
from tests.conftest import login_client


def test_health_and_openapi_endpoints(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["database"] == "connected"

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 200


def test_dashboard_and_security_monitoring_reflect_real_events(client, admin_user, normal_user):
    client.post("/login", data={"username": "analyst1", "password": "bad_password"}, follow_redirects=False)
    login_client(client, "analyst1", "AnalystPass#2026")
    assert client.get("/security", follow_redirects=False).status_code == 403
    client.post("/logout", follow_redirects=False)

    login_client(client, "secadmin", "AdminPass#2026")
    dash_html = client.get("/dashboard")
    assert dash_html.status_code == 200
    assert "Admin SOC Dashboard" in dash_html.text

    metrics_resp = client.get("/api/dashboard/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()

    assert metrics["kpis"]["total_users"] == 2
    assert metrics["kpis"]["failed_logins"] >= 1
    assert metrics["kpis"]["successful_logins"] >= 2
    assert metrics["kpis"]["security_alerts"] >= 1
    assert metrics["kpis"]["db_operations"] >= 1

    sec_page = client.get("/security?event_type=ACCESS_DENIED")
    assert sec_page.status_code == 200
    assert "ACCESS_DENIED" in sec_page.text


def test_generator_api_controls_from_admin_session(client, admin_user):
    login_client(client, "secadmin", "AdminPass#2026")

    start_resp = client.post(
        "/api/generator/start",
        json={"category": "web", "mode": "mixed", "rate": 100, "count": 10},
    )
    assert start_resp.status_code == 200
    assert start_resp.json()["started"] is True

    time.sleep(0.25)
    status_resp = client.get("/api/generator/status")
    assert status_resp.status_code == 200

    stop_resp = client.post("/api/generator/stop")
    assert stop_resp.status_code == 200


def test_csrf_protection_enforced_and_valid_token_accepted(tmp_path):
    class CsrfTestConfig(TestingConfig):
        CSRF_ENABLED = True
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
        LOG_DIR = str(tmp_path / "logs")
        UPLOAD_FOLDER = str(tmp_path / "uploads")

    csrf_app = create_app(CsrfTestConfig)
    try:
        with csrf_app.state.session_factory() as db:
            u = User(username="u1", email="u1@lab.local", full_name="U1", role="user", is_active=True)
            u.set_password("Password#123")
            db.add(u)
            db.commit()

        with TestClient(csrf_app) as c:
            # Missing CSRF token is rejected
            bad = c.post("/login", data={"username": "u1", "password": "Password#123"}, follow_redirects=False)
            assert bad.status_code == 400

            # Fetching GET /login establishes session CSRF token
            login_page = c.get("/login")
            match = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page.text)
            assert match is not None
            token = match.group(1)

            good = c.post(
                "/login",
                data={"username": "u1", "password": "Password#123", "csrf_token": token},
                follow_redirects=False,
            )
            assert good.status_code == 303
    finally:
        csrf_app.state.engine.dispose()
        csrf_app.state.siem_logger.close()


def test_rate_limiter_triggers_429_and_security_log(tmp_path):
    class RateLimitConfig(TestingConfig):
        RATELIMIT_ENABLED = True
        RATELIMIT_DEFAULT = "2/minute"
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'rl.db'}"
        LOG_DIR = str(tmp_path / "logs")
        UPLOAD_FOLDER = str(tmp_path / "uploads")

    rl_app = create_app(RateLimitConfig)
    try:
        with TestClient(rl_app) as c:
            assert c.get("/api/health").status_code == 200
            assert c.get("/api/health").status_code == 200
            limited = c.get("/api/health")
            assert limited.status_code == 429

        sec_path = tmp_path / "logs" / "security.jsonl"
        assert sec_path.exists()
        assert "RATE_LIMIT_TRIGGERED" in sec_path.read_text(encoding="utf-8")
    finally:
        rl_app.state.engine.dispose()
        rl_app.state.siem_logger.close()
