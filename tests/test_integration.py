"""End-to-end integration tests for Dashboard, Security Monitoring, Generator API, and CSRF."""

from __future__ import annotations

import time

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models import User
from tests.conftest import login_client


def test_health_endpoint(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.get_json()["database"] == "connected"


def test_dashboard_and_security_monitoring_reflect_real_events(client, admin_user, normal_user):
    # Generate real failed login + unauthorized access attempt
    client.post("/login", data={"username": "analyst1", "password": "bad_password"})
    login_client(client, "analyst1", "AnalystPass#2026")
    assert client.get("/security").status_code == 403
    client.post("/logout")

    # Sign in as admin and verify dashboard HTML + JSON metrics
    login_client(client, "secadmin", "AdminPass#2026")
    dash_html = client.get("/dashboard")
    assert dash_html.status_code == 200
    assert b"Admin SOC Dashboard" in dash_html.data

    metrics_resp = client.get("/api/dashboard/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.get_json()

    assert metrics["kpis"]["total_users"] == 2
    assert metrics["kpis"]["failed_logins"] >= 1
    assert metrics["kpis"]["successful_logins"] >= 2
    assert metrics["kpis"]["security_alerts"] >= 1
    assert metrics["kpis"]["db_operations"] >= 1

    sec_page = client.get("/security?event_type=ACCESS_DENIED")
    assert sec_page.status_code == 200
    assert b"ACCESS_DENIED" in sec_page.data


def test_generator_api_controls_from_admin_session(client, admin_user):
    login_client(client, "secadmin", "AdminPass#2026")

    start_resp = client.post(
        "/api/generator/start",
        json={"category": "web", "mode": "mixed", "rate": 100, "count": 10},
    )
    assert start_resp.status_code == 200
    assert start_resp.get_json()["started"] is True

    time.sleep(0.25)
    status_resp = client.get("/api/generator/status")
    assert status_resp.status_code == 200

    stop_resp = client.post("/api/generator/stop")
    assert stop_resp.status_code == 200


def test_csrf_protection_enforced_when_enabled(tmp_path):
    class CsrfTestConfig(TestingConfig):
        WTF_CSRF_ENABLED = True
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
        LOG_DIR = str(tmp_path / "logs")
        UPLOAD_FOLDER = str(tmp_path / "uploads")

    csrf_app = create_app(CsrfTestConfig)
    try:
        with csrf_app.app_context():
            u = User(username="u1", email="u1@lab.local", full_name="U1", role="user", is_active=True)
            u.set_password("Password#123")
            db.session.add(u)
            db.session.commit()

        c = csrf_app.test_client()
        resp = c.post("/login", data={"username": "u1", "password": "Password#123"})
        assert resp.status_code == 400
    finally:
        with csrf_app.app_context():
            db.session.remove()
            db.engine.dispose()
        csrf_app.extensions["siem_logger"].close()
