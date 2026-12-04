"""Tests for 6-stream JSONL logging, redaction, SQLAlchemy hooks, CSRF, SPA serving, and generators."""

from __future__ import annotations

import io
import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import text

from app import create_app
from app.config import TestingConfig
from app.logging_config import CATEGORY_FILES, PortalLogger, redact_secrets
from generators import (
    app_generator,
    auth_generator,
    db_generator,
    ftp_generator,
    security_generator,
    system_generator,
    web_generator,
)
from models.user import User
from tests.conftest import login_client


def test_secret_redaction_and_fault_tolerance(tmp_path):
    cleaned = redact_secrets({
        "password": "SecretValue1",
        "session_cookie": "abc",
        "dsn": "postgresql+psycopg2://portal_user:SuperSecret@db:5432/company_portal",
        "auth": "Bearer tok_12345",
    })
    dumped = json.dumps(cleaned)
    assert "SecretValue1" not in dumped
    assert "SuperSecret" not in dumped
    assert "tok_12345" not in dumped

    blocker = tmp_path / "blocker_file"
    blocker.write_text("x", encoding="utf-8")
    resilient = PortalLogger(log_dir=blocker / "nested")
    assert resilient.log_event("application", "TEST", "Safe fallback") is not None


def test_all_six_log_streams_and_required_fields(app, client, admin_user):
    login_client(client, "portaladmin", "AdminPass#2026")
    assert client.get("/api/v1/overview").status_code == 200
    assert client.get("/api/v1/employees?q=' OR 1=1 --").status_code == 200
    assert client.get("/api/v1/nonexistent").status_code == 404
    assert client.get("/missing-spa-or-page").status_code in (200, 404)

    with app.state.session_factory() as db:
        try:
            db.execute(text("SELECT * FROM missing_table_xyz"))
        except Exception:
            db.rollback()

    assert (
        client.post(
            "/api/v1/files/upload",
            files={"file": ("bad.exe", io.BytesIO(b"hello"), "application/octet-stream")},
        ).status_code
        == 400
    )

    required_fields = {
        "timestamp",
        "hostname",
        "application",
        "event_category",
        "event_type",
        "severity",
        "username",
        "source_ip",
        "http_method",
        "endpoint",
        "status_code",
        "message",
        "request_id",
    }

    log_dir = Path(app.state.settings.LOG_DIR)
    for cat, fname in CATEGORY_FILES.items():
        fpath = log_dir / fname
        assert fpath.exists(), f"Missing log file {fname}"
        lines = [json.loads(line) for line in fpath.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) >= 1
        for obj in lines:
            assert required_fields.issubset(obj.keys())
            assert obj["timestamp"].endswith("Z")
            assert obj["event_category"] == cat


def test_csrf_enforced_and_valid_token_accepted(tmp_path):
    class CsrfCfg(TestingConfig):
        CSRF_ENABLED = True
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
        LOG_DIR = str(tmp_path / "logs")
        UPLOAD_FOLDER = str(tmp_path / "uploads")

    csrf_app = create_app(CsrfCfg)
    try:
        with csrf_app.state.session_factory() as db:
            u = User(username="u1", email="u1@company.local", full_name="U1", role="staff", is_active=True)
            u.set_password("Password1")
            db.add(u)
            db.commit()

        with TestClient(csrf_app) as c:
            assert c.delete("/api/v1/files/1").status_code == 401
            assert c.post("/api/v1/auth/login", json={"username": "u1", "password": "Password1"}).status_code == 400
            me = c.get("/api/v1/auth/me").json()
            csrf_tok = me["csrf_token"]
            ok = c.post(
                "/api/v1/auth/login",
                json={"username": "u1", "password": "Password1"},
                headers={"X-CSRF-Token": csrf_tok},
            )
            assert ok.status_code == 200
            tok = ok.json()["csrf_token"]
            up = c.post(
                "/api/v1/files/upload",
                files={"file": ("note.txt", io.BytesIO(b"hello"), "text/plain")},
                headers={"X-CSRF-Token": tok},
            )
            assert up.status_code == 201
            fid = up.json()["id"]
            assert c.delete(f"/api/v1/files/{fid}").status_code == 400
            assert c.delete(f"/api/v1/files/{fid}", headers={"X-CSRF-Token": tok}).status_code == 200
    finally:
        csrf_app.state.engine.dispose()
        csrf_app.state.portal_logger.close()


def test_all_synthetic_generators_cli_and_tags(tmp_path):
    modules = [
        (auth_generator, "synthetic_auth.jsonl"),
        (web_generator, "synthetic_web.jsonl"),
        (app_generator, "synthetic_app.jsonl"),
        (db_generator, "synthetic_db.jsonl"),
        (ftp_generator, "synthetic_ftp.jsonl"),
        (system_generator, "synthetic_system.jsonl"),
        (security_generator, "synthetic_security.jsonl"),
    ]
    for mod, fname in modules:
        rc = mod.main([
            "--rate", "500",
            "--count", "4",
            "--profile", "mixed",
            "--ips", "198.51.100.42",
            "--users", "test_actor",
            "--output-dir", str(tmp_path),
            "--quiet",
        ])
        assert rc == 0
        fpath = tmp_path / fname
        assert fpath.exists()
        events = [json.loads(line) for line in fpath.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(events) == 4
        for ev in events:
            assert ev["synthetic"] is True
            assert ev["log_origin"] == "synthetic_generator"
            assert ev["source_ip"] == "198.51.100.42"
            assert ev["username"] == "test_actor"


def test_spa_serves_react_index_and_assets(client):
    home = client.get("/home")
    assert home.status_code == 200
    assert '<div id="root">' in home.text

    assets_dir = Path(__file__).resolve().parents[1] / "frontend" / "dist" / "assets"
    js_files = list(assets_dir.glob("*.js"))
    assert js_files, "Expected built JS bundle in frontend/dist/assets"
    asset_res = client.get(f"/assets/{js_files[0].name}")
    assert asset_res.status_code == 200
    assert client.get("/api/v1/does-not-exist").status_code == 404
