"""Structured JSONL logging, redaction, fault-tolerance, and SQLAlchemy/Flask hook tests."""

from __future__ import annotations

import json
from pathlib import Path

from sqlalchemy import text

from app.extensions import db
from app.logging.logger import CATEGORY_FILES, SiemLogger, redact_secrets
from tests.conftest import login_client


def test_secret_redaction_strips_credentials():
    payload = {
        "password": "MySecretPassword123",
        "access_token": "tok_live_abc123",
        "nested": {
            "db_url": "postgresql+psycopg2://siem_user:TopSecretPass@10.0.0.5:5432/siem_lab",
            "auth_header": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        },
        "safe_field": "normal_value",
    }
    cleaned = redact_secrets(payload)
    serialized = json.dumps(cleaned)
    assert "MySecretPassword123" not in serialized
    assert "tok_live_abc123" not in serialized
    assert "TopSecretPass" not in serialized
    assert "eyJhbGciOiJIUzI1NiJ9" not in serialized
    assert cleaned["safe_field"] == "normal_value"


def test_logging_failure_never_crashes_application(tmp_path):
    # Create a regular file where a directory is expected so mkdir/open fails
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("blocker", encoding="utf-8")

    resilient_logger = SiemLogger(log_dir=blocker / "nested")
    result = resilient_logger.log_event(
        "application", "TEST_EVENT", "Should fail silently without raising"
    )
    assert result is not None


def test_http_and_database_hooks_emit_valid_jsonl(app, client, admin_user, read_logs):
    login_client(client, "secadmin", "AdminPass#2026")

    # 200 GET & PAGE_ACCESS
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200

    # 404
    not_found = client.get("/does-not-exist-xyz")
    assert not_found.status_code == 404

    # Suspicious query probe
    probe_resp = client.get("/activities?q=' OR 1=1 --")
    assert probe_resp.status_code == 200

    # Real DB query error
    with app.app_context():
        try:
            db.session.execute(text("SELECT * FROM nonexistent_table_abc"))
        except Exception:
            db.session.rollback()

    web_logs = read_logs("web")
    db_logs = read_logs("database")
    sec_logs = read_logs("security")
    app_logs = read_logs("application")

    assert any(e["event_type"] == "HTTP_GET" for e in web_logs)
    assert any(e["event_type"] == "HTTP_POST" for e in web_logs)
    assert any(e["event_type"] == "HTTP_404" and e["status_code"] == 404 for e in web_logs)
    assert any(e["event_type"] == "PAGE_ACCESS" for e in app_logs)
    assert any(e["event_type"] == "SUSPICIOUS_ACTIVITY" for e in sec_logs)
    assert any(e["event_type"] == "DB_CONNECTION_SUCCESS" for e in db_logs)
    assert any(e["event_type"] == "DB_QUERY_EXECUTED" for e in db_logs)
    assert any(e["event_type"] == "DB_QUERY_ERROR" for e in db_logs)

    # Validate single-line JSONL schema & UTC Z timestamp across all created files
    log_dir = Path(app.config["LOG_DIR"])
    required_keys = {
        "timestamp",
        "application",
        "environment",
        "event_type",
        "severity",
        "source",
        "message",
        "request_id",
    }
    for fname in CATEGORY_FILES.values():
        fpath = log_dir / fname
        if not fpath.exists():
            continue
        for raw_line in fpath.read_text(encoding="utf-8").splitlines():
            obj = json.loads(raw_line)
            assert required_keys.issubset(obj.keys())
            assert obj["timestamp"].endswith("Z")
