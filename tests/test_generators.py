"""Unit and integration tests for the Python log generation engine and CLI."""

from __future__ import annotations

import json
import time
from pathlib import Path

import generate_logs
from app.generators.engine import LogGenerationManager, generate_events_sync
from app.logging.logger import CATEGORY_FILES, SiemLogger


def test_sync_generator_all_categories_and_custom_params(tmp_path):
    logger = SiemLogger(log_dir=tmp_path)
    total = 0
    for cat in ("auth", "web", "http_errors", "db", "file", "security", "app"):
        emitted = generate_events_sync(
            logger,
            category=cat,
            rate=500,
            count=5,
            mode="mixed",
            suspicious_ratio=0.5,
            source_ips=["198.51.100.50"],
            usernames=["workshop_user"],
        )
        assert emitted == 5
        total += emitted
    logger.close()
    assert total == 35

    total_lines = 0
    for fname in CATEGORY_FILES.values():
        fpath = tmp_path / fname
        assert fpath.exists()
        lines = [json.loads(line) for line in fpath.read_text(encoding="utf-8").splitlines() if line.strip()]
        total_lines += len(lines)
        for ev in lines:
            assert ev["source_ip"] == "198.51.100.50"
            assert ev["username"] == "workshop_user"
            assert ev.get("simulated") is True

    assert total_lines == 35


def test_generator_manager_background_start_and_stop(tmp_path):
    logger = SiemLogger(log_dir=tmp_path)
    manager = LogGenerationManager(logger)

    started, _ = manager.start(
        category="security",
        rate=50,
        duration=5,
        mode="suspicious",
        actor="secadmin",
    )
    assert started is True
    time.sleep(0.2)
    status = manager.status()
    assert status["category"] == "security"

    stopped = manager.stop(actor="secadmin")
    assert stopped is True
    time.sleep(0.1)
    assert manager.status()["running"] is False
    logger.close()


def test_cli_generate_logs_entrypoint(tmp_path):
    rc = generate_logs.main([
        "--type", "auth",
        "--rate", "200",
        "--count", "10",
        "--mode", "suspicious",
        "--log-dir", str(tmp_path),
        "--quiet",
    ])
    assert rc == 0
    auth_file = Path(tmp_path) / "authentication.jsonl"
    assert auth_file.exists()
    lines = [json.loads(l) for l in auth_file.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == 10
    assert all(ev["event_type"] in {"LOGIN_FAILED", "ACCOUNT_LOCKED"} for ev in lines)
