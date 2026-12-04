#!/usr/bin/env python3
"""Controlled synthetic system event generator."""

from __future__ import annotations

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from generators.common import (
    NORMAL_INTERNAL_IPS,
    NORMAL_USERS,
    SUSPICIOUS_TEST_IPS,
    SUSPICIOUS_USERS,
    run_generator_cli,
)


def build_system_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type, sev, msg = random.choice([
            ("DISK_THRESHOLD_WARNING", "WARNING", "[SYNTHETIC] /var/log volume utilization reached 88%"),
            ("SERVICE_RESTART_ALERT", "ERROR", "[SYNTHETIC] Worker process recycled after memory threshold"),
            ("SUDO_FAILURE", "CRITICAL", f"[SYNTHETIC] Unauthorized sudo test event for '{user}'"),
        ])
    else:
        ev_type, sev, msg = random.choice([
            ("SERVICE_HEALTH_OK", "INFO", "[SYNTHETIC] Gunicorn worker heartbeat nominal"),
            ("CRON_JOB_COMPLETED", "INFO", "[SYNTHETIC] Log rotation verification completed"),
        ])
    return {
        "event_category": "system",
        "event_type": ev_type,
        "severity": sev,
        "username": user,
        "source_ip": ip,
        "http_method": None,
        "endpoint": None,
        "status_code": None,
        "message": msg,
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic system events",
        output_filename="synthetic_system.jsonl",
        event_builder=build_system_event,
        default_rate=10.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
