#!/usr/bin/env python3
"""Controlled synthetic company application CRUD event generator."""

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


def build_app_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type = random.choice(["USER_DELETED", "EMPLOYEE_DELETED", "RECORD_DELETED"])
        sev = "WARNING"
    else:
        ev_type = random.choice(["EMPLOYEE_CREATED", "EMPLOYEE_UPDATED", "RECORD_CREATED", "RECORD_UPDATED", "REPORT_EXPORTED"])
        sev = "INFO"
    return {
        "event_category": "application",
        "event_type": ev_type,
        "severity": sev,
        "username": user,
        "source_ip": ip,
        "http_method": "POST",
        "endpoint": "/records" if "RECORD" in ev_type else "/employees",
        "status_code": 200,
        "message": f"[SYNTHETIC] {ev_type} performed by '{user}'",
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic application CRUD events",
        output_filename="synthetic_app.jsonl",
        event_builder=build_app_event,
        default_rate=10.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
