#!/usr/bin/env python3
"""Controlled synthetic database test event generator (clearly tagged synthetic)."""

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


def build_db_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type, sev, msg = random.choice([
            ("DB_SLOW_QUERY", "WARNING", "[SYNTHETIC] Slow SELECT query on company_records (285 ms)"),
            ("DB_QUERY_ERROR", "ERROR", "[SYNTHETIC] Constraint violation on employees insert"),
            ("DB_CONNECTION_FAILURE", "CRITICAL", "[SYNTHETIC] PostgreSQL authentication/connection test failure"),
        ])
    else:
        ev_type, sev, msg = random.choice([
            ("DB_QUERY_EXECUTED", "INFO", "[SYNTHETIC] SELECT query executed in 3.4 ms"),
            ("DB_CONNECTION_SUCCESS", "INFO", "[SYNTHETIC] PostgreSQL pool connection acquired"),
        ])
    return {
        "event_category": "database",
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
        description="Generate controlled synthetic database test events",
        output_filename="synthetic_db.jsonl",
        event_builder=build_db_event,
        default_rate=10.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
