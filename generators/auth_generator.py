#!/usr/bin/env python3
"""Controlled synthetic authentication event generator."""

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


def build_auth_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type = random.choices(["LOGIN_FAILED", "ACCOUNT_LOCKED"], weights=[80, 20], k=1)[0]
        return {
            "event_category": "authentication",
            "event_type": ev_type,
            "severity": "CRITICAL" if ev_type == "ACCOUNT_LOCKED" else "WARNING",
            "username": user,
            "source_ip": ip,
            "http_method": "POST",
            "endpoint": "/login",
            "status_code": 423 if ev_type == "ACCOUNT_LOCKED" else 401,
            "message": f"[SYNTHETIC] {ev_type.lower().replace('_', ' ')} for '{user}'",
        }
    ev_type = random.choices(["LOGIN_SUCCESS", "LOGOUT", "USER_REGISTERED"], weights=[65, 25, 10], k=1)[0]
    return {
        "event_category": "authentication",
        "event_type": ev_type,
        "severity": "INFO",
        "username": user,
        "source_ip": ip,
        "http_method": "POST",
        "endpoint": "/register" if ev_type == "USER_REGISTERED" else "/login",
        "status_code": 201 if ev_type == "USER_REGISTERED" else 200,
        "message": f"[SYNTHETIC] {ev_type.lower().replace('_', ' ')} for '{user}'",
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic authentication events",
        output_filename="synthetic_auth.jsonl",
        event_builder=build_auth_event,
        default_rate=10.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
