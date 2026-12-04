#!/usr/bin/env python3
"""Controlled synthetic security event generator."""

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


def build_security_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type, sev, status, msg = random.choice([
            ("SUSPICIOUS_ACTIVITY", "WARNING", 400, "[SYNTHETIC] SQL injection signature probe in query parameter"),
            ("RATE_LIMIT_TRIGGERED", "WARNING", 429, "[SYNTHETIC] Request rate limit threshold triggered on /login"),
            ("ACCESS_DENIED", "WARNING", 403, "[SYNTHETIC] Unauthorized admin endpoint access rejected"),
            ("ACCOUNT_LOCKED", "CRITICAL", 423, f"[SYNTHETIC] Account lockout threshold reached for '{user}'"),
        ])
    else:
        ev_type, sev, status, msg = (
            "INVALID_INPUT",
            "WARNING",
            400,
            "[SYNTHETIC] Validation rejected malformed form input",
        )
    return {
        "event_category": "security",
        "event_type": ev_type,
        "severity": sev,
        "username": user,
        "source_ip": ip,
        "http_method": random.choice(["GET", "POST"]),
        "endpoint": random.choice(["/login", "/users", "/records", "/api/v1/users"]),
        "status_code": status,
        "message": msg,
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic security events",
        output_filename="synthetic_security.jsonl",
        event_builder=build_security_event,
        default_rate=5.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
