#!/usr/bin/env python3
"""Controlled synthetic HTTP request event generator."""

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


def build_web_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        status, ev_type = random.choice([(404, "HTTP_404"), (403, "HTTP_403"), (429, "HTTP_429"), (500, "HTTP_500")])
        endpoint = random.choice(["/.env", "/wp-admin", "/api/v1/users", "/records/999"])
        method = random.choice(["GET", "POST"])
        return {
            "event_category": "web",
            "event_type": ev_type,
            "severity": "ERROR" if status == 500 else "WARNING",
            "username": user,
            "source_ip": ip,
            "http_method": method,
            "endpoint": endpoint,
            "status_code": status,
            "message": f"[SYNTHETIC] {method} {endpoint} -> {status}",
        }
    method = random.choices(["GET", "POST", "PUT", "PATCH"], weights=[65, 20, 10, 5], k=1)[0]
    endpoint = random.choice(["/home", "/employees", "/records", "/files", "/reports", "/api/v1/employees"])
    return {
        "event_category": "web",
        "event_type": f"HTTP_{method}",
        "severity": "INFO",
        "username": user,
        "source_ip": ip,
        "http_method": method,
        "endpoint": endpoint,
        "status_code": 200,
        "message": f"[SYNTHETIC] {method} {endpoint} -> 200",
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic HTTP request events",
        output_filename="synthetic_web.jsonl",
        event_builder=build_web_event,
        default_rate=20.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
