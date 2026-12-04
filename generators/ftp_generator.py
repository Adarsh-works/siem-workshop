#!/usr/bin/env python3
"""Controlled synthetic FTP test event generator (clearly tagged synthetic)."""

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


def build_ftp_event(suspicious: bool, ips: list[str] | None, users: list[str] | None) -> dict:
    ip = random.choice(ips or (SUSPICIOUS_TEST_IPS if suspicious else NORMAL_INTERNAL_IPS))
    user = random.choice(users or (SUSPICIOUS_USERS if suspicious else NORMAL_USERS))
    if suspicious:
        ev_type, sev, msg = random.choice([
            ("FTP_LOGIN_FAILED", "WARNING", f"[SYNTHETIC] vsftpd test login failed for '{user}'"),
            ("FTP_ACCESS_DENIED", "WARNING", f"[SYNTHETIC] vsftpd test path access denied for '{user}'"),
        ])
    else:
        ev_type, sev, msg = random.choice([
            ("FTP_LOGIN_SUCCESS", "INFO", f"[SYNTHETIC] vsftpd test login succeeded for '{user}'"),
            ("FTP_FILE_UPLOAD", "INFO", "[SYNTHETIC] vsftpd test STOR monthly_report.csv"),
            ("FTP_FILE_DOWNLOAD", "INFO", "[SYNTHETIC] vsftpd test RETR employee_roster.csv"),
            ("FTP_DISCONNECT", "INFO", f"[SYNTHETIC] vsftpd test session closed for '{user}'"),
        ])
    return {
        "event_category": "ftp_synthetic",
        "event_type": ev_type,
        "severity": sev,
        "username": user,
        "source_ip": ip,
        "http_method": None,
        "endpoint": "ftp://21",
        "status_code": None,
        "message": msg,
    }


def main(argv: list[str] | None = None) -> int:
    return run_generator_cli(
        description="Generate controlled synthetic FTP test events",
        output_filename="synthetic_ftp.jsonl",
        event_builder=build_ftp_event,
        default_rate=10.0,
        argv=argv,
    )


if __name__ == "__main__":
    raise SystemExit(main())
