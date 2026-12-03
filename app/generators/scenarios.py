"""Synthetic normal and suspicious event builders for SIEM workshop testing."""

from __future__ import annotations

import random
import uuid
from typing import Any

DEFAULT_INTERNAL_IPS = [
    "10.10.10.15",
    "10.10.10.24",
    "10.10.20.42",
    "172.16.5.18",
    "192.168.50.101",
    "192.168.50.114",
]

# RFC 5737 documentation/TEST-NET addresses for simulated external/suspicious sources.
DEFAULT_SUSPICIOUS_IPS = [
    "192.0.2.44",
    "192.0.2.89",
    "198.51.100.23",
    "198.51.100.77",
    "203.0.113.15",
    "203.0.113.99",
]

DEFAULT_NORMAL_USERS = [
    "soc_analyst1",
    "soc_analyst2",
    "ir_lead",
    "lab_operator",
    "auditor_kim",
    "admin",
]

DEFAULT_SUSPICIOUS_USERS = [
    "unknown_svc",
    "admin",
    "root_test",
    "backup_probe",
    "guest_user",
]

VALID_CATEGORIES = (
    "all",
    "auth",
    "web",
    "http_errors",
    "db",
    "file",
    "security",
    "app",
)

CATEGORY_ALIASES = {
    "authentication": "auth",
    "database": "db",
    "file_operations": "file",
    "application": "app",
}


def normalize_category(category: str) -> str:
    cat = (category or "all").strip().lower()
    cat = CATEGORY_ALIASES.get(cat, cat)
    return cat if cat in VALID_CATEGORIES else "all"


def build_synthetic_event(
    category: str,
    *,
    suspicious: bool = False,
    source_ips: list[str] | None = None,
    usernames: list[str] | None = None,
    severity_override: str | None = None,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Return kwargs ready to pass to SiemLogger.log_event()."""
    cat = normalize_category(category)
    if cat == "all":
        cat = random.choice(["auth", "web", "http_errors", "db", "file", "security", "app"])

    ip_pool = source_ips or (DEFAULT_SUSPICIOUS_IPS if suspicious else DEFAULT_INTERNAL_IPS)
    user_pool = usernames or (DEFAULT_SUSPICIOUS_USERS if suspicious else DEFAULT_NORMAL_USERS)
    ip = random.choice(ip_pool)
    user = random.choice(user_pool)
    req_id = f"sim-{uuid.uuid4().hex[:12]}"

    if cat == "auth":
        if suspicious:
            ev_type = random.choices(
                ["LOGIN_FAILED", "ACCOUNT_LOCKED"], weights=[80, 20], k=1
            )[0]
            sev = "CRITICAL" if ev_type == "ACCOUNT_LOCKED" else "WARNING"
            status = 423 if ev_type == "ACCOUNT_LOCKED" else 401
            msg = (
                f"Simulated account lockout triggered for '{user}'"
                if ev_type == "ACCOUNT_LOCKED"
                else f"Simulated failed authentication attempt for '{user}'"
            )
        else:
            ev_type = random.choices(
                ["LOGIN_SUCCESS", "LOGOUT", "USER_REGISTERED"], weights=[65, 25, 10], k=1
            )[0]
            sev = "INFO"
            status = 201 if ev_type == "USER_REGISTERED" else 200
            msg = f"Simulated {ev_type.lower().replace('_', ' ')} for '{user}'"
        event = {
            "category": "authentication",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": "POST",
            "endpoint": "/register" if ev_type == "USER_REGISTERED" else "/login",
            "status_code": status,
            "message": msg,
        }

    elif cat == "web":
        if suspicious:
            status, ev_type = random.choice([(404, "HTTP_404"), (403, "HTTP_403"), (500, "HTTP_500")])
            endpoint = random.choice(["/admin/.env", "/wp-login.php", "/api/internal", "/users/1/edit"])
            sev = "ERROR" if status == 500 else "WARNING"
            method = random.choice(["GET", "POST"])
            msg = f"Simulated {method} {endpoint} -> {status}"
        else:
            method = random.choices(["GET", "POST"], weights=[75, 25], k=1)[0]
            ev_type = f"HTTP_{method}"
            endpoint = random.choice(["/dashboard", "/activities", "/files", "/profile", "/api/dashboard/metrics"])
            status = 200
            sev = "INFO"
            msg = f"Simulated {method} {endpoint} -> 200"
        event = {
            "category": "web",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": method,
            "endpoint": endpoint,
            "status_code": status,
            "message": msg,
        }

    elif cat == "http_errors":
        status, ev_type, sev = random.choices(
            [
                (404, "HTTP_404", "WARNING"),
                (403, "HTTP_403", "WARNING"),
                (429, "HTTP_429", "WARNING"),
                (500, "HTTP_500", "ERROR"),
            ],
            weights=[45, 25, 15, 15],
            k=1,
        )[0]
        endpoint = random.choice(["/nonexistent-path", "/users", "/api/generator/start", "/activities/999"])
        event = {
            "category": "web",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": random.choice(["GET", "POST"]),
            "endpoint": endpoint,
            "status_code": status,
            "message": f"Simulated HTTP {status} response on {endpoint}",
        }

    elif cat == "db":
        if suspicious:
            ev_type, sev, msg = random.choice([
                ("DB_SLOW_QUERY", "WARNING", "Simulated slow query on activity_records (248.4 ms)"),
                ("DB_QUERY_ERROR", "ERROR", "Simulated database constraint query error"),
                ("DB_CONNECTION_FAILURE", "CRITICAL", "Simulated database connection pool timeout"),
            ])
        else:
            ev_type = random.choices(["DB_QUERY_EXECUTED", "DB_CONNECTION_SUCCESS"], weights=[85, 15], k=1)[0]
            sev = "INFO"
            msg = (
                "Simulated PostgreSQL connection established"
                if ev_type == "DB_CONNECTION_SUCCESS"
                else "Simulated SELECT query executed in 3.8 ms"
            )
        event = {
            "category": "database",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": None,
            "endpoint": None,
            "status_code": None,
            "message": msg,
            "details": {"duration_ms": round(random.uniform(180, 650), 2) if ev_type == "DB_SLOW_QUERY" else round(random.uniform(1.0, 18.0), 2)},
        }

    elif cat == "file":
        filename = random.choice(["firewall_audit.log", "ioc_list.csv", "evidence_notes.txt", "nginx_sample.json"])
        if suspicious:
            ev_type = "FILE_UPLOAD"
            sev = "WARNING"
            status = 400
            filename = random.choice(["payload.exe", "../../etc/passwd", "reverse_shell.php"])
            msg = f"Simulated rejected file upload attempt: {filename}"
            outcome = "rejected"
        else:
            ev_type = random.choices(["FILE_UPLOAD", "FILE_DOWNLOAD", "FILE_DELETE"], weights=[45, 40, 15], k=1)[0]
            sev = "INFO"
            status = 201 if ev_type == "FILE_UPLOAD" else 200
            msg = f"Simulated {ev_type.lower().replace('_', ' ')}: {filename}"
            outcome = "success"
        event = {
            "category": "file_operations",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": "GET" if ev_type == "FILE_DOWNLOAD" else "POST",
            "endpoint": "/files/upload" if ev_type == "FILE_UPLOAD" else "/files/1/download",
            "status_code": status,
            "message": msg,
            "details": {"filename": filename, "outcome": outcome, "size_bytes": random.randint(512, 65536)},
        }

    elif cat == "security":
        if suspicious:
            ev_type, sev, status, msg = random.choice([
                ("SUSPICIOUS_ACTIVITY", "WARNING", 400, "Simulated SQL injection pattern probe detected in query parameter"),
                ("SUSPICIOUS_ACTIVITY", "CRITICAL", 423, "Simulated repeated authentication failure burst detected"),
                ("RATE_LIMIT_TRIGGERED", "WARNING", 429, "Simulated rate limit threshold exceeded on /login"),
                ("ACCESS_DENIED", "WARNING", 403, "Simulated unauthorized admin route access attempt"),
            ])
        else:
            ev_type, sev, status, msg = random.choice([
                ("INVALID_INPUT", "WARNING", 400, "Simulated form validation error on input field"),
                ("ACCESS_DENIED", "WARNING", 403, "Simulated role-based access check denial"),
            ])
        event = {
            "category": "security",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": random.choice(["GET", "POST"]),
            "endpoint": random.choice(["/login", "/users", "/activities", "/files/upload"]),
            "status_code": status,
            "message": msg,
        }

    else:  # app
        ev_type = random.choice([
            "PAGE_ACCESS",
            "RECORD_CREATED",
            "RECORD_UPDATED",
            "RECORD_DELETED",
            "USER_CREATED",
            "USER_UPDATED",
        ])
        sev = "WARNING" if ev_type in {"RECORD_DELETED"} else "INFO"
        event = {
            "category": "application",
            "event_type": ev_type,
            "severity": sev,
            "username": user,
            "source_ip": ip,
            "http_method": "GET" if ev_type == "PAGE_ACCESS" else "POST",
            "endpoint": "/activities" if "RECORD" in ev_type else "/dashboard",
            "status_code": 200,
            "message": f"Simulated application event {ev_type} by '{user}'",
        }

    if severity_override and severity_override in {"INFO", "WARNING", "ERROR", "CRITICAL"}:
        event["severity"] = severity_override

    event["request_id"] = req_id
    event["simulated"] = True
    if run_id:
        details = dict(event.get("details") or {})
        details["generator_run_id"] = run_id
        event["details"] = details
    return event
