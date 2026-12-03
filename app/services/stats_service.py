"""Real-time statistics and event aggregation from database and JSONL logs."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from app.logging.logger import CATEGORY_FILES
from app.models import ActivityRecord, UploadedFile, User


def read_jsonl_file(filepath: Path, max_lines: int = 20000) -> list[dict[str, Any]]:
    """Safely parse JSONL entries from a single file, keeping newest up to max_lines."""
    if not filepath.exists() or not filepath.is_file():
        return []
    events: list[dict[str, Any]] = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        if len(lines) > max_lines:
            lines = lines[-max_lines:]
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, dict):
                    events.append(parsed)
            except json.JSONDecodeError:
                continue
    except OSError:
        return []
    return events


def count_jsonl_lines(filepath: Path) -> int:
    """Fast line count for a JSONL file."""
    if not filepath.exists() or not filepath.is_file():
        return 0
    try:
        with open(filepath, "rb") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def get_dashboard_stats(log_dir: str | Path) -> dict[str, Any]:
    """Compute real database metrics and structured JSONL log statistics."""
    log_path = Path(log_dir)

    # Real database metrics
    total_users = User.query.count()
    active_users = User.query.filter_by(_is_active=True).count()
    total_records = ActivityRecord.query.count()
    total_files = UploadedFile.query.count()

    category_counts: dict[str, int] = {}
    severity_counter: Counter[str] = Counter()
    event_type_counter: Counter[str] = Counter()

    auth_events = read_jsonl_file(log_path / CATEGORY_FILES["authentication"])
    security_events = read_jsonl_file(log_path / CATEGORY_FILES["security"])
    app_events = read_jsonl_file(log_path / CATEGORY_FILES["application"])
    web_events = read_jsonl_file(log_path / CATEGORY_FILES["web"])
    db_events = read_jsonl_file(log_path / CATEGORY_FILES["database"])
    file_events = read_jsonl_file(log_path / CATEGORY_FILES["file_operations"])

    buckets = {
        "application": app_events,
        "authentication": auth_events,
        "security": security_events,
        "database": db_events,
        "web": web_events,
        "file_operations": file_events,
    }

    timeline_counter: Counter[str] = Counter()
    for cat, items in buckets.items():
        # Use exact line count when capped, else parsed count
        total_lines = count_jsonl_lines(log_path / CATEGORY_FILES[cat])
        category_counts[cat] = max(total_lines, len(items))
        for ev in items:
            sev = str(ev.get("severity", "INFO")).upper()
            severity_counter[sev] += 1
            etype = str(ev.get("event_type", "UNKNOWN")).upper()
            event_type_counter[etype] += 1
            ts = str(ev.get("timestamp", ""))
            if len(ts) >= 16:
                timeline_counter[ts[:16]] += 1

    successful_logins = sum(1 for e in auth_events if e.get("event_type") == "LOGIN_SUCCESS")
    failed_logins = sum(1 for e in auth_events if e.get("event_type") == "LOGIN_FAILED")
    account_lockouts = sum(1 for e in auth_events if e.get("event_type") == "ACCOUNT_LOCKED")
    http_errors = sum(
        1
        for e in web_events
        if (isinstance(e.get("status_code"), int) and e["status_code"] >= 400)
        or e.get("event_type") in {"HTTP_403", "HTTP_404", "HTTP_429", "HTTP_500"}
    )
    db_operations = category_counts["database"]
    total_app_events = sum(category_counts.values())

    # Recent security events: security.jsonl + failed auth + lockouts + HTTP 403/500 + DB failures
    combined_security: list[dict[str, Any]] = []
    combined_security.extend(security_events[-100:])
    combined_security.extend(
        [e for e in auth_events[-100:] if e.get("event_type") in {"LOGIN_FAILED", "ACCOUNT_LOCKED"}]
    )
    combined_security.extend(
        [e for e in db_events[-100:] if e.get("event_type") in {"DB_CONNECTION_FAILURE", "DB_QUERY_ERROR", "DB_SLOW_QUERY"}]
    )
    combined_security.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)

    # Recent user activities: app + auth + file_operations
    combined_activities: list[dict[str, Any]] = []
    combined_activities.extend(app_events[-100:])
    combined_activities.extend(auth_events[-100:])
    combined_activities.extend(file_events[-100:])
    combined_activities.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)

    sorted_timeline = sorted(timeline_counter.items())[-15:]

    return {
        "kpis": {
            "total_users": total_users,
            "active_users": active_users,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "account_lockouts": account_lockouts,
            "total_events": total_app_events,
            "http_errors": http_errors,
            "db_operations": db_operations,
            "security_alerts": category_counts["security"],
            "total_records": total_records,
            "total_files": total_files,
        },
        "category_counts": category_counts,
        "severity_counts": {
            "INFO": severity_counter.get("INFO", 0),
            "WARNING": severity_counter.get("WARNING", 0),
            "ERROR": severity_counter.get("ERROR", 0),
            "CRITICAL": severity_counter.get("CRITICAL", 0),
        },
        "top_event_types": event_type_counter.most_common(8),
        "timeline": {
            "labels": [label.replace("T", " ") for label, _ in sorted_timeline],
            "values": [val for _, val in sorted_timeline],
        },
        "recent_security_events": combined_security[:12],
        "recent_user_activities": combined_activities[:12],
    }


def get_security_monitoring_events(
    log_dir: str | Path,
    category_filter: str = "",
    severity_filter: str = "",
    event_type_filter: str = "",
    search_q: str = "",
    page: int = 1,
    per_page: int = 25,
) -> dict[str, Any]:
    """Gather, filter, and paginate real security-relevant events from JSONL logs."""
    log_path = Path(log_dir)

    security_events = read_jsonl_file(log_path / CATEGORY_FILES["security"])
    auth_events = read_jsonl_file(log_path / CATEGORY_FILES["authentication"])
    web_events = read_jsonl_file(log_path / CATEGORY_FILES["web"])
    app_events = read_jsonl_file(log_path / CATEGORY_FILES["application"])
    db_events = read_jsonl_file(log_path / CATEGORY_FILES["database"])

    collected: list[dict[str, Any]] = []
    collected.extend(security_events)
    collected.extend(
        [
            e
            for e in auth_events
            if e.get("event_type") in {"LOGIN_FAILED", "LOGIN_SUCCESS", "ACCOUNT_LOCKED", "USER_REGISTERED"}
        ]
    )
    collected.extend(
        [
            e
            for e in web_events
            if (isinstance(e.get("status_code"), int) and e["status_code"] >= 400)
            or e.get("event_type") in {"HTTP_403", "HTTP_404", "HTTP_429", "HTTP_500"}
        ]
    )
    collected.extend(
        [
            e
            for e in app_events
            if str(e.get("severity", "")).upper() in {"ERROR", "CRITICAL"}
            or e.get("event_type") == "APPLICATION_ERROR"
        ]
    )
    collected.extend(
        [
            e
            for e in db_events
            if e.get("event_type") in {"DB_CONNECTION_FAILURE", "DB_QUERY_ERROR", "DB_SLOW_QUERY"}
        ]
    )

    # Summary counters before filters
    summary = {
        "failed_auth": sum(1 for e in collected if e.get("event_type") == "LOGIN_FAILED"),
        "successful_auth": sum(1 for e in collected if e.get("event_type") == "LOGIN_SUCCESS"),
        "access_denied": sum(1 for e in collected if e.get("event_type") == "ACCESS_DENIED"),
        "suspicious": sum(1 for e in collected if e.get("event_type") == "SUSPICIOUS_ACTIVITY"),
        "app_errors": sum(
            1
            for e in collected
            if e.get("event_type") in {"HTTP_500", "APPLICATION_ERROR"}
        ),
        "db_failures": sum(
            1
            for e in collected
            if e.get("event_type") in {"DB_CONNECTION_FAILURE", "DB_QUERY_ERROR"}
        ),
        "rate_limits": sum(1 for e in collected if e.get("event_type") == "RATE_LIMIT_TRIGGERED"),
    }

    filtered = collected
    if category_filter:
        filtered = [e for e in filtered if str(e.get("source", "")).lower() == category_filter.lower()]
    if severity_filter:
        filtered = [e for e in filtered if str(e.get("severity", "")).upper() == severity_filter.upper()]
    if event_type_filter:
        filtered = [e for e in filtered if str(e.get("event_type", "")).upper() == event_type_filter.upper()]
    if search_q:
        q = search_q.lower()
        filtered = [
            e
            for e in filtered
            if q in str(e.get("message", "")).lower()
            or q in str(e.get("username", "")).lower()
            or q in str(e.get("source_ip", "")).lower()
            or q in str(e.get("endpoint", "")).lower()
            or q in str(e.get("event_type", "")).lower()
        ]

    filtered.sort(key=lambda x: str(x.get("timestamp", "")), reverse=True)
    total = len(filtered)
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = max(1, min(page, total_pages))
    start = (page - 1) * per_page
    items = filtered[start : start + per_page]

    available_event_types = sorted({str(e.get("event_type", "")).upper() for e in collected if e.get("event_type")})

    return {
        "summary": summary,
        "items": items,
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": total_pages,
        "available_event_types": available_event_types,
    }
