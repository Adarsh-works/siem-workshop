"""Shared synthetic log generator engine, CLI builder, and JSONL writer."""

from __future__ import annotations

import argparse
import json
import os
import random
import signal
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

NORMAL_INTERNAL_IPS = ["10.20.10.15", "10.20.10.24", "10.20.20.42", "172.16.8.18", "192.168.10.50"]
# RFC 5737 documentation/TEST-NET addresses for controlled suspicious traffic simulation
SUSPICIOUS_TEST_IPS = ["192.0.2.44", "192.0.2.89", "198.51.100.23", "198.51.100.77", "203.0.113.15"]

NORMAL_USERS = ["j.miller", "p.nair", "a.rivera", "k.chen", "ops_staff"]
SUSPICIOUS_USERS = ["unknown_user", "admin", "svc_test", "guest_probe"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def build_cli_parser(description: str, default_rate: float = 10.0) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--count", type=int, default=None, help="Total number of synthetic events to emit")
    parser.add_argument("--rate", type=float, default=default_rate, help=f"Events per second (default: {default_rate})")
    parser.add_argument("--duration", type=float, default=None, help="Duration in seconds (default: 30 if --count omitted)")
    parser.add_argument("--ips", "--ip", dest="ips", default="", help="Comma-separated source IP(s)")
    parser.add_argument("--users", "--user", dest="users", default="", help="Comma-separated username(s)")
    parser.add_argument("--severity", choices=["INFO", "WARNING", "ERROR", "CRITICAL"], default=None, help="Override severity")
    parser.add_argument("--profile", choices=["normal", "suspicious", "mixed"], default="mixed", help="Activity profile")
    parser.add_argument("--suspicious-ratio", type=float, default=0.25, help="Suspicious ratio when --profile=mixed")
    parser.add_argument("--output-dir", default="logs/synthetic", help="Output directory (default: logs/synthetic)")
    parser.add_argument("--quiet", action="store_true", help="Suppress console summary output")
    return parser


def run_generator_cli(
    *,
    description: str,
    output_filename: str,
    event_builder: Callable[[bool, list[str] | None, list[str] | None], dict[str, Any]],
    default_rate: float = 10.0,
    argv: list[str] | None = None,
) -> int:
    args = build_cli_parser(description, default_rate=default_rate).parse_args(argv)
    duration = args.duration if (args.duration is not None or args.count is not None) else 30.0
    source_ips = [x.strip() for x in args.ips.split(",") if x.strip()] or None
    usernames = [x.strip() for x in args.users.split(",") if x.strip()] or None

    stop_event = threading.Event()

    def _on_signal(signum, frame):
        stop_event.set()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGINT, _on_signal)
        signal.signal(signal.SIGTERM, _on_signal)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_file = out_dir / output_filename

    if not args.quiet:
        target_desc = f"count={args.count}" if args.count is not None else f"duration={duration}s"
        print(f"[synthetic-generator] {output_filename} profile={args.profile} rate={args.rate}/s {target_desc}")

    emitted = emit_synthetic_events(
        target_file=target_file,
        event_builder=event_builder,
        rate=args.rate,
        duration=duration,
        count=args.count,
        profile=args.profile,
        suspicious_ratio=args.suspicious_ratio,
        source_ips=source_ips,
        usernames=usernames,
        severity_override=args.severity,
        stop_event=stop_event,
    )

    if not args.quiet:
        print(f"[synthetic-generator] Wrote {emitted} synthetic JSONL events to {target_file}")
    return 0


def emit_synthetic_events(
    *,
    target_file: Path,
    event_builder: Callable[[bool, list[str] | None, list[str] | None], dict[str, Any]],
    rate: float = 10.0,
    duration: float | None = 10.0,
    count: int | None = None,
    profile: str = "mixed",
    suspicious_ratio: float = 0.25,
    source_ips: list[str] | None = None,
    usernames: list[str] | None = None,
    severity_override: str | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    safe_rate = max(0.1, float(rate))
    interval = 1.0 / safe_rate
    target_count = max(1, int(count)) if count is not None else max(1, int(round(safe_rate * max(1.0, float(duration or 10.0)))))
    end_time = time.monotonic() + float(duration) if (duration is not None and count is None) else None

    hostname = os.getenv("APP_HOST", socket.gethostname())
    app_name = os.getenv("APP_NAME", "company-management-portal")
    run_id = uuid.uuid4().hex[:10]

    emitted = 0
    next_tick = time.monotonic()

    target_file.parent.mkdir(parents=True, exist_ok=True)
    with open(target_file, "a", encoding="utf-8") as fh:
        while emitted < target_count:
            if stop_event is not None and stop_event.is_set():
                break
            if end_time is not None and time.monotonic() >= end_time and emitted > 0:
                break

            if profile == "normal":
                is_suspicious = False
            elif profile == "suspicious":
                is_suspicious = True
            else:
                is_suspicious = random.random() < max(0.0, min(1.0, suspicious_ratio))

            partial = event_builder(is_suspicious, source_ips, usernames)
            event = {
                "timestamp": utc_now_iso(),
                "hostname": hostname,
                "application": app_name,
                "event_category": partial.get("event_category", "application"),
                "event_type": partial.get("event_type", "SYNTHETIC_EVENT"),
                "severity": severity_override or partial.get("severity", "INFO"),
                "username": partial.get("username"),
                "source_ip": partial.get("source_ip"),
                "http_method": partial.get("http_method"),
                "endpoint": partial.get("endpoint"),
                "status_code": partial.get("status_code"),
                "message": partial.get("message", "Synthetic test event"),
                "request_id": f"syn-{uuid.uuid4().hex[:12]}",
                "synthetic": True,
                "log_origin": "synthetic_generator",
                "generator_run_id": run_id,
            }
            if partial.get("details"):
                event["details"] = partial["details"]

            fh.write(json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n")
            emitted += 1

            if emitted >= target_count:
                break

            next_tick += interval
            sleep_for = next_tick - time.monotonic()
            if sleep_for > 0:
                if stop_event is not None:
                    if stop_event.wait(timeout=sleep_for):
                        break
                else:
                    time.sleep(sleep_for)
        fh.flush()

    return emitted
