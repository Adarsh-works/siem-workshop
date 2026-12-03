#!/usr/bin/env python3
"""CLI interface for controlled SIEM log generation."""

from __future__ import annotations

import argparse
import signal
import sys
import threading

from app.config import Config
from app.generators.engine import generate_events_sync
from app.generators.scenarios import VALID_CATEGORIES
from app.logging.logger import SiemLogger


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SIEM Lab Portal — Controlled Synthetic JSONL Log Generator",
    )
    parser.add_argument(
        "--type",
        dest="category",
        default="all",
        choices=list(VALID_CATEGORIES) + ["authentication", "database", "file_operations", "application"],
        help="Event category to generate (default: all)",
    )
    parser.add_argument(
        "--rate",
        type=float,
        default=10.0,
        help="Target events per second (default: 10)",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Duration in seconds (if --count is omitted, defaults to 30s)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=None,
        help="Exact total number of events to emit (overrides --duration)",
    )
    parser.add_argument(
        "--mode",
        choices=["normal", "suspicious", "mixed"],
        default="mixed",
        help="Traffic profile: normal, suspicious, or mixed (default: mixed)",
    )
    parser.add_argument(
        "--suspicious-ratio",
        type=float,
        default=0.25,
        help="Proportion of suspicious events when --mode=mixed (default: 0.25)",
    )
    parser.add_argument(
        "--ips",
        default="",
        help="Comma-separated custom source IP addresses",
    )
    parser.add_argument(
        "--users",
        default="",
        help="Comma-separated custom usernames",
    )
    parser.add_argument(
        "--severity",
        choices=["INFO", "WARNING", "ERROR", "CRITICAL"],
        default=None,
        help="Optional severity override for all emitted events",
    )
    parser.add_argument(
        "--log-dir",
        default=Config.LOG_DIR,
        help="Target directory for *.jsonl log files",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress progress output",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    duration = args.duration
    if duration is None and args.count is None:
        duration = 30.0

    source_ips = [ip.strip() for ip in args.ips.split(",") if ip.strip()] or None
    usernames = [u.strip() for u in args.users.split(",") if u.strip()] or None

    logger = SiemLogger(
        log_dir=args.log_dir,
        app_name=Config.APP_NAME,
        environment=Config.ENVIRONMENT,
        host=Config.APP_HOST,
        max_bytes=Config.LOG_MAX_BYTES,
        backup_count=Config.LOG_BACKUP_COUNT,
    )

    stop_event = threading.Event()

    def _handle_signal(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    if not args.quiet:
        target_desc = f"count={args.count}" if args.count is not None else f"duration={duration}s"
        print(
            f"[siem-generator] Generating category={args.category} mode={args.mode} "
            f"rate={args.rate}/s {target_desc} -> {args.log_dir}"
        )

    total = generate_events_sync(
        logger,
        category=args.category,
        rate=args.rate,
        duration=duration,
        count=args.count,
        mode=args.mode,
        suspicious_ratio=args.suspicious_ratio,
        source_ips=source_ips,
        usernames=usernames,
        severity_override=args.severity,
        stop_event=stop_event,
    )
    logger.close()

    if not args.quiet:
        print(f"[siem-generator] Completed: emitted {total} JSONL events.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
