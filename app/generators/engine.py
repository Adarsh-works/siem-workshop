"""Thread-safe background and synchronous log generation engine."""

from __future__ import annotations

import random
import threading
import time
import uuid
from typing import Any, Callable

from app.generators.scenarios import build_synthetic_event, normalize_category
from app.logging.logger import SiemLogger


def generate_events_sync(
    logger: SiemLogger,
    *,
    category: str = "all",
    rate: float = 10.0,
    duration: float | None = 10.0,
    count: int | None = None,
    mode: str = "mixed",
    suspicious_ratio: float = 0.25,
    source_ips: list[str] | None = None,
    usernames: list[str] | None = None,
    severity_override: str | None = None,
    stop_event: threading.Event | None = None,
    on_emit: Callable[[int], None] | None = None,
) -> int:
    """Generate controlled synthetic events synchronously at a target rate."""
    cat = normalize_category(category)
    run_id = uuid.uuid4().hex[:10]
    safe_rate = max(0.1, float(rate))
    interval = 1.0 / safe_rate

    if count is not None:
        target_count = max(1, int(count))
    else:
        safe_duration = max(1.0, float(duration or 10.0))
        target_count = max(1, int(round(safe_rate * safe_duration)))

    end_time = time.monotonic() + float(duration) if (duration is not None and count is None) else None
    generated = 0
    next_tick = time.monotonic()

    while generated < target_count:
        if stop_event is not None and stop_event.is_set():
            break
        if end_time is not None and time.monotonic() >= end_time and generated > 0:
            break

        if mode == "normal":
            is_suspicious = False
        elif mode == "suspicious":
            is_suspicious = True
        else:
            is_suspicious = random.random() < max(0.0, min(1.0, suspicious_ratio))

        kwargs = build_synthetic_event(
            cat,
            suspicious=is_suspicious,
            source_ips=source_ips,
            usernames=usernames,
            severity_override=severity_override,
            run_id=run_id,
        )
        logger.log_event(**kwargs)
        generated += 1
        if on_emit is not None:
            on_emit(generated)

        if generated >= target_count:
            break

        next_tick += interval
        sleep_for = next_tick - time.monotonic()
        if sleep_for > 0:
            if stop_event is not None:
                if stop_event.wait(timeout=sleep_for):
                    break
            else:
                time.sleep(sleep_for)

    return generated


class LogGenerationManager:
    """Manages background log generation jobs invoked from the Admin Dashboard."""

    def __init__(self, logger: SiemLogger) -> None:
        self._logger = logger
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._state: dict[str, Any] = {
            "running": False,
            "category": "all",
            "mode": "mixed",
            "rate": 10.0,
            "duration": 30.0,
            "target_events": 0,
            "events_generated": 0,
            "started_at": None,
            "started_by": None,
        }

    def status(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
        if snap["running"] and snap["started_at"]:
            snap["elapsed_seconds"] = round(time.monotonic() - snap["started_at"], 1)
        else:
            snap["elapsed_seconds"] = 0.0
        snap.pop("started_at", None)
        return snap

    def start(
        self,
        *,
        category: str = "all",
        rate: float = 10.0,
        duration: float | None = 30.0,
        count: int | None = None,
        mode: str = "mixed",
        suspicious_ratio: float = 0.25,
        source_ips: list[str] | None = None,
        usernames: list[str] | None = None,
        severity_override: str | None = None,
        actor: str = "admin",
    ) -> tuple[bool, str]:
        with self._lock:
            if self._state["running"] and self._thread and self._thread.is_alive():
                return False, "A log generation job is already running."

            self._stop_event.clear()
            norm_cat = normalize_category(category)
            target = int(count) if count is not None else max(1, int(round(rate * (duration or 30.0))))
            self._state.update(
                {
                    "running": True,
                    "category": norm_cat,
                    "mode": mode,
                    "rate": rate,
                    "duration": duration,
                    "target_events": target,
                    "events_generated": 0,
                    "started_at": time.monotonic(),
                    "started_by": actor,
                }
            )

            self._logger.log_event(
                "application",
                "LOG_GENERATOR_STARTED",
                f"Admin '{actor}' started log generator (category={norm_cat}, rate={rate}/s, mode={mode})",
                severity="INFO",
                username=actor,
                status_code=200,
                details={"category": norm_cat, "rate": rate, "duration": duration, "count": target, "mode": mode},
            )

            def _worker() -> None:
                def _on_emit(n: int) -> None:
                    with self._lock:
                        self._state["events_generated"] = n

                try:
                    generate_events_sync(
                        self._logger,
                        category=norm_cat,
                        rate=rate,
                        duration=duration,
                        count=count,
                        mode=mode,
                        suspicious_ratio=suspicious_ratio,
                        source_ips=source_ips,
                        usernames=usernames,
                        severity_override=severity_override,
                        stop_event=self._stop_event,
                        on_emit=_on_emit,
                    )
                finally:
                    with self._lock:
                        self._state["running"] = False

            self._thread = threading.Thread(target=_worker, name="siem-log-generator", daemon=True)
            self._thread.start()
            return True, f"Started {norm_cat} generator ({mode}) at {rate} events/sec."

    def stop(self, actor: str = "admin") -> bool:
        with self._lock:
            was_running = self._state["running"]
            self._stop_event.set()
            self._state["running"] = False
            generated = self._state["events_generated"]
        if was_running:
            self._logger.log_event(
                "application",
                "LOG_GENERATOR_STOPPED",
                f"Admin '{actor}' stopped log generator after {generated} events",
                severity="INFO",
                username=actor,
                status_code=200,
                details={"events_generated": generated},
            )
        return was_running
