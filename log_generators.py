"""Convenience top-level alias module for the SIEM log generation engine."""

from app.generators import (
    LogGenerationManager,
    VALID_CATEGORIES,
    build_synthetic_event,
    generate_events_sync,
)

__all__ = [
    "LogGenerationManager",
    "VALID_CATEGORIES",
    "build_synthetic_event",
    "generate_events_sync",
]
