"""Controlled synthetic SIEM log generation package."""

from app.generators.engine import LogGenerationManager, generate_events_sync
from app.generators.scenarios import VALID_CATEGORIES, build_synthetic_event

__all__ = [
    "LogGenerationManager",
    "VALID_CATEGORIES",
    "build_synthetic_event",
    "generate_events_sync",
]
