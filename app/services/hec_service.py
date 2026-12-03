"""Optional Splunk HTTP Event Collector (HEC) forwarder configured via env vars."""

from __future__ import annotations

import logging
import sys
import time
from typing import Any

import requests


class SplunkHECForwarder:
    """Fault-tolerant Splunk HEC client reading settings from configuration."""

    def __init__(
        self,
        enabled: bool = False,
        url: str = "",
        token: str = "",
        index: str = "siem_lab",
        verify_ssl: bool = True,
        timeout: float = 2.0,
    ) -> None:
        self.enabled = bool(enabled and url and token)
        self.url = url
        self.token = token
        self.index = index
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._session = requests.Session() if self.enabled else None

    @classmethod
    def from_config(cls, config: dict[str, Any]) -> "SplunkHECForwarder":
        return cls(
            enabled=bool(config.get("SPLUNK_HEC_ENABLED", False)),
            url=str(config.get("SPLUNK_HEC_URL", "")).strip(),
            token=str(config.get("SPLUNK_HEC_TOKEN", "")).strip(),
            index=str(config.get("SPLUNK_HEC_INDEX", "siem_lab")).strip(),
            verify_ssl=bool(config.get("SPLUNK_HEC_VERIFY_SSL", True)),
            timeout=float(config.get("SPLUNK_HEC_TIMEOUT", 2.0)),
        )

    def send_event(self, event: dict[str, Any], sourcetype: str = "siem_lab:json") -> bool:
        """Forward a single structured event to Splunk HEC without raising on failure."""
        if not self.enabled or self._session is None:
            return False

        payload = {
            "time": time.time(),
            "host": event.get("host", "siem-lab-portal"),
            "source": event.get("source", "application"),
            "sourcetype": sourcetype,
            "index": self.index,
            "event": event,
        }
        headers = {
            "Authorization": f"Splunk {self.token}",
            "Content-Type": "application/json",
        }
        try:
            resp = self._session.post(
                self.url,
                json=payload,
                headers=headers,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
            return 200 <= resp.status_code < 300
        except Exception as exc:  # pragma: no cover - network fault tolerance
            logging.getLogger("siem.internal").warning(
                "Splunk HEC forwarding failed safely: %s", type(exc).__name__
            )
            print(f"[HEC WARNING] Failed to forward event: {type(exc).__name__}", file=sys.stderr)
            return False
