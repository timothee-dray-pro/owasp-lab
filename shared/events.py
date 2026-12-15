"""Security events: schema and asynchronous delivery to the collector.

The lab never blocks on the collector: events go through an in-memory queue and
a background thread posts them to ``POST /events``. If the collector is down the
event is dropped and a warning is logged (the lab is a demo, not a SIEM agent).
A bounded ring buffer keeps the most recent events for tests and for the
``/audit`` pages of the A09 module.
"""

from __future__ import annotations

import logging
import queue
import threading
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

import requests

EventType = Literal[
    "http_request",
    "auth_failure",
    "auth_success",
    "rate_limited",
    "outbound_request",
    "ssrf_blocked",
    "csrf_failure",
    "integrity_failure",
    "token_rejected",
    "access_denied",
    "server_error",
]

SENSITIVE_KEYS = ("password", "passwd", "pwd", "token", "secret", "csrf", "nouveau_mdp")
REDACTED = "[REDACTED]"

_log = logging.getLogger("owasp_lab.events")


def redact(params: dict[str, str]) -> dict[str, str]:
    """Return a copy of ``params`` where secret-looking values are masked (CWE-532)."""
    return {
        key: (REDACTED if any(s in key.lower() for s in SENSITIVE_KEYS) else value)
        for key, value in params.items()
    }


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class SecurityEvent:
    """One security-relevant fact, in the format expected by the collector."""

    type: EventType
    ip: str
    module: str
    variant: Literal["vuln", "fixed", "lab"]
    path: str = ""
    method: str = "GET"
    status: int | None = None
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=utc_now)
    source: str = "lab-flask"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EventEmitter:
    """Fire-and-forget delivery of :class:`SecurityEvent` to the collector."""

    def __init__(
        self,
        collector_url: str | None,
        api_key: str | None = None,
        buffer_size: int = 2000,
        timeout: float = 1.5,
    ) -> None:
        self.collector_url = collector_url.rstrip("/") if collector_url else None
        self.api_key = api_key
        self.timeout = timeout
        self.recent: deque[SecurityEvent] = deque(maxlen=buffer_size)
        self._lock = threading.Lock()
        self._queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=10_000)
        self._worker: threading.Thread | None = None
        if self.collector_url:
            self._worker = threading.Thread(target=self._run, name="event-emitter", daemon=True)
            self._worker.start()

    def emit(self, event: SecurityEvent) -> None:
        with self._lock:
            self.recent.append(event)
        if self.collector_url is None:
            return
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            _log.warning("event queue full, dropping %s", event.type)

    def snapshot(self) -> list[SecurityEvent]:
        with self._lock:
            return list(self.recent)

    def clear(self) -> None:
        with self._lock:
            self.recent.clear()

    def _run(self) -> None:  # pragma: no cover - exercised in integration only
        session = requests.Session()
        headers = {"X-Collector-Key": self.api_key} if self.api_key else {}
        while True:
            event = self._queue.get()
            try:
                session.post(
                    f"{self.collector_url}/events",
                    json=event.to_dict(),
                    headers=headers,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                _log.warning("collector unreachable (%s), event dropped", exc.__class__.__name__)


_default: EventEmitter | None = None


def get_emitter() -> EventEmitter:
    """Process-wide emitter, configured by :func:`configure_emitter`."""
    global _default
    if _default is None:
        _default = EventEmitter(None)
    return _default


def configure_emitter(collector_url: str | None, api_key: str | None) -> EventEmitter:
    global _default
    _default = EventEmitter(collector_url, api_key)
    return _default
