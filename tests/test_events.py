from __future__ import annotations

from shared.events import REDACTED, EventEmitter, SecurityEvent, redact


def test_redact_masks_secret_keys() -> None:
    assert redact({"username": "a", "Password": "x", "csrf_token": "y", "q": "z"}) == {
        "username": "a",
        "Password": REDACTED,
        "csrf_token": REDACTED,
        "q": "z",
    }


def test_emitter_without_collector_keeps_recent_events() -> None:
    emitter = EventEmitter(None, buffer_size=2)
    for n in range(3):
        emitter.emit(SecurityEvent(type="auth_failure", ip=f"10.0.0.{n}", module="a07", variant="fixed"))
    assert [e.ip for e in emitter.snapshot()] == ["10.0.0.1", "10.0.0.2"]
    assert emitter.snapshot()[0].to_dict()["timestamp"].endswith("Z")
