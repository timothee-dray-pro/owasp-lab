"""Integration tests of the lab server: banner, index, health, access events."""

from __future__ import annotations

import pytest
import requests

from lab.registry import PACKAGES, modules
from tests.conftest import Lab

PAGES = ["/", "/login", "/search", "/reset-request", "/preferences", "/fetch", "/about"]


def test_index_lists_ten_modules(lab: Lab) -> None:
    body = requests.get(lab.url, timeout=5).text
    assert len(modules()) == 10
    for info in modules():
        assert f"/{info.slug}/vuln/" in body and f"/{info.slug}/fixed/" in body
    assert "LAB VULNÉRABLE — NE PAS DÉPLOYER" in body


@pytest.mark.parametrize("slug", [f"a{n:02d}" for n in range(1, 11)])
def test_every_vulnerable_page_shows_the_banner(lab: Lab, slug: str) -> None:
    response = requests.get(f"{lab.url}/{slug}/vuln/", timeout=5)
    assert response.status_code == 200
    assert "LAB VULNÉRABLE — NE PAS DÉPLOYER" in response.text


def test_health(lab: Lab, database: str) -> None:
    assert requests.get(f"{lab.url}/health", timeout=5).json() == {"status": "ok", "database": "up"}


def test_access_events_redact_secrets(lab: Lab) -> None:
    lab.events.clear()
    requests.get(f"{lab.url}/a09/vuln/login", params={"username": "x", "password": "hunter2"}, timeout=5)
    events = [e for e in lab.events.snapshot() if e.type == "http_request"]
    assert events, "an http_request event is emitted for every module request"
    event = events[-1]
    assert event.module == "a09" and event.variant == "vuln" and event.status == 403
    assert event.details["params"] == {"username": "x", "password": "[REDACTED]"}


def test_fixed_brute_force_emits_auth_failures(lab: Lab) -> None:
    from a09_logging.exploit import run

    lab.events.clear()
    run(f"{lab.url}/a09/fixed")
    failures = [e for e in lab.events.snapshot() if e.type == "auth_failure"]
    assert len(failures) == 8
    assert all(e.details["username"] == "admin" and e.ip == "127.0.0.1" for e in failures)


def test_registry_order() -> None:
    assert [p[:3] for p in PACKAGES] == [f"a{n:02d}" for n in range(1, 11)]
