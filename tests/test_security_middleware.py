"""Unit tests of shared/security_middleware.py (headers, rate limit, CSRF, errors, logs)."""

from __future__ import annotations

import json

import pytest
from flask import Flask, render_template_string

from shared.config import LabConfig
from shared.events import configure_emitter
from shared.security_middleware import (
    SECURITY_HEADERS,
    SecurityMiddleware,
    SlidingWindowLimiter,
)
from shared.web import create_lab_app


@pytest.fixture
def app() -> Flask:
    configure_emitter(None, None)
    app = create_lab_app("tests.test_security_middleware", "t00", "fixed", "Test", LabConfig(secret_key="k"))
    security = SecurityMiddleware(app, logger_name="owasp_lab.security.test")

    @app.route("/form", methods=["GET", "POST"])
    @security.rate_limit("form", max_requests=3, window_seconds=60)
    def form() -> str:
        return render_template_string("{{ csrf_token() }}")

    @app.post("/api")
    @security.csrf_exempt
    def api() -> str:
        return "api"

    @app.get("/boom")
    def boom() -> str:
        raise RuntimeError("secret internal detail")

    return app


def _token(client) -> str:  # type: ignore[no-untyped-def]
    client.get("/form")
    with client.session_transaction() as sess:
        return sess["_csrf_token"]  # type: ignore[no-any-return]


def test_security_headers_present(app: Flask) -> None:
    response = app.test_client().get("/form")
    for header in (
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "Referrer-Policy",
        "X-Content-Type-Options",
    ):
        assert response.headers[header] == SECURITY_HEADERS[header]


def test_session_cookie_is_hardened(app: Flask) -> None:
    client = app.test_client()
    _token(client)
    cookie = client.get_cookie("t00_fixed_session")
    assert cookie is not None and cookie.http_only and cookie.same_site == "Lax"


def test_rate_limit_returns_429_with_retry_after(app: Flask) -> None:
    client = app.test_client()
    token = _token(client)
    codes = [client.post("/form", data={"csrf_token": token}).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    blocked = client.post("/form", data={"csrf_token": token})
    assert 0 < int(blocked.headers["Retry-After"]) <= 61


def test_rate_limit_ignores_get(app: Flask) -> None:
    client = app.test_client()
    assert all(client.get("/form").status_code == 200 for _ in range(10))


def test_csrf_missing_or_wrong_token_rejected(app: Flask) -> None:
    client = app.test_client()
    _token(client)
    assert client.post("/form").status_code == 400
    assert client.post("/form", data={"csrf_token": "forged"}).status_code == 400


def test_csrf_exempt_view(app: Flask) -> None:
    assert app.test_client().post("/api").status_code == 200


def test_generic_error_page_hides_details(app: Flask) -> None:
    response = app.test_client().get("/boom")
    assert response.status_code == 500
    body = response.get_data(as_text=True)
    assert "secret internal detail" not in body and "Traceback" not in body


def test_events_are_json_and_redacted(app: Flask) -> None:
    security = app.extensions["security"]
    with app.test_request_context("/login", method="POST"):
        security.event("auth_failure", username="admin", password="hunter2")
    record = json.loads(security.log_buffer.records[-1])
    assert record["event"] == "auth_failure"
    assert record["username"] == "admin"
    assert record["password"] == "[REDACTED]"
    assert "hunter2" not in security.log_buffer.records[-1]


def test_sliding_window_limiter_expires() -> None:
    now = [0.0]
    limiter = SlidingWindowLimiter(clock=lambda: now[0])
    assert limiter.hit("k", 2, 10) is None
    assert limiter.hit("k", 2, 10) is None
    assert limiter.hit("k", 2, 10) == pytest.approx(10)
    now[0] = 10.5
    assert limiter.hit("k", 2, 10) is None
