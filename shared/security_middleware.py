"""Reusable defensive middleware for the *fixed* Flask applications.

One object groups the controls that every corrected module relies on:

* security headers (CSP, HSTS, X-Frame-Options, Referrer-Policy, nosniff, ...);
* hardened session cookies (HttpOnly, SameSite, Secure when served over HTTPS);
* per-IP rate limiting with a sliding window, answering ``429`` + ``Retry-After``;
* CSRF protection of every state-changing form (synchronizer token in session);
* generic error pages (no stack trace, no framework banner);
* structured JSON logging, without secrets;
* emission of security events to the collector.

Usage::

    security = SecurityMiddleware(app)

    @app.post("/login")
    @security.rate_limit("login", max_requests=3, window_seconds=60)
    def login(): ...
"""

from __future__ import annotations

import hmac
import json
import logging
import secrets
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from functools import wraps
from typing import Any, ParamSpec, TypeVar

from flask import Flask, Response, abort, current_app, g, render_template, request, session
from werkzeug.exceptions import HTTPException

from shared.events import SecurityEvent, get_emitter, redact, utc_now

P = ParamSpec("P")
R = TypeVar("R")

DEFAULT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": DEFAULT_CSP,
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cache-Control": "no-store",
}

CSRF_FIELD = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"
_CSRF_SESSION_KEY = "_csrf_token"


class JsonFormatter(logging.Formatter):
    """Render log records as one JSON object per line."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": utc_now(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            payload.update(extra)
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)


class MemoryHandler(logging.Handler):
    """Keep the last formatted records in memory (used by the A09 audit page)."""

    def __init__(self, capacity: int = 500) -> None:
        super().__init__()
        self.records: deque[str] = deque(maxlen=capacity)

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))


def get_json_logger(name: str) -> tuple[logging.Logger, MemoryHandler]:
    """Return a dedicated JSON logger that does not propagate to the root logger.

    Not propagating keeps security logs away from the HTTP access log, which may
    contain full URLs (and therefore secrets passed in query strings).
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    memory = next((h for h in logger.handlers if isinstance(h, MemoryHandler)), None)
    if memory is None:
        formatter = JsonFormatter()
        stream = logging.StreamHandler()
        stream.setFormatter(formatter)
        memory = MemoryHandler()
        memory.setFormatter(formatter)
        logger.addHandler(stream)
        logger.addHandler(memory)
    return logger, memory


class SlidingWindowLimiter:
    """Thread-safe in-memory sliding window: at most N hits per key per window."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._clock = clock

    def hit(self, key: str, max_requests: int, window_seconds: float) -> float | None:
        """Register a hit. Return ``None`` if allowed, else seconds to wait."""
        now = self._clock()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= window_seconds:
                hits.popleft()
            if len(hits) >= max_requests:
                return max(window_seconds - (now - hits[0]), 0.0)
            hits.append(now)
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class SecurityMiddleware:
    """Attach the defensive controls listed in the module docstring to ``app``."""

    def __init__(
        self,
        app: Flask,
        *,
        csrf: bool = True,
        headers: dict[str, str] | None = None,
        logger_name: str | None = None,
    ) -> None:
        self.app = app
        self.csrf_enabled = csrf
        self.headers = {**SECURITY_HEADERS, **(headers or {})}
        self.limiter = SlidingWindowLimiter()
        self.module: str = app.config.get("LAB_MODULE", app.name)
        self.variant: str = app.config.get("LAB_VARIANT", "fixed")
        self.logger, self.log_buffer = get_json_logger(logger_name or f"owasp_lab.security.{self.module}")
        self._csrf_exempt: set[str] = set()

        lab_config = app.config.get("LAB_CONFIG")
        secure = bool(getattr(lab_config, "secure_cookies", False))
        app.config.update(
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            SESSION_COOKIE_SECURE=secure,
            PROPAGATE_EXCEPTIONS=False,
            DEBUG=False,
        )
        app.jinja_env.globals["csrf_token"] = self.csrf_token
        app.before_request(self._check_csrf)
        app.after_request(self._apply_headers)
        app.register_error_handler(HTTPException, self._http_error)
        app.register_error_handler(Exception, self._unhandled_error)
        app.extensions["security"] = self

    # ------------------------------------------------------------------ headers
    def _apply_headers(self, response: Response) -> Response:
        for name, value in self.headers.items():
            response.headers.setdefault(name, value)
        response.headers.pop("X-Powered-By", None)
        return response

    # --------------------------------------------------------------------- CSRF
    def csrf_token(self) -> str:
        token = session.get(_CSRF_SESSION_KEY)
        if not isinstance(token, str):
            token = secrets.token_urlsafe(32)
            session[_CSRF_SESSION_KEY] = token
        return token

    def csrf_exempt(self, view: Callable[P, R]) -> Callable[P, R]:
        """Exempt a JSON API view (authenticated by bearer token, not cookies)."""
        self._csrf_exempt.add(f"{view.__module__}.{view.__name__}")
        return view

    def _check_csrf(self) -> None:
        if not self.csrf_enabled or request.method in {"GET", "HEAD", "OPTIONS"}:
            return
        view = self.app.view_functions.get(request.endpoint or "")
        if view is not None and f"{view.__module__}.{view.__name__}" in self._csrf_exempt:
            return
        expected = session.get(_CSRF_SESSION_KEY)
        sent = request.form.get(CSRF_FIELD) or request.headers.get(CSRF_HEADER) or ""
        if not isinstance(expected, str) or not hmac.compare_digest(expected, sent):
            self.event("csrf_failure", status=400)
            abort(400, description="Jeton CSRF manquant ou invalide.")

    # ------------------------------------------------------------- rate limiting
    def rate_limit(
        self,
        scope: str,
        max_requests: int,
        window_seconds: float,
        methods: tuple[str, ...] = ("POST",),
    ) -> Callable[[Callable[P, R]], Callable[P, R | Response]]:
        """Decorator: at most ``max_requests`` per client IP per ``window_seconds``.

        Only the listed HTTP ``methods`` are counted (displaying a form is free).
        """

        def decorator(view: Callable[P, R]) -> Callable[P, R | Response]:
            @wraps(view)
            def wrapped(*args: P.args, **kwargs: P.kwargs) -> R | Response:
                if request.method not in methods:
                    return view(*args, **kwargs)
                ip = request.remote_addr or "unknown"
                retry_after = self.limiter.hit(f"{scope}:{ip}", max_requests, window_seconds)
                if retry_after is not None:
                    self.event("rate_limited", status=429, scope=scope)
                    response = Response(
                        render_template(
                            "message.html",
                            heading="Trop de tentatives",
                            message=f"Réessaie dans {int(retry_after) + 1} secondes.",
                            level="error",
                        ),
                        status=429,
                    )
                    response.headers["Retry-After"] = str(int(retry_after) + 1)
                    return response
                return view(*args, **kwargs)

            return wrapped

        return decorator

    # ------------------------------------------------------------ logging/events
    def event(self, event_type: Any, status: int | None = None, **details: Any) -> None:
        """Log a structured security event and forward it to the collector."""
        ip = request.remote_addr or "unknown"
        safe_details = redact({k: str(v) for k, v in details.items()})
        self.logger.warning(
            event_type,
            extra={
                "fields": {
                    "event": event_type,
                    "ip": ip,
                    "module": self.module,
                    "path": request.path,
                    "status": status,
                    **safe_details,
                }
            },
        )
        get_emitter().emit(
            SecurityEvent(
                type=event_type,
                ip=ip,
                module=self.module,
                variant="fixed",
                path=request.path,
                method=request.method,
                status=status,
                details=safe_details,
            )
        )

    # ------------------------------------------------------------------- errors
    def _http_error(self, error: HTTPException) -> Response:
        code = error.code or 500
        response = Response(
            render_template(
                "message.html",
                heading=f"Erreur {code}",
                message=error.description if code < 500 else "Erreur interne.",
                level="error",
            ),
            status=code,
        )
        return response

    def _unhandled_error(self, error: Exception) -> Response:
        # Log the type only: the traceback stays on the server, never in the response.
        g.error_type = type(error).__name__
        self.event("server_error", status=500, error=type(error).__name__)
        return Response(
            render_template(
                "message.html",
                heading="Erreur interne",
                message="Une erreur est survenue. Elle a été journalisée.",
                level="error",
            ),
            status=500,
        )


def get_security(app: Flask | None = None) -> SecurityMiddleware:
    target = app or current_app
    security = target.extensions["security"]
    if not isinstance(security, SecurityMiddleware):
        raise TypeError("SecurityMiddleware is not installed on this application")
    return security
