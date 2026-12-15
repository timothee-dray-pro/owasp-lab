"""Build the WSGI application serving the whole lab.

Layout::

    /                    index page (all modules, both versions)
    /health              JSON health check (database reachability)
    /static/lab.css      shared stylesheet
    /a01/vuln/...        vulnerable version of module A01
    /a01/fixed/...       fixed version of module A01
    ...

Every request below a module prefix produces an ``http_request`` event (the
equivalent of an access log) for the collector. Secrets are redacted.
"""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl

from flask import Flask, jsonify, render_template
from werkzeug.middleware.dispatcher import DispatcherMiddleware

from lab.registry import PACKAGES, load
from shared.config import LabConfig
from shared.db import connect
from shared.events import SecurityEvent, get_emitter, redact

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment

SHARED_DIR = Path(__file__).resolve().parent.parent / "shared"
MAX_BODY_INSPECTED = 64 * 1024


def create_index_app(config: LabConfig, infos: list[Any]) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(SHARED_DIR / "static"),
        static_url_path="/static",
    )

    @app.get("/")
    def index() -> str:
        return render_template("index.html", modules=infos)

    @app.get("/health")
    def health() -> tuple[Any, int]:
        try:
            with connect(config.database_url) as conn:
                conn.execute("SELECT 1")
            return jsonify(status="ok", database="up"), 200
        except Exception as exc:  # health check must never raise
            return jsonify(status="degraded", database=type(exc).__name__), 503

    return app


class AccessEventMiddleware:
    """Emit one ``http_request`` event per request handled by a module."""

    def __init__(self, app: WSGIApplication) -> None:
        self.app = app

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        path = environ.get("PATH_INFO", "")
        segments = path.strip("/").split("/")
        if len(segments) < 2 or segments[1] not in {"vuln", "fixed"}:
            return self.app(environ, start_response)

        params = dict(parse_qsl(environ.get("QUERY_STRING", ""), keep_blank_values=True))
        params.update(self._form_fields(environ))
        captured: dict[str, int] = {}

        def capture(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
            captured["status"] = int(status.split(" ", 1)[0])
            return start_response(status, headers, exc_info) if exc_info else start_response(status, headers)

        try:
            return self.app(environ, capture)
        finally:
            get_emitter().emit(
                SecurityEvent(
                    type="http_request",
                    ip=environ.get("REMOTE_ADDR", "unknown"),
                    module=segments[0],
                    variant=segments[1],  # type: ignore[arg-type]
                    path=path,
                    method=environ.get("REQUEST_METHOD", "GET"),
                    status=captured.get("status", 500),
                    details={
                        "params": redact(params),
                        "user_agent": environ.get("HTTP_USER_AGENT", "")[:200],
                    },
                )
            )

    @staticmethod
    def _form_fields(environ: WSGIEnvironment) -> dict[str, str]:
        """Read an urlencoded body (bounded) and put it back for the application."""
        if not environ.get("CONTENT_TYPE", "").startswith("application/x-www-form-urlencoded"):
            return {}
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            return {}
        if length <= 0 or length > MAX_BODY_INSPECTED:
            return {}
        body = environ["wsgi.input"].read(length)
        environ["wsgi.input"] = io.BytesIO(body)
        return dict(parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True))


def build_lab(config: LabConfig) -> Callable[..., Iterable[bytes]]:
    mounts: dict[str, WSGIApplication] = {}
    infos = []
    for package in PACKAGES:
        info, vuln, fixed = load(package)
        infos.append(info)
        mounts[f"/{info.slug}/vuln"] = vuln.create_app(config)
        mounts[f"/{info.slug}/fixed"] = fixed.create_app(config)
    index = create_index_app(config, infos)
    return AccessEventMiddleware(DispatcherMiddleware(index, mounts))
