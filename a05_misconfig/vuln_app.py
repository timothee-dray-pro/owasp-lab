"""A05 Security Misconfiguration — VULNERABLE version (CWE-16, CWE-209).

Equivalent of ``app.run(debug=True)`` in production:
* the Werkzeug debugger renders full stack traces with source code and paths;
* an interactive Python console is served on ``/console`` (PIN protected);
* the framework and Python versions are advertised; no security header is set.
"""

from __future__ import annotations

import platform
from importlib.metadata import version
from typing import TYPE_CHECKING

from flask import Flask, Response, render_template, url_for
from werkzeug.debug import DebuggedApplication

from shared.config import LabConfig
from shared.web import create_lab_app

if TYPE_CHECKING:
    from _typeshed.wsgi import WSGIApplication


def create_flask_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a05", "vuln", "A05 — Configuration (vulnérable)", config)
    app.debug = True  # VULNERABLE: debug mode outside development
    app.config["PROPAGATE_EXCEPTIONS"] = True

    @app.after_request
    def advertise(response: Response) -> Response:
        # VULNERABLE: version disclosure helps an attacker pick known exploits.
        response.headers["X-Powered-By"] = f"Flask/{version('flask')} Python/{platform.python_version()}"
        return response

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Application lancée en mode debug. Provoque une erreur.",
            links=[("Déclencher une erreur", url_for("error")), ("Console", "console")],
        )

    @app.get("/error")
    def error() -> str:
        database_url = config.database_url  # visible in the traceback source excerpt
        ratio = len(database_url) / 0  # deliberate ZeroDivisionError
        return str(ratio)

    return app


def create_app(config: LabConfig) -> WSGIApplication:
    # VULNERABLE: the interactive debugger wraps the application.
    return DebuggedApplication(create_flask_app(config), evalex=True)
