"""A05 Security Misconfiguration — FIXED version.

* debug disabled, exceptions handled by a generic error page (details stay in logs);
* no debugger, no console, no version banner;
* security headers added by the shared middleware (CSP, HSTS, X-Frame-Options...).
"""

from __future__ import annotations

from flask import Flask, render_template, url_for

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a05", "fixed", "A05 — Configuration (corrigé)", config)
    SecurityMiddleware(app)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Debug désactivé, erreurs génériques, en-têtes de sécurité.",
            links=[("Déclencher une erreur", url_for("error")), ("Console", "console")],
        )

    @app.get("/error")
    def error() -> str:
        ratio = len(app.name) / 0  # same bug, but it is no longer exposed
        return str(ratio)

    return app
