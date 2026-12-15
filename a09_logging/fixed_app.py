"""A09 Logging and Monitoring Failures — FIXED version.

* the login form uses POST: credentials never appear in URLs or access logs;
* a dedicated JSON logger (not propagated to the root logger) records one event
  per failure with username, IP and UTC timestamp, never the password;
* every event is also sent to the collector, where the brute-force rule raises
  an alert in real time.
"""

from __future__ import annotations

from flask import Flask, Response, render_template, request, url_for

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a09", "fixed", "A09 — Journalisation (corrigé)", config)
    security = SecurityMiddleware(app, logger_name=f"owasp_lab.security.a09.{id(app)}")
    users = {"admin": "correct-horse-battery-staple"}

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Chaque échec est journalisé (JSON) et envoyé au collecteur.",
            links=[("Connexion", url_for("login")), ("Journal (vue SOC)", url_for("audit"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
            if users.get(username) == request.form.get("password"):
                security.event("auth_success", status=200, username=username)
                result, level = f"Connecté en tant que {username}", "success"
            else:
                security.event("auth_failure", status=403, username=username)
                result, status = "Accès refusé.", 403
        return render_template(
            "form.html",
            action=url_for("login"),
            fields=[
                {"name": "username", "label": "Utilisateur"},
                {"name": "password", "label": "Mot de passe", "type": "password"},
            ],
            result=result,
            result_level=level,
        ), status

    @app.get("/audit")
    def audit() -> Response:
        return Response("\n".join(security.log_buffer.records) + "\n", mimetype="text/plain")

    return app
