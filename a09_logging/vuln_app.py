"""A09 Logging and Monitoring Failures — VULNERABLE version (CWE-778, CWE-532).

* failed logins produce no security event: a brute force is invisible;
* the only log is a raw access log with the full URL, and the login form uses
  GET, so every password tried ends up in clear text in the log.

``/audit`` simulates what the security team can read in the log files.
"""

from __future__ import annotations

import logging

from flask import Flask, Response, render_template, request, url_for

from shared.config import LabConfig
from shared.security_middleware import MemoryHandler
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a09", "vuln", "A09 — Journalisation (vulnérable)", config)
    users = {"admin": "correct-horse-battery-staple"}
    access_log = logging.getLogger(f"owasp_lab.a09.vuln.access.{id(app)}")
    access_log.setLevel(logging.INFO)
    buffer = MemoryHandler()
    buffer.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    access_log.addHandler(buffer)

    @app.after_request
    def log_request(response: Response) -> Response:
        # VULNERABLE: full URL (with secrets) logged, no user/attempt context.
        access_log.info("%s %s %s", request.method, request.full_path, response.status_code)
        return response

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Connexion sans journalisation des échecs. Consulte ensuite le journal.",
            links=[("Connexion", url_for("login")), ("Journal (vue SOC)", url_for("audit"))],
        )

    @app.get("/login")
    def login() -> tuple[str, int]:
        username = request.args.get("username")
        result, level, status = None, "error", 200
        if username is not None:
            if users.get(username) == request.args.get("password"):
                result, level = f"Connecté en tant que {username}", "success"
            else:
                result, status = "Accès refusé.", 403  # VULNERABLE: nothing recorded
        return render_template(
            "form.html",
            method="get",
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
        return Response("\n".join(buffer.records) + "\n", mimetype="text/plain")

    return app
