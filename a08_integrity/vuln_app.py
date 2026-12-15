"""A08 Software and Data Integrity Failures — VULNERABLE version (CWE-502, CWE-345).

User preferences travel in a cookie that contains a base64 *pickle*. The cookie
is neither signed nor validated, and ``pickle.loads`` runs any callable named
in the data: whoever controls the cookie controls the server.
"""

from __future__ import annotations

import base64
import pickle
from typing import Any

from flask import Flask, make_response, render_template, request, url_for
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.web import create_lab_app

COOKIE = "a08_prefs"
DEFAULTS = {"theme": "clair", "langue": "fr"}


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a08", "vuln", "A08 — Intégrité (vulnérable)", config)

    def load_prefs() -> Any:
        raw = request.cookies.get(COOKIE)
        if not raw:
            return dict(DEFAULTS)
        try:
            return pickle.loads(base64.urlsafe_b64decode(raw))  # VULNERABLE: untrusted pickle
        except Exception:
            return dict(DEFAULTS)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Préférences d'affichage conservées dans un cookie (pickle).",
            links=[("Mes préférences", url_for("preferences"))],
        )

    @app.route("/preferences", methods=["GET", "POST"])
    def preferences() -> Response:
        prefs = load_prefs()
        if request.method == "POST":
            prefs = {
                "theme": request.form.get("theme", "clair"),
                "langue": request.form.get("langue", "fr"),
            }
        page = render_template(
            "form.html",
            intro=f"Préférences chargées : {prefs!r}",
            action=url_for("preferences"),
            fields=[
                {
                    "name": "theme",
                    "label": "Thème (clair/sombre)",
                    "value": prefs.get("theme", "") if isinstance(prefs, dict) else "",
                },
                {
                    "name": "langue",
                    "label": "Langue",
                    "value": prefs.get("langue", "") if isinstance(prefs, dict) else "",
                },
            ],
            submit="Enregistrer",
        )
        response = make_response(page)
        if request.method == "POST":
            response.set_cookie(COOKIE, base64.urlsafe_b64encode(pickle.dumps(prefs)).decode())
        return response

    return app
