"""A10 Server-Side Request Forgery — VULNERABLE version (CWE-918).

``/fetch?url=`` downloads any URL on behalf of the client: internal services
(here a fake cloud metadata endpoint on 127.0.0.1:8169) become reachable.
Each outbound request is reported as an ``outbound_request`` event, like the
log of an egress proxy, so the collector can detect it.
"""

from __future__ import annotations

import requests
from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.web import create_lab_app, emit

MAX_BODY = 5000


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a10", "vuln", "A10 — SSRF (vulnérable)", config)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Aperçu de page : le serveur télécharge l'URL de ton choix.",
            links=[("Aperçu d'URL", url_for("fetch"))],
        )

    @app.get("/fetch")
    def fetch() -> tuple[str, int]:
        url = request.args.get("url")
        result, level, status = None, "info", 200
        if url:
            emit("outbound_request", url=url)
            try:
                # VULNERABLE: no validation of scheme, host, resolved address or redirects.
                response = requests.get(url, timeout=3)
                result, level = response.text[:MAX_BODY], "success"
            except requests.RequestException as exc:
                result, level, status = f"Erreur : {exc}", "error", 502
        return render_template(
            "form.html",
            method="get",
            action=url_for("fetch"),
            fields=[
                {
                    "name": "url",
                    "label": "URL à prévisualiser",
                    "value": url or "https://example.com",
                }
            ],
            submit="Prévisualiser",
            result=result,
            result_level=level,
        ), status

    return app
