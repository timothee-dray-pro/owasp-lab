"""A08 Software and Data Integrity Failures — FIXED version.

* the cookie holds JSON (a data-only format) instead of pickle;
* it is signed with HMAC-SHA256 (``itsdangerous``) using a server-side secret,
  so any modification is detected;
* values are validated against an allow-list; a tampered cookie is discarded
  and an ``integrity_failure`` event is emitted.
"""

from __future__ import annotations

from flask import Flask, make_response, render_template, request, url_for
from itsdangerous import BadSignature, URLSafeSerializer
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

COOKIE = "a08_prefs"
DEFAULTS = {"theme": "clair", "langue": "fr"}
ALLOWED = {"theme": {"clair", "sombre"}, "langue": {"fr", "en"}}


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a08", "fixed", "A08 — Intégrité (corrigé)", config)
    security = SecurityMiddleware(app)
    signer = URLSafeSerializer(config.secret_key, salt="a08-preferences")

    def validate(data: object) -> dict[str, str]:
        if not isinstance(data, dict):
            return dict(DEFAULTS)
        return {k: data[k] if data.get(k) in allowed else DEFAULTS[k] for k, allowed in ALLOWED.items()}

    def load_prefs() -> dict[str, str]:
        raw = request.cookies.get(COOKIE)
        if not raw:
            return dict(DEFAULTS)
        try:
            return validate(signer.loads(raw))
        except BadSignature:
            security.event("integrity_failure", reason="bad cookie signature")
            return dict(DEFAULTS)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Cookie JSON signé (HMAC) et validé.",
            links=[("Mes préférences", url_for("preferences"))],
        )

    @app.route("/preferences", methods=["GET", "POST"])
    def preferences() -> Response:
        prefs = load_prefs()
        if request.method == "POST":
            prefs = validate({"theme": request.form.get("theme"), "langue": request.form.get("langue")})
        response = make_response(
            render_template(
                "form.html",
                intro=f"Préférences chargées : {prefs!r}",
                action=url_for("preferences"),
                fields=[
                    {"name": "theme", "label": "Thème (clair/sombre)", "value": prefs["theme"]},
                    {"name": "langue", "label": "Langue", "value": prefs["langue"]},
                ],
                submit="Enregistrer",
            )
        )
        if request.method == "POST":
            response.set_cookie(
                COOKIE,
                signer.dumps(prefs),
                httponly=True,
                samesite="Lax",
                secure=config.secure_cookies,
            )
        return response

    return app
