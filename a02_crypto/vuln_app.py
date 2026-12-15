"""A02 Cryptographic Failures — VULNERABLE version (CWE-327, CWE-916).

Passwords are stored as unsalted MD5: fast to compute (billions per second on a
GPU), identical for identical passwords, and covered by public rainbow tables.
``/leak`` simulates a stolen database backup (the threat this control is about).
"""

from __future__ import annotations

import hashlib

from flask import Flask, Response, render_template, request, url_for

from shared.config import LabConfig
from shared.db import connect
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a02", "vuln", "A02 — Cryptographie (vulnérable)", config)
    app.secret_key = "a02-vuln-static-key"

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Les mots de passe sont hachés en MD5 sans sel. Récupère la fuite et casse-la.",
            links=[("Connexion", url_for("login")), ("Fuite simulée de la base", url_for("leak"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> str:
        result, level = None, "error"
        if request.method == "POST":
            username = request.form.get("username", "")
            digest = hashlib.md5(request.form.get("password", "").encode()).hexdigest()  # VULNERABLE
            with connect(config.database_url) as conn:
                user = conn.execute(
                    "SELECT username FROM users WHERE username = %s AND password_md5 = %s",
                    (username, digest),
                ).fetchone()
            result, level = (
                (f"Connecté en tant que {username}", "success")
                if user
                else ("Identifiants invalides.", "error")
            )
        return render_template(
            "form.html",
            action=url_for("login"),
            fields=[
                {"name": "username", "label": "Utilisateur"},
                {"name": "password", "label": "Mot de passe", "type": "password"},
            ],
            result=result,
            result_level=level,
        )

    @app.get("/leak")
    def leak() -> Response:
        """Simulated exfiltration of the users table (out of scope of the fix)."""
        with connect(config.database_url) as conn:
            rows = conn.execute("SELECT username, password_md5 FROM users ORDER BY id").fetchall()
        body = "\n".join(f"{r['username']}:{r['password_md5']}" for r in rows)
        return Response(body + "\n", mimetype="text/plain")

    return app
