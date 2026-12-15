"""A02 Cryptographic Failures — FIXED version.

Passwords are stored with bcrypt (cost 12): a random salt per password, embedded
in the hash, and a deliberately slow function (~250 ms per guess on a laptop).
The same simulated leak now only exposes bcrypt hashes.
"""

from __future__ import annotations

import bcrypt
from flask import Flask, Response, render_template, request, url_for

from shared.config import LabConfig
from shared.db import connect
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

# Pre-computed bcrypt hash used when the user does not exist, so that the response
# time does not reveal whether a username is valid (user enumeration).
DUMMY_HASH = b"$2b$12$AttdHZ140dZuXnzx7aXXOObCp773fXrgyTYyDItfm3oARI77TrfFy"


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a02", "fixed", "A02 — Cryptographie (corrigé)", config)
    security = SecurityMiddleware(app)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Mots de passe hachés avec bcrypt (sel aléatoire, coût 12).",
            links=[("Connexion", url_for("login")), ("Fuite simulée de la base", url_for("leak"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    @security.rate_limit("a02-login", max_requests=10, window_seconds=60)
    def login() -> str:
        result, level = None, "error"
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "").encode()
            with connect(config.database_url) as conn:
                user = conn.execute(
                    "SELECT username, password_bcrypt FROM users WHERE username = %s", (username,)
                ).fetchone()
            stored = user["password_bcrypt"].encode() if user else DUMMY_HASH
            if bcrypt.checkpw(password, stored) and user:
                result, level = f"Connecté en tant que {username}", "success"
                security.event("auth_success", username=username)
            else:
                result = "Identifiants invalides."
                security.event("auth_failure", username=username)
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
        """Same simulated exfiltration: the attacker now gets bcrypt hashes."""
        with connect(config.database_url) as conn:
            rows = conn.execute("SELECT username, password_bcrypt FROM users ORDER BY id").fetchall()
        body = "\n".join(f"{r['username']}:{r['password_bcrypt']}" for r in rows)
        return Response(body + "\n", mimetype="text/plain")

    return app
