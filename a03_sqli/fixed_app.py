"""A03 Injection — FIXED version.

* every query is parameterized (``%s`` placeholders): input is data, never SQL;
* the password is checked with bcrypt in Python, not in the query;
* errors are generic (no SQL message) and output is HTML-escaped by Jinja.
"""

from __future__ import annotations

import bcrypt
from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.db import connect
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

DUMMY_HASH = b"$2b$12$AttdHZ140dZuXnzx7aXXOObCp773fXrgyTYyDItfm3oARI77TrfFy"
MAX_QUERY_LENGTH = 64


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a03", "fixed", "A03 — Injection (corrigé)", config)
    security = SecurityMiddleware(app)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Mêmes fonctionnalités, requêtes paramétrées et sortie échappée.",
            links=[("Connexion", url_for("login")), ("Recherche", url_for("search"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    @security.rate_limit("a03-login", max_requests=10, window_seconds=60)
    def login() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "").encode()
            with connect(config.database_url) as conn:
                user = conn.execute(
                    "SELECT id, username, role, password_bcrypt FROM users WHERE username = %s",
                    (username,),
                ).fetchone()
            stored = user["password_bcrypt"].encode() if user else DUMMY_HASH
            if bcrypt.checkpw(password, stored) and user:
                result, level = (
                    f"Connecté en tant que : {user['username']} ({user['role']})",
                    "success",
                )
                security.event("auth_success", username=username)
            else:
                result, status = "Accès refusé.", 403
                security.event("auth_failure", status=403, username=username)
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

    @app.get("/search")
    def search() -> str:
        q = request.args.get("q", "")[:MAX_QUERY_LENGTH]
        with connect(config.database_url) as conn:
            rows = conn.execute(
                "SELECT id, name, price FROM products WHERE name ILIKE %s ORDER BY id",
                (f"%{q}%",),
            ).fetchall()
        return render_template("fixed_search.html", q=q, rows=[tuple(r.values()) for r in rows])

    return app
