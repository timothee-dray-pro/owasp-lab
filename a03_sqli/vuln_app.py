"""A03 Injection — VULNERABLE version (CWE-89, CWE-79).

* ``/login`` builds its SQL query with an f-string: ``admin'--`` or
  ``' OR 1=1--`` bypasses authentication;
* ``/search`` concatenates the search term into a ``LIKE`` clause: a
  ``UNION SELECT`` dumps the users table, and database errors are shown;
* the search term is reflected without escaping (reflected XSS).
"""

from __future__ import annotations

import psycopg
from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.db import connect
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a03", "vuln", "A03 — Injection (vulnérable)", config)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Formulaire de connexion et recherche de produits construits par concaténation.",
            links=[("Connexion", url_for("login")), ("Recherche", url_for("search"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> tuple[str, int] | str:
        values = request.form if request.method == "POST" else request.args
        username = values.get("username")
        password = values.get("password", "")
        result, level, status = None, "error", 200
        if username is not None:
            # VULNERABLE: user input is concatenated into the SQL statement.
            query = (
                "SELECT id, username, role FROM users "
                f"WHERE username = '{username}' AND password_md5 = md5('{password}')"
            )
            try:
                with connect(config.database_url) as conn:
                    user = conn.execute(query).fetchone()  # type: ignore[arg-type]
            except psycopg.Error as exc:
                return render_template(
                    "message.html", message="Erreur SQL", details=str(exc), level="error"
                ), 500
            if user:
                result, level = (
                    f"Connecté en tant que : {user['username']} ({user['role']})",
                    "success",
                )
            else:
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

    @app.get("/search")
    def search() -> tuple[str, int]:
        q = request.args.get("q", "")
        rows: list[tuple[object, ...]] = []
        error = None
        # VULNERABLE: string concatenation, UNION-able, errors displayed.
        query = f"SELECT id, name, price FROM products WHERE name ILIKE '%{q}%' ORDER BY id"
        try:
            with connect(config.database_url) as conn:
                rows = [tuple(r.values()) for r in conn.execute(query).fetchall()]  # type: ignore[arg-type]
        except psycopg.Error as exc:
            error = f"Erreur SQL : {exc}"
        return render_template("vuln_search.html", q=q, rows=rows, error=error), (500 if error else 200)

    return app
