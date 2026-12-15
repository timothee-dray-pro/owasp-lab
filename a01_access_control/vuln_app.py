"""A01 Broken Access Control — VULNERABLE version (CWE-284, CWE-639).

Flaws, on purpose:
* ``/admin`` trusts a ``role`` query parameter sent by the client;
* ``/profile?id=N`` returns any profile: no ownership check (IDOR);
* the session is signed with a hard-coded, guessable key.
"""

from __future__ import annotations

import bcrypt
from flask import Flask, redirect, render_template, request, session, url_for
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.db import connect
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a01", "vuln", "A01 — Contrôle d'accès (vulnérable)", config)
    app.secret_key = "cle-secrete-tres-longue"  # hard-coded secret (kept from v0)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Connecte-toi avec alice / sunshine puis essaie d'accéder à l'admin.",
            links=[
                ("Connexion", url_for("login")),
                ("Mon profil", url_for("profile", id=session.get("user_id", 2))),
                ("Panel admin", url_for("admin")),
            ],
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> str | Response:
        result = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            with connect(config.database_url) as conn:
                user = conn.execute(
                    "SELECT id, username, role, password_bcrypt FROM users WHERE username = %s",
                    (username,),
                ).fetchone()
            if user and bcrypt.checkpw(password.encode(), user["password_bcrypt"].encode()):
                session.update(user_id=user["id"], username=user["username"], role=user["role"])
                return redirect(url_for("profile", id=user["id"]))
            result = "Identifiants invalides."
        return render_template(
            "form.html",
            action=url_for("login"),
            fields=[
                {"name": "username", "label": "Utilisateur"},
                {"name": "password", "label": "Mot de passe", "type": "password"},
            ],
            submit="Se connecter",
            result=result,
            result_level="error",
        )

    @app.get("/profile")
    def profile() -> tuple[str, int] | str:
        if "user_id" not in session:
            return render_template("message.html", message="Connexion requise.", level="error"), 401
        # VULNERABLE: the id comes from the client and is never compared to the session.
        profile_id = request.args.get("id", type=int, default=session["user_id"])
        with connect(config.database_url) as conn:
            row = conn.execute(
                "SELECT u.username, u.email, p.full_name, p.phone, p.notes "
                "FROM users u JOIN profiles p ON p.user_id = u.id WHERE u.id = %s",
                (profile_id,),
            ).fetchone()
        if row is None:
            return render_template("message.html", message="Profil introuvable.", level="error"), 404
        return render_template(
            "table.html",
            intro=f"Profil n°{profile_id}",
            columns=["Utilisateur", "Email", "Nom", "Téléphone", "Notes"],
            rows=[list(row.values())],
        )

    @app.get("/admin")
    def admin() -> tuple[str, int] | str:
        # VULNERABLE: the authorization decision is taken from the URL.
        if request.args.get("role") == "admin":
            with connect(config.database_url) as conn:
                users = conn.execute("SELECT id, username, role, email FROM users ORDER BY id").fetchall()
            return render_template(
                "table.html",
                intro="Panel admin — données sensibles",
                columns=["id", "Utilisateur", "Rôle", "Email"],
                rows=[list(u.values()) for u in users],
            )
        return render_template("message.html", message="Accès refusé.", level="error"), 403

    @app.get("/logout")
    def logout() -> Response:
        session.clear()
        return redirect(url_for("home"))

    return app
