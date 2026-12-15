"""A01 Broken Access Control — FIXED version.

* the role is read from the server-side signed session, set at login from the database;
* a user can only read their own profile (admins may read any profile);
* the session key comes from the environment; every denial is logged as an event.
"""

from __future__ import annotations

import bcrypt
from flask import Flask, redirect, render_template, request, session, url_for
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.db import connect
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a01", "fixed", "A01 — Contrôle d'accès (corrigé)", config)
    security = SecurityMiddleware(app)

    def deny(reason: str, status: int = 403) -> tuple[str, int]:
        security.event("access_denied", status=status, reason=reason)
        return render_template("message.html", message="Accès refusé.", level="error"), status

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Même parcours que la version vulnérable : les contrôles sont faits côté serveur.",
            links=[
                ("Connexion", url_for("login")),
                ("Mon profil", url_for("profile")),
                ("Panel admin", url_for("admin")),
            ],
        )

    @app.route("/login", methods=["GET", "POST"])
    @security.rate_limit("a01-login", max_requests=10, window_seconds=60)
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
                session.clear()  # prevent session fixation
                session.update(user_id=user["id"], username=user["username"], role=user["role"])
                security.event("auth_success", status=302, username=username)
                return redirect(url_for("profile"))
            security.event("auth_failure", status=200, username=username)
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
            return deny("not authenticated", 401)
        own_id: int = session["user_id"]
        requested = request.args.get("id", type=int, default=own_id)
        # FIX: object-level authorization, decided from the session only.
        if requested != own_id and session.get("role") != "admin":
            return deny(f"profile {requested} requested by user {own_id}")
        with connect(config.database_url) as conn:
            row = conn.execute(
                "SELECT u.username, u.email, p.full_name, p.phone, p.notes "
                "FROM users u JOIN profiles p ON p.user_id = u.id WHERE u.id = %s",
                (requested,),
            ).fetchone()
        if row is None:
            return render_template("message.html", message="Profil introuvable.", level="error"), 404
        return render_template(
            "table.html",
            intro="Mon profil",
            columns=["Utilisateur", "Email", "Nom", "Téléphone", "Notes"],
            rows=[list(row.values())],
        )

    @app.get("/admin")
    def admin() -> tuple[str, int] | str:
        # FIX: the role comes from the signed server-side session, never from the request.
        if session.get("role") != "admin":
            return deny("admin panel without admin role")
        with connect(config.database_url) as conn:
            users = conn.execute("SELECT id, username, role, email FROM users ORDER BY id").fetchall()
        return render_template(
            "table.html",
            intro=f"Panel admin — bienvenue {session['username']}",
            columns=["id", "Utilisateur", "Rôle", "Email"],
            rows=[list(u.values()) for u in users],
        )

    @app.get("/logout")
    def logout() -> Response:
        session.clear()
        return redirect(url_for("home"))

    return app
