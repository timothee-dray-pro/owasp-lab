"""A07 Identification and Authentication Failures — VULNERABLE version.

* ``/login`` accepts unlimited attempts (CWE-307): a wordlist finds the password;
* the JSON API decodes JWTs *without verifying the signature* (CWE-347): a token
  with ``"alg": "none"`` and ``"role": "admin"`` is accepted.
"""

from __future__ import annotations

import time
from typing import Any

import bcrypt
import jwt
from flask import Flask, jsonify, render_template, request, url_for
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.web import create_lab_app

JWT_SECRET = "secret"  # VULNERABLE: weak, hard-coded (and not even checked below)


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a07", "vuln", "A07 — Authentification (vulnérable)", config)
    rounds = config.bcrypt_rounds
    users = {
        "admin": (bcrypt.hashpw(b"letmein", bcrypt.gensalt(rounds)), "admin"),
        "alice": (bcrypt.hashpw(b"sunshine", bcrypt.gensalt(rounds)), "user"),
    }

    def check(username: str, password: str) -> str | None:
        entry = users.get(username)
        if entry and bcrypt.checkpw(password.encode(), entry[0]):
            return entry[1]
        return None

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Formulaire sans limite de tentatives et API JWT (POST /api/token, GET /api/admin).",
            links=[("Connexion", url_for("login")), ("API : profil", url_for("api_me"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
            # VULNERABLE: no attempt counter, no delay, no lockout, no logging.
            if check(username, request.form.get("password", "")):
                result, level = f"Connecté en tant que {username}", "success"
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

    @app.post("/api/token")
    def api_token() -> tuple[Response, int]:
        body = request.get_json(silent=True) or {}
        role = check(str(body.get("username", "")), str(body.get("password", "")))
        if role is None:
            return jsonify(error="invalid credentials"), 401
        token = jwt.encode(
            {"sub": body["username"], "role": role, "iat": int(time.time())}, JWT_SECRET, "HS256"
        )
        return jsonify(token=token), 200

    def claims() -> dict[str, Any] | None:
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        try:
            # VULNERABLE: the signature (and the algorithm) are never verified.
            return jwt.decode(header[7:], options={"verify_signature": False})
        except jwt.PyJWTError:
            return None

    @app.get("/api/me")
    def api_me() -> tuple[Response, int]:
        data = claims()
        return (jsonify(data), 200) if data else (jsonify(error="unauthenticated"), 401)

    @app.get("/api/admin")
    def api_admin() -> tuple[Response, int]:
        data = claims()
        if data and data.get("role") == "admin":
            return jsonify(message="Zone admin de l'API", users=sorted(users)), 200
        return jsonify(error="forbidden"), 403

    return app
