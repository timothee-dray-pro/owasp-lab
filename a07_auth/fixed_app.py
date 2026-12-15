"""A07 Identification and Authentication Failures — FIXED version.

* ``/login`` and ``/api/token``: 3 attempts per IP per 60 s, then ``429``;
  every failure is logged as a security event (fed to the collector);
* JWTs are signed with a secret from the environment and verified with an
  explicit algorithm allow-list (``HS256``), audience, issuer and expiry.
"""

from __future__ import annotations

import time
from typing import Any

import bcrypt
import jwt
from flask import Flask, jsonify, render_template, request, url_for
from werkzeug.wrappers import Response

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

MAX_ATTEMPTS = 3
WINDOW_SECONDS = 60
TOKEN_TTL_SECONDS = 900
AUDIENCE = "owasp-lab-api"
ISSUER = "owasp-lab/a07"


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a07", "fixed", "A07 — Authentification (corrigé)", config)
    security = SecurityMiddleware(app)
    rounds = config.bcrypt_rounds
    users = {
        "admin": (bcrypt.hashpw(b"letmein", bcrypt.gensalt(rounds)), "admin"),
        "alice": (bcrypt.hashpw(b"sunshine", bcrypt.gensalt(rounds)), "user"),
    }
    dummy = bcrypt.hashpw(b"dummy", bcrypt.gensalt(rounds))

    def check(username: str, password: str) -> str | None:
        stored, role = users.get(username, (dummy, None))
        if bcrypt.checkpw(password.encode(), stored) and role:
            security.event("auth_success", username=username)
            return role
        security.event("auth_failure", status=403, username=username)
        return None

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="3 tentatives par IP et par minute, JWT signé et vérifié.",
            links=[("Connexion", url_for("login")), ("API : profil", url_for("api_me"))],
        )

    @app.route("/login", methods=["GET", "POST"])
    @security.rate_limit("a07-login", MAX_ATTEMPTS, WINDOW_SECONDS)
    def login() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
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
    @security.csrf_exempt
    @security.rate_limit("a07-api-token", MAX_ATTEMPTS, WINDOW_SECONDS)
    def api_token() -> tuple[Response, int]:
        body = request.get_json(silent=True) or {}
        role = check(str(body.get("username", "")), str(body.get("password", "")))
        if role is None:
            return jsonify(error="invalid credentials"), 401
        now = int(time.time())
        token = jwt.encode(
            {
                "sub": body["username"],
                "role": role,
                "iat": now,
                "exp": now + TOKEN_TTL_SECONDS,
                "aud": AUDIENCE,
                "iss": ISSUER,
            },
            config.jwt_secret,
            algorithm="HS256",
        )
        return jsonify(token=token), 200

    def claims() -> dict[str, Any] | None:
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        try:
            return jwt.decode(
                header[7:],
                config.jwt_secret,
                algorithms=["HS256"],  # FIX: explicit allow-list, "none" is refused
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as exc:
            security.event("token_rejected", status=401, reason=type(exc).__name__)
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
