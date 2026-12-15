"""A04 Insecure Design — FIXED version.

The reset flow is redesigned:
* 128-bit token from ``secrets.token_urlsafe(16)`` (brute force is out of reach);
* only a SHA-256 of the token is stored server side;
* 5-minute expiry, single use, constant-time comparison;
* defense in depth: attempts are rate limited and logged.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass

from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

TOKEN_TTL_SECONDS = 300


@dataclass
class PendingReset:
    token_sha256: str
    expires_at: float


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a04", "fixed", "A04 — Conception (corrigé)", config)
    security = SecurityMiddleware(app)
    accounts = {"admin": "supersecret", "alice": "sunshine"}
    pending: dict[str, PendingReset] = {}
    mailbox: dict[str, list[str]] = {}
    lock = threading.Lock()

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Jeton de 128 bits, expiration 5 min, usage unique.",
            links=[
                ("Demander une réinitialisation", url_for("reset_request")),
                ("Confirmer avec le jeton", url_for("reset_confirm")),
                ("Boîte mail simulée d'alice", url_for("inbox", user="alice")),
            ],
        )

    @app.route("/reset-request", methods=["GET", "POST"])
    @security.rate_limit("a04-request", max_requests=5, window_seconds=60)
    def reset_request() -> str:
        result = None
        if request.method == "POST":
            username = request.form.get("username", "")
            if username in accounts:
                token = secrets.token_urlsafe(16)
                with lock:
                    pending[username] = PendingReset(_digest(token), time.time() + TOKEN_TTL_SECONDS)
                    mailbox.setdefault(username, []).append(f"Ton lien : /reset-confirm?token={token}")
            # Same answer whether the account exists or not (no user enumeration).
            result = "Si le compte existe, un code a été envoyé par email."
        return render_template(
            "form.html",
            action=url_for("reset_request"),
            fields=[{"name": "username", "label": "Utilisateur"}],
            submit="Recevoir un code",
            result=result,
        )

    @app.route("/reset-confirm", methods=["GET", "POST"])
    @security.rate_limit("a04-confirm", max_requests=5, window_seconds=60)
    def reset_confirm() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
            token = request.form.get("token", "")
            with lock:
                entry = pending.get(username)
                valid = (
                    entry is not None
                    and time.time() <= entry.expires_at
                    and hmac.compare_digest(entry.token_sha256, _digest(token))
                )
                if valid:
                    del pending[username]  # single use
                    accounts[username] = request.form.get("new_password", "")
            if valid:
                result, level = f"Mot de passe de {username} modifié.", "success"
            else:
                security.event("token_rejected", status=403, username=username)
                result, status = "Code invalide ou expiré.", 403
        return render_template(
            "form.html",
            action=url_for("reset_confirm"),
            fields=[
                {"name": "username", "label": "Utilisateur"},
                {"name": "token", "label": "Code reçu", "value": request.args.get("token", "")},
                {"name": "new_password", "label": "Nouveau mot de passe", "type": "password"},
            ],
            submit="Changer le mot de passe",
            result=result,
            result_level=level,
        ), status

    @app.get("/inbox")
    def inbox() -> str:
        user = request.args.get("user", "alice")
        return render_template(
            "table.html",
            intro=f"Boîte mail simulée de {user}",
            columns=["Message"],
            rows=[[m] for m in mailbox.get(user, [])],
        )

    return app
