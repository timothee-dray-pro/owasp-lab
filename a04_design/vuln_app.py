"""A04 Insecure Design — VULNERABLE version (CWE-330, CWE-640).

The password reset *design* is broken, whatever the code quality:
* 4-digit token (9 000 possibilities) from a non-cryptographic PRNG;
* no expiry, no single use, no attempt limit.
"""

from __future__ import annotations

import random
import threading

from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.web import create_lab_app


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a04", "vuln", "A04 — Conception (vulnérable)", config)
    accounts = {"admin": "supersecret", "alice": "sunshine"}
    reset_tokens: dict[str, str] = {}
    mailbox: dict[str, list[str]] = {}
    lock = threading.Lock()

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Réinitialisation de mot de passe par jeton envoyé « par email ».",
            links=[
                ("Demander une réinitialisation", url_for("reset_request")),
                ("Confirmer avec le jeton", url_for("reset_confirm")),
                ("Boîte mail simulée d'alice", url_for("inbox", user="alice")),
            ],
        )

    @app.route("/reset-request", methods=["GET", "POST"])
    def reset_request() -> str:
        result = None
        if request.method == "POST":
            username = request.form.get("username", "")
            if username in accounts:
                token = str(random.randint(1000, 9999))  # VULNERABLE: tiny, predictable space
                with lock:
                    reset_tokens[username] = token  # VULNERABLE: never expires
                    mailbox.setdefault(username, []).append(f"Ton code de réinitialisation : {token}")
            result = "Si le compte existe, un code a été envoyé par email."
        return render_template(
            "form.html",
            action=url_for("reset_request"),
            fields=[{"name": "username", "label": "Utilisateur"}],
            submit="Recevoir un code",
            result=result,
        )

    @app.route("/reset-confirm", methods=["GET", "POST"])
    def reset_confirm() -> tuple[str, int]:
        result, level, status = None, "error", 200
        if request.method == "POST":
            username = request.form.get("username", "")
            token = request.form.get("token", "")
            new_password = request.form.get("new_password", "")
            # VULNERABLE: unlimited attempts, token reusable after success.
            if username in reset_tokens and reset_tokens[username] == token:
                accounts[username] = new_password
                result, level = f"Mot de passe de {username} modifié.", "success"
            else:
                result, status = "Code invalide.", 403
        return render_template(
            "form.html",
            action=url_for("reset_confirm"),
            fields=[
                {"name": "username", "label": "Utilisateur"},
                {"name": "token", "label": "Code reçu"},
                {"name": "new_password", "label": "Nouveau mot de passe", "type": "password"},
            ],
            submit="Changer le mot de passe",
            result=result,
            result_level=level,
        ), status

    @app.get("/inbox")
    def inbox() -> str:
        """Simulated mailbox of the *victim* (lab only, shows what the victim receives)."""
        user = request.args.get("user", "alice")
        return render_template(
            "table.html",
            intro=f"Boîte mail simulée de {user}",
            columns=["Message"],
            rows=[[m] for m in mailbox.get(user, [])],
        )

    return app
