"""Fake internal service reachable only from inside the lab (target of A10 SSRF).

It mimics a cloud metadata endpoint. In Docker it listens on 127.0.0.1 inside the
``lab-flask`` container and is never published on the host: only an SSRF in the
lab can reach it.
"""

from __future__ import annotations

from flask import Flask, jsonify
from werkzeug.wrappers import Response

FAKE_CREDENTIALS = {
    "AccessKeyId": "LAB-FAKE-ACCESS-KEY",
    "SecretAccessKey": "lab-fake-secret-not-a-real-key",
    "Token": "lab-fake-session-token",
    "Note": "Identifiants fictifs du lab, sans aucune valeur.",
}


def create_app() -> Flask:
    app = Flask(__name__)

    @app.get("/")
    def index() -> str:
        return "internal-metadata-service\nlatest/meta-data/\n"

    @app.get("/latest/meta-data/")
    def meta() -> str:
        return "hostname\niam/security-credentials/lab-role\n"

    @app.get("/latest/meta-data/iam/security-credentials/lab-role")
    def credentials() -> Response:
        return jsonify(FAKE_CREDENTIALS)

    return app
