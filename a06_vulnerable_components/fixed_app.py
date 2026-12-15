"""A06 Vulnerable and Outdated Components — FIXED version.

Same code, patched component: PyYAML 6.0.5 (pinned in ``requirements.txt``)
rejects ``!!python/object/new`` in ``FullLoader``. ``pip-audit`` reports no
known vulnerability for the main requirements, while it flags CVE-2020-14343
in ``requirements-vuln.txt`` (see the CI workflow and the module README).
"""

from __future__ import annotations

import yaml
from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

SAMPLE = "theme: sombre\nlangue: fr\nnotifications: true\n"
MAX_DOCUMENT_BYTES = 10_000


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a06", "fixed", "A06 — Composants (corrigé)", config)
    security = SecurityMiddleware(app)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Même fonctionnalité, dépendance à jour et auditée.",
            links=[
                ("Importer une configuration", url_for("import_config")),
                ("Composants utilisés", url_for("about")),
            ],
        )

    @app.get("/about")
    def about() -> str:
        return render_template(
            "table.html",
            intro="Composants tiers",
            columns=["Composant", "Version"],
            rows=[["PyYAML", yaml.__version__]],
        )

    @app.route("/import", methods=["GET", "POST"])
    def import_config() -> str:
        result, level = None, "info"
        if request.method == "POST":
            document = request.form.get("config", "")[:MAX_DOCUMENT_BYTES]
            try:
                # Same call as the vulnerable version: upgrading the component is the fix.
                parsed = yaml.load(document, Loader=yaml.FullLoader)  # noqa: S506
                result, level = f"Configuration importée : {parsed!r}", "success"
            except yaml.YAMLError:
                security.event("integrity_failure", status=200, reason="rejected YAML tag")
                result, level = "Document refusé : type YAML non autorisé.", "error"
        return render_template(
            "form.html",
            action=url_for("import_config"),
            fields=[{"name": "config", "label": "Fichier YAML", "type": "textarea", "value": SAMPLE}],
            submit="Importer",
            result=result,
            result_level=level,
        )

    return app
