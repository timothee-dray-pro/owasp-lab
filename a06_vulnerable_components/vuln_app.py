"""A06 Vulnerable and Outdated Components — VULNERABLE version (CWE-1104).

The feature "import a YAML configuration" relies on PyYAML 5.3.1. Its
``FullLoader`` was documented as safe for untrusted input at the time, but
CVE-2020-14343 lets ``!!python/object/new`` call arbitrary functions: any user
who can upload a configuration runs code on the server.

The legacy package is loaded from ``vuln_vendor/`` under the name
``vuln_yaml`` so that it never replaces the patched PyYAML of the lab.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.web import create_lab_app

VENDOR = Path(__file__).resolve().parent / "vuln_vendor" / "yaml"


def load_legacy_yaml() -> ModuleType | None:
    if "vuln_yaml" in sys.modules:
        return sys.modules["vuln_yaml"]
    if not (VENDOR / "__init__.py").exists():
        return None
    spec = importlib.util.spec_from_file_location(
        "vuln_yaml", VENDOR / "__init__.py", submodule_search_locations=[str(VENDOR)]
    )
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules["vuln_yaml"] = module
    spec.loader.exec_module(module)
    return module


SAMPLE = "theme: sombre\nlangue: fr\nnotifications: true\n"


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a06", "vuln", "A06 — Composants (vulnérable)", config)
    yaml = load_legacy_yaml()

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Import de préférences au format YAML, avec une bibliothèque de 2020.",
            links=[
                ("Importer une configuration", url_for("import_config")),
                ("Composants utilisés", url_for("about")),
            ],
        )

    @app.get("/about")
    def about() -> tuple[str, int]:
        version = getattr(yaml, "__version__", "non installé")
        return render_template(
            "table.html",
            intro="Composants tiers (empreinte visible, comme dans un en-tête ou un fichier de licences)",
            columns=["Composant", "Version"],
            rows=[["PyYAML", version]],
        ), 200

    @app.route("/import", methods=["GET", "POST"])
    def import_config() -> tuple[str, int]:
        if yaml is None:
            return render_template(
                "message.html",
                heading="Dépendance obsolète non installée",
                message="Lance : python -m a06_vulnerable_components.vuln_install",
                level="warn",
            ), 503
        result, level = None, "info"
        if request.method == "POST":
            document = request.form.get("config", "")
            try:
                # The call matches the PyYAML 5.x docs; the flaw is in the component itself.
                parsed = yaml.load(document, Loader=yaml.FullLoader)
                result, level = f"Configuration importée : {parsed!r}", "success"
            except yaml.YAMLError as exc:
                result, level = f"YAML invalide : {exc}", "error"
        return render_template(
            "form.html",
            action=url_for("import_config"),
            fields=[{"name": "config", "label": "Fichier YAML", "type": "textarea", "value": SAMPLE}],
            submit="Importer",
            result=result,
            result_level=level,
        ), 200

    return app
