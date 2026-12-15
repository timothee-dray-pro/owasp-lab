"""Factory and helpers common to every Flask application of the lab.

Each OWASP module ships two applications built by :func:`create_lab_app`:
``vuln`` (deliberately broken) and ``fixed``. They share the HTML layout, which
shows the mandatory warning banner, and use distinct session cookie names so
that the sixteen applications mounted on the same host never collide.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from flask import Flask, request
from jinja2 import ChoiceLoader, FileSystemLoader

from shared.config import LabConfig
from shared.events import EventType, SecurityEvent, get_emitter

Variant = Literal["vuln", "fixed"]

SHARED_TEMPLATES = Path(__file__).parent / "templates"

BANNERS: dict[Variant, str] = {
    "vuln": "LAB VULNÉRABLE — NE PAS DÉPLOYER",
    "fixed": "VERSION CORRIGÉE — lab pédagogique, NE PAS DÉPLOYER",
}


def create_lab_app(
    import_name: str,
    module: str,
    variant: Variant,
    title: str,
    config: LabConfig,
) -> Flask:
    """Build a Flask app with the shared layout, banner and per-app cookie name."""
    module_dir = Path(__import__(import_name, fromlist=["_"]).__file__ or ".").parent
    app = Flask(import_name, template_folder=None, static_folder=None)
    app.jinja_loader = ChoiceLoader(
        [FileSystemLoader(str(module_dir / "templates")), FileSystemLoader(str(SHARED_TEMPLATES))]
    )
    app.config.update(
        LAB_CONFIG=config,
        LAB_MODULE=module,
        LAB_VARIANT=variant,
        SESSION_COOKIE_NAME=f"{module}_{variant}_session",
    )
    if variant == "fixed":
        app.secret_key = config.secret_key

    @app.context_processor
    def inject_layout() -> dict[str, Any]:
        return {
            "lab_banner": BANNERS[variant],
            "lab_variant": variant,
            "lab_module": module,
            "lab_title": title,
            "base_path": request.script_root,
        }

    return app


def client_ip() -> str:
    """Peer address as seen by the server (proxy headers are not trusted)."""
    return request.remote_addr or "unknown"


def emit(event_type: EventType, status: int | None = None, **details: Any) -> None:
    """Emit a security event about the current request."""
    from flask import current_app

    get_emitter().emit(
        SecurityEvent(
            type=event_type,
            ip=client_ip(),
            module=current_app.config["LAB_MODULE"],
            variant=current_app.config["LAB_VARIANT"],
            path=request.path,
            method=request.method,
            status=status,
            details=details,
        )
    )
