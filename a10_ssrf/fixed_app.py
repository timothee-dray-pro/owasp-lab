"""A10 Server-Side Request Forgery — FIXED version.

Defense in depth before any outbound request:
1. scheme limited to ``http``/``https``;
2. host name in an explicit allow-list;
3. every resolved address must be public (no loopback, private, link-local,
   reserved or multicast range — this also stops ``2130706433``, ``[::1]``,
   ``example.com@127.0.0.1`` and similar tricks);
4. redirects are not followed, the response size and duration are bounded.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

import requests
from flask import Flask, render_template, request, url_for

from shared.config import LabConfig
from shared.security_middleware import SecurityMiddleware
from shared.web import create_lab_app

ALLOWED_HOSTS = frozenset({"example.com", "www.example.com"})
MAX_BODY = 5000


class BlockedURLError(ValueError):
    pass


def validate_url(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"}:
        raise BlockedURLError(f"schéma interdit : {parts.scheme or 'aucun'}")
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise BlockedURLError(f"hôte hors liste blanche : {host or 'aucun'}")
    try:
        infos = socket.getaddrinfo(host, parts.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise BlockedURLError("résolution DNS impossible") from exc
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if not address.is_global:
            raise BlockedURLError(f"adresse interne refusée : {address}")
    return url


def create_app(config: LabConfig) -> Flask:
    app = create_lab_app(__name__, "a10", "fixed", "A10 — SSRF (corrigé)", config)
    security = SecurityMiddleware(app)

    @app.get("/")
    def home() -> str:
        return render_template(
            "module_home.html",
            summary="Aperçu d'URL limité aux domaines autorisés et aux adresses publiques.",
            links=[("Aperçu d'URL", url_for("fetch"))],
        )

    @app.get("/fetch")
    def fetch() -> tuple[str, int]:
        url = request.args.get("url")
        result, level, status = None, "info", 200
        if url:
            try:
                validate_url(url)
                security.event("outbound_request", url=url)
                response = requests.get(url, timeout=3, allow_redirects=False, stream=True)
                result = response.raw.read(MAX_BODY, decode_content=True).decode("utf-8", "replace")
                level = "success"
            except BlockedURLError as exc:
                security.event("ssrf_blocked", status=403, url=url, reason=str(exc))
                result, level, status = f"Requête refusée : {exc}", "error", 403
            except requests.RequestException:
                result, level, status = "Erreur réseau.", "error", 502
        return render_template(
            "form.html",
            method="get",
            action=url_for("fetch"),
            fields=[
                {
                    "name": "url",
                    "label": "URL à prévisualiser",
                    "value": url or "https://example.com",
                }
            ],
            submit="Prévisualiser",
            result=result,
            result_level=level,
        ), status

    return app
