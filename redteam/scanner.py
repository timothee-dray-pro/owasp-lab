"""Passive/light active scanner for the lab.

Checks, on every page reachable from the start URL (same origin and path prefix):
missing security headers, weak session cookies, reachable admin/debug routes,
POST forms without CSRF token, and reflected parameters (XSS hint).
"""

from __future__ import annotations

from collections import deque
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from redteam.http import Form, GuardedSession, parse_page
from redteam.report import Finding, Report

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": "medium",
    "X-Frame-Options": "low",
    "X-Content-Type-Options": "low",
    "Strict-Transport-Security": "low",
    "Referrer-Policy": "info",
}
ADMIN_PATHS = (
    "admin",
    "admin?role=admin",
    "console",
    "debug",
    "audit",
    "leak",
    ".env",
    "config",
    "api/admin",
)
REFLECTION_MARKER = 'rtm"<x9>'


def _set_cookie_headers(response: requests.Response) -> list[str]:
    raw = getattr(response.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    header = response.headers.get("Set-Cookie")
    return [header] if header else []


def check_headers(report: Report, url: str, response: requests.Response) -> None:
    for header, severity in SECURITY_HEADERS.items():
        if header not in response.headers:
            report.add(Finding("headers", severity, f"En-tête {header} absent", url))  # type: ignore[arg-type]
    for name in ("X-Powered-By", "Server"):
        value = response.headers.get(name, "")
        if any(ch.isdigit() for ch in value):
            report.add(Finding("disclosure", "low", f"Version divulguée ({name})", url, value))


def check_cookies(report: Report, url: str, response: requests.Response) -> None:
    for header in _set_cookie_headers(response):
        name = header.split("=", 1)[0].strip()
        flags = header.lower()
        missing = [
            flag
            for flag, token in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
            if token not in flags
        ]
        if missing:
            severity = "medium" if "HttpOnly" in missing else "low"
            report.add(Finding("cookies", severity, f"Cookie {name} sans {', '.join(missing)}", url, header))  # type: ignore[arg-type]


def check_forms(report: Report, url: str, forms: list[Form]) -> None:
    for form in forms:
        if form.method == "post" and not form.has_csrf_token():
            report.add(
                Finding(
                    "csrf",
                    "medium",
                    "Formulaire POST sans jeton CSRF",
                    form.action,
                    f"champs : {', '.join(form.inputs)}",
                )
            )


def check_reflection(report: Report, session: GuardedSession, url: str, params: dict[str, str]) -> None:
    parts = urlsplit(url)
    for name in params:
        probe = {**params, name: REFLECTION_MARKER}
        probe_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(probe), ""))
        try:
            body = session.get(probe_url).text
        except requests.RequestException:
            continue
        if REFLECTION_MARKER in body:
            report.add(
                Finding(
                    "xss",
                    "high",
                    f"Paramètre « {name} » réfléchi sans échappement",
                    parts.path,
                    f"{name}={REFLECTION_MARKER}",
                )
            )


def check_admin_routes(report: Report, session: GuardedSession, base: str) -> None:
    for path in ADMIN_PATHS:
        url = base.rstrip("/") + "/" + path
        try:
            response = session.get(url)
        except requests.RequestException:
            continue
        if response.status_code == 200:
            report.add(
                Finding(
                    "exposure",
                    "high",
                    f"Route sensible accessible sans authentification : /{path}",
                    url,
                    f"HTTP 200, {len(response.content)} octets",
                )
            )


def scan(target: str, i_own_this_target: bool = False, max_pages: int = 40) -> Report:
    session = GuardedSession(i_own_this_target)
    report = Report("scanner", target)
    start = urlsplit(target)
    prefix = start.path if start.path.endswith("/") else start.path.rsplit("/", 1)[0] + "/"
    queue: deque[str] = deque([target])
    seen: set[str] = set()
    tested_params: set[tuple[str, str]] = set()

    while queue and len(seen) < max_pages:
        url = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            response = session.get(url)
        except requests.RequestException as exc:
            report.notes.append(f"{url} : {exc.__class__.__name__}")
            continue
        # Header and cookie findings are reported once per scanned application (prefix).
        check_headers(report, prefix, response)
        check_cookies(report, prefix, response)
        if "text/html" not in response.headers.get("Content-Type", ""):
            continue
        page = parse_page(url, response.text)
        check_forms(report, url, page.forms)

        candidates: list[tuple[str, dict[str, str]]] = []
        query = dict(parse_qsl(urlsplit(url).query))
        if query:
            candidates.append((url, query))
        candidates += [(f.action, f.inputs) for f in page.forms if f.method == "get" and f.inputs]
        for action, params in candidates:
            key = (urlsplit(action).path, ",".join(sorted(params)))
            if key not in tested_params:
                tested_params.add(key)
                check_reflection(report, session, action, params)

        for link in page.links:
            parts = urlsplit(link)
            if parts.netloc == start.netloc and parts.path.startswith(prefix):
                queue.append(urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, "")))

    check_admin_routes(report, session, f"{start.scheme}://{start.netloc}{prefix}")
    report.notes.append(f"{len(seen)} page(s) analysée(s)")
    return report
