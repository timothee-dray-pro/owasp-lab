"""HTTP helpers: guarded session and minimal HTML parsing (stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin

import requests

from shared.targets import ensure_allowed

USER_AGENT = "owasp-lab-redteam/1.0 (+educational; lab targets only)"


class GuardedSession(requests.Session):
    """``requests.Session`` that re-checks the allow-list on every request.

    Redirects are not followed automatically, so a lab page cannot bounce the
    tool towards a host outside the allow-list.
    """

    def __init__(self, i_own_this_target: bool = False, timeout: float = 10.0) -> None:
        super().__init__()
        self.i_own_this_target = i_own_this_target
        self.timeout = timeout
        self.headers["User-Agent"] = USER_AGENT

    def request(
        self, method: str | bytes, url: str | bytes, *args: object, **kwargs: object
    ) -> requests.Response:
        target = url.decode() if isinstance(url, bytes) else url
        ensure_allowed(target, self.i_own_this_target)
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        return super().request(method, target, *args, **kwargs)  # type: ignore[arg-type]


@dataclass
class Form:
    action: str
    method: str
    inputs: dict[str, str] = field(default_factory=dict)

    def has_csrf_token(self) -> bool:
        return any("csrf" in name.lower() for name in self.inputs)


class PageParser(HTMLParser):
    """Collect links and forms of an HTML page."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        if tag == "a" and values.get("href"):
            self.links.append(urljoin(self.base_url, values["href"]))
        elif tag == "form":
            self._form = Form(
                action=urljoin(self.base_url, values.get("action") or self.base_url),
                method=(values.get("method") or "get").lower(),
            )
            self.forms.append(self._form)
        elif tag in {"input", "textarea", "select"} and self._form is not None and values.get("name"):
            self._form.inputs[values["name"]] = values.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def parse_page(url: str, html: str) -> PageParser:
    parser = PageParser(url)
    parser.feed(html)
    return parser


def csrf_token(html: str, url: str = "") -> tuple[str, str] | None:
    """Return ``(field_name, value)`` of the first CSRF field of the page, if any."""
    for form in parse_page(url, html).forms:
        for name, value in form.inputs.items():
            if "csrf" in name.lower():
                return name, value
    return None
