"""Behaviour of the four tools against the live lab (vulnerable vs fixed)."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest
from flask import Flask, request
from werkzeug.serving import make_server

from redteam.bruteforce import BruteforceConfig, bruteforce
from redteam.cli import run
from redteam.http import csrf_token, parse_page
from redteam.report import Finding, Report
from redteam.scanner import scan
from redteam.sqli_probe import ProbeConfig
from redteam.sqli_probe import probe as sqli_probe
from redteam.ssrf_probe import SsrfConfig
from redteam.ssrf_probe import probe as ssrf_probe
from tests.conftest import Lab

WORDS = [
    w
    for w in (Path(__file__).resolve().parents[1] / "wordlists" / "common-passwords.txt")
    .read_text(encoding="utf-8")
    .splitlines()
    if w
]


def categories(report: Report) -> set[str]:
    return {f.category for f in report.findings}


def test_scanner_finds_issues_on_vulnerable_and_few_on_fixed(lab: Lab, database: str) -> None:
    vuln = scan(f"{lab.url}/a01/vuln/")
    fixed = scan(f"{lab.url}/a01/fixed/")
    assert {"headers", "csrf", "exposure"} <= categories(vuln)
    assert not ({"headers", "csrf", "exposure", "xss"} & categories(fixed))


def test_scanner_detects_reflected_parameter(lab: Lab, database: str) -> None:
    assert "xss" in categories(scan(f"{lab.url}/a03/vuln/"))
    assert "xss" not in categories(scan(f"{lab.url}/a03/fixed/"))


def test_scanner_flags_weak_cookies(lab: Lab) -> None:
    report = scan(f"{lab.url}/a08/vuln/")
    assert "headers" in categories(report)


def test_bruteforce_finds_password_without_rate_limit(lab: Lab) -> None:
    report = bruteforce(BruteforceConfig(url=f"{lab.url}/a07/vuln/login", username="admin", passwords=WORDS))
    assert [f.evidence for f in report.findings] == ["admin:letmein"]


def test_bruteforce_stops_on_429(lab: Lab) -> None:
    report = bruteforce(BruteforceConfig(url=f"{lab.url}/a07/fixed/login", username="admin", passwords=WORDS))
    assert categories(report) == {"rate-limit"}


def test_bruteforce_wait_mode_bypasses_rate_limit_with_delays() -> None:
    """Demonstration: honouring Retry-After eventually finds the password."""
    app = Flask(__name__)
    hits: list[int] = []

    @app.route("/login", methods=["GET", "POST"])
    def login() -> tuple[str, int, dict[str, str]] | tuple[str, int]:
        if request.method == "GET":
            return "<form method=post><input name=username><input name=password></form>", 200
        hits.append(1)
        if len(hits) % 3 == 0 and not request.headers.get("X-Retried"):
            return "slow down", 429, {"Retry-After": "1"}
        ok = request.form["password"] == "letmein"
        return ("Connecté", 200) if ok else ("refusé", 403)

    server = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    slept: list[float] = []
    try:
        report = bruteforce(
            BruteforceConfig(
                url=f"http://127.0.0.1:{server.server_port}/login",
                username="admin",
                passwords=WORDS,
                on_429="wait",
                delay=0.5,
            ),
            sleep=slept.append,
        )
    finally:
        server.shutdown()
    assert any(f.category == "credentials" for f in report.findings)
    assert 1.0 in slept and 0.5 in slept


def test_sqli_probe_classifies_vulnerable_search(lab: Lab, database: str) -> None:
    report = sqli_probe(ProbeConfig(url=f"{lab.url}/a03/vuln/search", param="q", sleep_seconds=1))
    assert {"sqli-error", "sqli-time"} <= categories(report) or {"sqli-boolean", "sqli-time"} <= categories(
        report
    )


def test_sqli_probe_error_based_on_login(lab: Lab, database: str) -> None:
    report = sqli_probe(
        ProbeConfig(
            url=f"{lab.url}/a03/vuln/login",
            param="username",
            method="post",
            extra={"password": "x"},
            sleep_seconds=1,
        )
    )
    assert "sqli-time" in categories(report)


def test_sqli_probe_finds_nothing_on_fixed(lab: Lab, database: str) -> None:
    report = sqli_probe(ProbeConfig(url=f"{lab.url}/a03/fixed/search", param="q", sleep_seconds=1))
    assert report.findings == []


def test_ssrf_probe(lab: Lab) -> None:
    payloads = (
        f"{lab.internal_url}/latest/meta-data/iam/security-credentials/lab-role",
        f"{lab.internal_url}/",
    )
    vuln = ssrf_probe(SsrfConfig(url=f"{lab.url}/a10/vuln/fetch", payloads=payloads))
    fixed = ssrf_probe(SsrfConfig(url=f"{lab.url}/a10/fixed/fetch", payloads=payloads))
    assert len(vuln.findings) == 2
    assert fixed.findings == [] and "2/2 charges refusées" in fixed.notes[-1]


def test_cli_writes_json_and_markdown_reports(lab: Lab, tmp_path: Path) -> None:
    code = run(["--output-dir", str(tmp_path), "ssrf-probe", "--url", f"{lab.url}/a10/fixed/fetch"])
    assert code == 0
    assert (tmp_path / "ssrf-probe.json").read_text().startswith("{")
    assert (tmp_path / "ssrf-probe.md").read_text().startswith("# Rapport")


def test_cli_bruteforce_exit_code(lab: Lab) -> None:
    assert (
        run(["--no-report", "bruteforce", "--url", f"{lab.url}/a07/vuln/login", "--username", "admin"]) == 1
    )


def test_report_markdown_and_sorting() -> None:
    report = Report("t", "http://127.0.0.1/")
    report.add(Finding("b", "low", "x", "/b"))
    report.add(Finding("a", "critical", "y|z", "/a", "e"))
    report.add(Finding("a", "critical", "y|z", "/a", "e"))
    assert [f.severity for f in report.sorted_findings()] == ["critical", "low"]
    assert "y|z" in report.to_markdown() and "Constats :** 2" in report.to_markdown()
    assert Report("t", "u").to_markdown().count("Aucun constat") == 1


def test_html_helpers() -> None:
    html = '<a href="/x">x</a><form method="post" action="/l"><input name="csrf_token" value="t"></form>'
    page = parse_page("http://127.0.0.1/a/", html)
    assert page.links == ["http://127.0.0.1/x"] and page.forms[0].has_csrf_token()
    assert csrf_token(html) == ("csrf_token", "t")
    assert csrf_token("<p>none</p>") is None


@pytest.mark.parametrize("command", [["scanner", "--target"], ["sqli-probe", "--param", "q", "--url"]])
def test_cli_runs_against_lab(lab: Lab, database: str, command: list[str]) -> None:
    target = f"{lab.url}/a03/vuln/" if command[0] == "scanner" else f"{lab.url}/a03/fixed/search"
    extra = ["--sleep", "1"] if command[0] == "sqli-probe" else []
    assert run(["--no-report", *command, target, *extra]) in (0, 1)
