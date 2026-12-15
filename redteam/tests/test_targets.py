"""J8 verification: targets outside the allow-list are refused."""

from __future__ import annotations

import pytest

from redteam.cli import run
from redteam.http import GuardedSession
from shared.targets import ALLOWED_TARGETS, TargetNotAllowedError, ensure_allowed, is_allowed_host


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:5000/",
        "http://localhost/",
        "http://[::1]:5000/",
        "http://lab-flask:5000/a01/vuln/",
        "http://127.10.0.1/",
    ],
)
def test_lab_targets_allowed(url: str) -> None:
    assert ensure_allowed(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://8.8.8.8/",
        "http://localhost.attacker.example/",
        "http://127.0.0.1.nip.io/",
    ],
)
def test_other_targets_refused(url: str) -> None:
    with pytest.raises(TargetNotAllowedError):
        ensure_allowed(url)


def test_explicit_ownership_flag() -> None:
    assert ensure_allowed("https://example.com/", i_own_this_target=True)


@pytest.mark.parametrize("url", ["ftp://127.0.0.1/", "not a url", "http:///nohost"])
def test_invalid_urls(url: str) -> None:
    with pytest.raises(TargetNotAllowedError):
        ensure_allowed(url)


def test_extra_targets_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("REDTEAM_EXTRA_TARGETS", "my-lab.test, other.test")
    assert is_allowed_host("my-lab.test")
    assert not is_allowed_host("third.test")


def test_guarded_session_rechecks_every_request() -> None:
    with pytest.raises(TargetNotAllowedError):
        GuardedSession().get("https://example.com/")


@pytest.mark.parametrize(
    "argv",
    [
        ["scanner", "--target", "https://example.com/"],
        ["bruteforce", "--url", "http://10.0.0.1/login", "--username", "admin"],
        ["sqli-probe", "--url", "https://example.com/s", "--param", "q"],
        ["ssrf-probe", "--url", "https://example.com/fetch"],
    ],
)
def test_cli_refuses_with_exit_code_3(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--no-report", *argv]) == 3
    assert "Cible refusée" in capsys.readouterr().err


def test_cli_lists_targets(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["targets"]) == 0
    assert capsys.readouterr().out.split() == list(ALLOWED_TARGETS)
