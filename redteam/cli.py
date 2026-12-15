"""Command line interface: ``python -m redteam <command> [options]``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from redteam import __version__
from redteam.bruteforce import BruteforceConfig, bruteforce
from redteam.report import Report
from redteam.scanner import scan
from redteam.sqli_probe import ProbeConfig
from redteam.sqli_probe import probe as sqli_probe
from redteam.ssrf_probe import SsrfConfig
from redteam.ssrf_probe import probe as ssrf_probe
from shared.targets import ALLOWED_TARGETS, TargetNotAllowedError, ensure_allowed

DEFAULT_WORDLIST = Path(__file__).resolve().parent / "wordlists" / "common-passwords.txt"
EPILOG = (
    "Cibles autorisées par défaut : " + ", ".join(ALLOWED_TARGETS) + ". "
    "Toute autre cible exige --i-own-this-target (systèmes dont tu as l'autorisation écrite)."
)


def _pairs(values: Sequence[str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in values or []:
        key, _, value = item.partition("=")
        result[key] = value
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m redteam",
        description="Outils offensifs du lab OWASP (usage pédagogique, cibles du lab uniquement).",
        epilog=EPILOG,
    )
    parser.add_argument("--version", action="version", version=f"redteam {__version__}")
    parser.add_argument(
        "--i-own-this-target", action="store_true", help="autoriser une cible hors liste blanche"
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="dossier des rapports JSON et Markdown (défaut : reports/)",
    )
    parser.add_argument("--no-report", action="store_true", help="ne pas écrire de fichiers de rapport")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("targets", help="afficher la liste blanche des cibles")

    p_scan = sub.add_parser("scanner", help="en-têtes, cookies, routes admin, CSRF, paramètres réfléchis")
    p_scan.add_argument("--target", required=True, help="URL de départ, ex. http://127.0.0.1:5000/a03/vuln/")
    p_scan.add_argument("--max-pages", type=int, default=40)

    p_bf = sub.add_parser("bruteforce", help="test d'une liste de mots de passe sur un formulaire")
    p_bf.add_argument("--url", required=True, help="URL du formulaire de connexion (POST)")
    p_bf.add_argument("--username", required=True)
    p_bf.add_argument("--wordlist", type=Path, default=DEFAULT_WORDLIST)
    p_bf.add_argument("--delay", type=float, default=0.0, help="pause entre deux essais (secondes)")
    p_bf.add_argument(
        "--on-429",
        choices=["stop", "wait"],
        default="stop",
        help="comportement face à la limitation de débit",
    )
    p_bf.add_argument("--max-attempts", type=int, default=1000)
    p_bf.add_argument("--success-text", default="Connecté")
    p_bf.add_argument("--user-field", default="username")
    p_bf.add_argument("--password-field", default="password")

    p_sqli = sub.add_parser("sqli-probe", help="charges d'injection SQL et classification des réponses")
    p_sqli.add_argument("--url", required=True)
    p_sqli.add_argument("--param", required=True)
    p_sqli.add_argument("--method", choices=["get", "post"], default="get")
    p_sqli.add_argument("--data", action="append", help="autre champ à envoyer (clé=valeur), répétable")
    p_sqli.add_argument("--sleep", type=float, default=2.0, help="durée du pg_sleep (secondes)")

    p_ssrf = sub.add_parser("ssrf-probe", help="paramètre d'URL vers des adresses internes")
    p_ssrf.add_argument("--url", required=True)
    p_ssrf.add_argument("--param", default="url")
    return parser


def run(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "targets":
        print("\n".join(ALLOWED_TARGETS))
        return 0
    url = args.target if args.command == "scanner" else args.url
    try:
        ensure_allowed(url, args.i_own_this_target)
    except TargetNotAllowedError as exc:
        print(exc, file=sys.stderr)
        return 3

    report: Report
    if args.command == "scanner":
        report = scan(url, args.i_own_this_target, args.max_pages)
    elif args.command == "bruteforce":
        words = [w for w in args.wordlist.read_text(encoding="utf-8").splitlines() if w]
        report = bruteforce(
            BruteforceConfig(
                url=url,
                username=args.username,
                passwords=words,
                delay=args.delay,
                on_429=args.on_429,
                max_attempts=args.max_attempts,
                success_text=args.success_text,
                user_field=args.user_field,
                password_field=args.password_field,
            ),
            args.i_own_this_target,
        )
    elif args.command == "sqli-probe":
        report = sqli_probe(
            ProbeConfig(
                url=url,
                param=args.param,
                method=args.method,
                extra=_pairs(args.data),
                sleep_seconds=args.sleep,
            ),
            args.i_own_this_target,
        )
    else:
        report = ssrf_probe(SsrfConfig(url=url, param=args.param), args.i_own_this_target)

    print(report.to_markdown())
    if not args.no_report:
        paths = report.write(args.output_dir, args.command)
        print("Rapports : " + ", ".join(str(p) for p in paths))
    return 1 if report.findings else 0
