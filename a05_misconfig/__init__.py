"""A05:2021 Security Misconfiguration."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a05",
    package="a05_misconfig",
    owasp="A05:2021 Security Misconfiguration",
    title="A05 — Mauvaise configuration de sécurité",
    cwes=("CWE-16", "CWE-209"),
    summary=(
        "Mode debug activé : la moindre erreur affiche la stack trace, le code source et "
        "une console Python interactive. Aucun en-tête de sécurité."
    ),
)
