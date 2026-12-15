"""A09:2021 Security Logging and Monitoring Failures."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a09",
    package="a09_logging",
    owasp="A09:2021 Security Logging and Monitoring Failures",
    title="A09 — Journalisation et supervision insuffisantes",
    cwes=("CWE-778", "CWE-532"),
    summary=(
        "Les échecs de connexion ne sont pas journalisés de façon exploitable et le seul "
        "journal contient les mots de passe en clair (URL)."
    ),
)
