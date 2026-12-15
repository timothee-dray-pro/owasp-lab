"""A08:2021 Software and Data Integrity Failures."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a08",
    package="a08_integrity",
    owasp="A08:2021 Software and Data Integrity Failures",
    title="A08 — Intégrité des données et du logiciel",
    cwes=("CWE-502", "CWE-345"),
    summary=(
        "Les préférences utilisateur sont stockées dans un cookie pickle non signé : "
        "un cookie forgé exécute du code au moment de la désérialisation."
    ),
)
