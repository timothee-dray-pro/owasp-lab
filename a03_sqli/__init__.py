"""A03:2021 Injection."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a03",
    package="a03_sqli",
    owasp="A03:2021 Injection",
    title="A03 — Injection (SQL et XSS)",
    cwes=("CWE-89", "CWE-79"),
    summary=(
        "Requêtes SQL construites par concaténation (contournement d'authentification, "
        "UNION SELECT) et terme de recherche réfléchi sans échappement (XSS)."
    ),
    uses_database=True,
)
