"""A01:2021 Broken Access Control."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a01",
    package="a01_access_control",
    owasp="A01:2021 Broken Access Control",
    title="A01 — Contrôle d'accès défaillant",
    cwes=("CWE-284", "CWE-639"),
    summary=(
        "Le rôle admin est lu dans l'URL (?role=admin) et un profil est servi d'après "
        "un identifiant fourni par le client (IDOR)."
    ),
    uses_database=True,
)
