"""A10:2021 Server-Side Request Forgery."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a10",
    package="a10_ssrf",
    owasp="A10:2021 Server-Side Request Forgery (SSRF)",
    title="A10 — Falsification de requête côté serveur (SSRF)",
    cwes=("CWE-918",),
    summary=(
        "Le serveur télécharge n'importe quelle URL fournie : l'attaquant lui fait lire un "
        "service interne (métadonnées et identifiants fictifs)."
    ),
)
