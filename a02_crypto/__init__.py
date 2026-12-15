"""A02:2021 Cryptographic Failures."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a02",
    package="a02_crypto",
    owasp="A02:2021 Cryptographic Failures",
    title="A02 — Défaillances cryptographiques",
    cwes=("CWE-327", "CWE-916"),
    summary=(
        "Les mots de passe sont stockés en MD5 sans sel : une fuite de la base suffit à "
        "les retrouver en moins d'une seconde."
    ),
    uses_database=True,
)
