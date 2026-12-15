"""A07:2021 Identification and Authentication Failures."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a07",
    package="a07_auth",
    owasp="A07:2021 Identification and Authentication Failures",
    title="A07 — Authentification défaillante",
    cwes=("CWE-307", "CWE-347"),
    summary=(
        "Aucune limite de tentatives de connexion (brute force) et API dont le JWT n'est "
        "pas vérifié (jeton « alg: none » forgé)."
    ),
)
