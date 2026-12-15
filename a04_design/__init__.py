"""A04:2021 Insecure Design."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a04",
    package="a04_design",
    owasp="A04:2021 Insecure Design",
    title="A04 — Conception non sécurisée",
    cwes=("CWE-330", "CWE-640"),
    summary=(
        "Le jeton de réinitialisation de mot de passe fait 4 chiffres, n'expire jamais et "
        "reste valable après usage : 9 000 essais suffisent."
    ),
)
