"""A06:2021 Vulnerable and Outdated Components."""

from shared.modules import ModuleInfo

MODULE = ModuleInfo(
    slug="a06",
    package="a06_vulnerable_components",
    owasp="A06:2021 Vulnerable and Outdated Components",
    title="A06 — Composants vulnérables et obsolètes",
    cwes=("CWE-1104", "CWE-502"),
    summary=(
        "Import de configuration YAML avec PyYAML 5.3.1 (CVE-2020-14343) : un fichier "
        "YAML piégé exécute du code sur le serveur. Corrigé en passant à PyYAML 6."
    ),
)
