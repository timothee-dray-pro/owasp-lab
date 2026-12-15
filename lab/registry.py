"""List of the lab modules, in OWASP order."""

from __future__ import annotations

import importlib
from types import ModuleType

from shared.modules import ModuleInfo

PACKAGES = (
    "a01_access_control",
    "a02_crypto",
    "a03_sqli",
    "a04_design",
    "a05_misconfig",
    "a06_vulnerable_components",
    "a07_auth",
    "a08_integrity",
    "a09_logging",
    "a10_ssrf",
)


def load(package: str) -> tuple[ModuleInfo, ModuleType, ModuleType]:
    info = importlib.import_module(package).MODULE
    vuln = importlib.import_module(f"{package}.vuln_app")
    fixed = importlib.import_module(f"{package}.fixed_app")
    return info, vuln, fixed


def modules() -> list[ModuleInfo]:
    return [importlib.import_module(p).MODULE for p in PACKAGES]
