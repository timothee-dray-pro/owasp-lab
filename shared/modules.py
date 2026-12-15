"""Metadata describing each OWASP module (used by the lab index and the docs)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModuleInfo:
    slug: str
    package: str
    owasp: str
    title: str
    cwes: tuple[str, ...]
    summary: str
    uses_database: bool = False
