"""Findings and report writers (JSON and Markdown)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Finding:
    category: str
    severity: Severity
    title: str
    url: str
    evidence: str = ""


@dataclass
class Report:
    tool: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds"))

    def add(self, finding: Finding) -> None:
        if finding not in self.findings:
            self.findings.append(finding)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.category, f.url))

    def to_json(self) -> str:
        data = asdict(self)
        data["findings"] = [asdict(f) for f in self.sorted_findings()]
        return json.dumps(data, ensure_ascii=False, indent=2)

    def to_markdown(self) -> str:
        lines = [
            f"# Rapport `{self.tool}`",
            "",
            f"- **Cible :** {self.target}",
            f"- **Date :** {self.started_at}",
            f"- **Constats :** {len(self.findings)}",
            "",
        ]
        if self.notes:
            lines += ["## Notes", "", *(f"- {n}" for n in self.notes), ""]
        lines += ["## Constats", ""]
        if not self.findings:
            lines.append("Aucun constat.")
        else:
            lines += ["| Sévérité | Catégorie | Constat | URL | Preuve |", "|---|---|---|---|---|"]
            for f in self.sorted_findings():
                evidence = f.evidence.replace("|", "\\|").replace("\n", " ")[:160]
                lines.append(f"| {f.severity} | {f.category} | {f.title} | `{f.url}` | {evidence} |")
        return "\n".join(lines) + "\n"

    def write(self, directory: Path, stem: str) -> list[Path]:
        directory.mkdir(parents=True, exist_ok=True)
        json_path = directory / f"{stem}.json"
        md_path = directory / f"{stem}.md"
        json_path.write_text(self.to_json(), encoding="utf-8")
        md_path.write_text(self.to_markdown(), encoding="utf-8")
        return [json_path, md_path]
