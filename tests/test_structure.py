"""Repository rules from the specification (section 7): separation of vulnerable
and fixed code, one README / exploit per module, no versioned secrets or DBs."""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

from lab.registry import PACKAGES

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("package", PACKAGES)
def test_module_layout(package: str) -> None:
    for name in ("__init__.py", "vuln_app.py", "fixed_app.py", "exploit.py", "README.md"):
        assert (ROOT / package / name).is_file(), f"{package}/{name} manquant"


@pytest.mark.parametrize("package", PACKAGES)
def test_fixed_code_never_imports_vulnerable_code(package: str) -> None:
    tree = ast.parse((ROOT / package / "fixed_app.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] + [alias.name for alias in node.names]
        assert not any("vuln" in n for n in names), f"{package}/fixed_app.py importe {names}"


def test_no_database_or_env_file_versioned() -> None:
    files = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert not [f for f in files if f.endswith((".db", ".sqlite", ".sqlite3"))]
    assert not [f for f in files if Path(f).name == ".env"]


def test_requirements_are_utf8_and_pinned() -> None:
    for name in ("requirements.txt", "requirements-dev.txt"):
        text = (ROOT / name).read_bytes().decode("utf-8")  # raises if not UTF-8
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith(("#", "-r")):
                assert "==" in line, f"{name}: dépendance non épinglée : {line}"


def test_compose_binds_every_port_to_localhost_and_has_healthchecks() -> None:
    import yaml

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    dockerfiles = {
        "collector": ROOT / "collector" / "Dockerfile",
        "dashboard": ROOT / "dashboard" / "Dockerfile",
        "lab-flask": ROOT / "Dockerfile.lab",
        "redteam": ROOT / "Dockerfile.lab",
    }
    for name, service in compose["services"].items():
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:"), f"{name} publie {port} hors de 127.0.0.1"
        has_check = "healthcheck" in service or "HEALTHCHECK" in dockerfiles[name].read_text()
        assert has_check, f"{name} sans health check"


def test_env_example_has_no_real_secret() -> None:
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            if any(word in key for word in ("PASSWORD", "SECRET", "KEY")):
                assert value.startswith("change-me"), f"{key} doit rester un exemple"
