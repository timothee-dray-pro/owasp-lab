"""Runtime configuration of the lab, read from environment variables.

Every secret comes from the environment (see `.env.example`). When a secret is
missing, a random one is generated for the current process only, so the lab
still starts but nothing predictable ends up in the repository.
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class LabConfig:
    """Settings shared by every module of the lab."""

    database_url: str = "postgresql://lab:lab@127.0.0.1:5432/owasp_lab"
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    secure_cookies: bool = False
    collector_url: str | None = None
    collector_api_key: str | None = None
    internal_service_url: str = "http://127.0.0.1:8169"
    bcrypt_rounds: int = 12
    jwt_secret: str = field(default_factory=lambda: secrets.token_hex(32))

    @classmethod
    def from_env(cls) -> LabConfig:
        return cls(
            database_url=os.environ.get("DATABASE_URL", cls.database_url),
            secret_key=os.environ.get("LAB_SECRET_KEY") or secrets.token_hex(32),
            secure_cookies=_env_bool("LAB_SECURE_COOKIES", False),
            collector_url=os.environ.get("COLLECTOR_URL") or None,
            collector_api_key=os.environ.get("COLLECTOR_API_KEY") or None,
            internal_service_url=os.environ.get("INTERNAL_SERVICE_URL", cls.internal_service_url),
            bcrypt_rounds=int(os.environ.get("LAB_BCRYPT_ROUNDS", "12")),
            jwt_secret=os.environ.get("LAB_JWT_SECRET") or secrets.token_hex(32),
        )
