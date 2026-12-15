"""Fixtures: a real lab server on a random port, with its internal service.

Database-backed tests need ``DATABASE_URL`` (PostgreSQL). Without it they are
skipped, unless ``REQUIRE_DB=1`` (set in CI) turns the skip into a failure.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from werkzeug.serving import BaseWSGIServer, make_server

from lab.internal_service import create_app as create_internal_app
from lab.server import build_lab
from shared.config import LabConfig
from shared.events import EventEmitter, configure_emitter

DATABASE_URL = os.environ.get("DATABASE_URL")


@dataclass
class Lab:
    url: str
    internal_url: str
    events: EventEmitter
    config: LabConfig


def _serve(app: object) -> tuple[BaseWSGIServer, str]:
    server = make_server("127.0.0.1", 0, app, threaded=True)  # type: ignore[arg-type]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


@pytest.fixture(scope="session")
def internal_url() -> Iterator[str]:
    server, url = _serve(create_internal_app())
    yield url
    server.shutdown()


@pytest.fixture(scope="session")
def database() -> str:
    if not DATABASE_URL:
        if os.environ.get("REQUIRE_DB") == "1":
            pytest.fail("DATABASE_URL est requis (REQUIRE_DB=1)")
        pytest.skip("DATABASE_URL non défini : tests PostgreSQL ignorés")
    from db.init import apply

    apply(DATABASE_URL)
    return DATABASE_URL


@pytest.fixture
def lab(internal_url: str) -> Iterator[Lab]:
    config = LabConfig(
        database_url=DATABASE_URL or "postgresql://invalid@127.0.0.1:1/none",
        secret_key="test-secret-key",
        internal_service_url=internal_url,
        bcrypt_rounds=4,
        jwt_secret="test-jwt-secret",
    )
    emitter = configure_emitter(None, None)
    server, url = _serve(build_lab(config))
    yield Lab(url=url, internal_url=internal_url, events=emitter, config=config)
    server.shutdown()
