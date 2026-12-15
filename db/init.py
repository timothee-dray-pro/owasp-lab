"""Create (or re-create) the lab database from versioned SQL files.

Usage::

    DATABASE_URL=postgresql://lab:lab@127.0.0.1:5432/owasp_lab python -m db.init

The script is idempotent: it drops the lab tables, re-applies ``schema.sql`` and
``seed.sql`` in a single transaction, then prints a fingerprint of the content.
Two runs always print the same fingerprint (verified by tests/test_db_init.py).
"""

from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

import psycopg

DB_DIR = Path(__file__).resolve().parent
DEFAULT_URL = "postgresql://lab:lab@127.0.0.1:5432/owasp_lab"
TABLES = ("users", "profiles", "products")


def apply(database_url: str) -> None:
    schema = (DB_DIR / "schema.sql").read_text(encoding="utf-8")
    seed = (DB_DIR / "seed.sql").read_text(encoding="utf-8")
    with psycopg.connect(database_url) as conn:
        conn.execute(schema)
        conn.execute(seed)


def fingerprint(database_url: str) -> str:
    """SHA-256 of every row of every lab table, in a stable order."""
    digest = hashlib.sha256()
    with psycopg.connect(database_url) as conn:
        for table in TABLES:
            rows = conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
            digest.update(table.encode())
            digest.update(repr(rows).encode())
    return digest.hexdigest()


def wait_for_database(database_url: str, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            with psycopg.connect(database_url, connect_timeout=3):
                return
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def main() -> int:
    database_url = os.environ.get("DATABASE_URL", DEFAULT_URL)
    wait_for_database(database_url)
    apply(database_url)
    print(f"Base du lab initialisée. Empreinte : {fingerprint(database_url)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
