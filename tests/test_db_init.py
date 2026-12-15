"""J2 verification: db/init.py recreates the database identically."""

from __future__ import annotations

from db.init import apply, fingerprint


def test_init_is_reproducible(database: str) -> None:
    apply(database)
    first = fingerprint(database)
    apply(database)
    assert fingerprint(database) == first


def test_seed_contains_fictional_users_only(database: str) -> None:
    import psycopg

    with psycopg.connect(database) as conn:
        emails = [r[0] for r in conn.execute("SELECT email FROM users").fetchall()]
    assert emails and all(e.endswith("@lab.local") for e in emails)
