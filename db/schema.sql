-- Schema of the lab database (PostgreSQL 16+).
-- Rebuilt from scratch by db/init.py: every run produces the same state.

DROP TABLE IF EXISTS profiles;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    username        TEXT        NOT NULL UNIQUE,
    role            TEXT        NOT NULL CHECK (role IN ('user', 'admin')),
    email           TEXT        NOT NULL,
    -- A02 vulnerable storage: unsalted MD5 (CWE-327 / CWE-916). Kept only for the lab.
    password_md5    CHAR(32)    NOT NULL,
    -- A02 fixed storage: bcrypt, cost 12, salt embedded in the hash.
    password_bcrypt TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT '2026-01-01T00:00:00Z'
);

-- Private data used by the A01 IDOR scenario (CWE-639).
CREATE TABLE profiles (
    user_id   INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    full_name TEXT NOT NULL,
    phone     TEXT NOT NULL,
    notes     TEXT NOT NULL
);

-- Public catalogue searched by the A03 module (UNION-based SQL injection target).
CREATE TABLE products (
    id          SERIAL PRIMARY KEY,
    name        TEXT           NOT NULL,
    price       NUMERIC(10, 2) NOT NULL,
    description TEXT           NOT NULL
);

CREATE INDEX products_name_idx ON products (name);
