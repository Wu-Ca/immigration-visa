import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager

from .config import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    event TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS case_facts (
    id INTEGER PRIMARY KEY CHECK (id = 1),   -- single-case app
    facts_json TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS document (
    id INTEGER PRIMARY KEY,
    doc_type TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'none',          -- petitioner | beneficiary | none
    display_name TEXT NOT NULL,
    kind TEXT NOT NULL,                         -- pdf | image
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    extract_enc BLOB,                           -- Fernet-encrypted JSON (text/fields hold PII)
    uploaded_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS llm_review (
    id INTEGER PRIMARY KEY,
    doc_id INTEGER NOT NULL REFERENCES document(id) ON DELETE CASCADE,
    model TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    result_enc BLOB NOT NULL,                   -- Fernet-encrypted JSON of the (restored) review
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS identity (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    blob BLOB NOT NULL                          -- Fernet-encrypted JSON: names and dates of birth
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)  # idempotent (IF NOT EXISTS); no caller can hit a missing table
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
