"""SQLite + sqlite-vec knowledge-base store. Embeddings are computed locally (ONNX)."""
import hashlib
import sqlite3
import struct
from collections.abc import Callable, Sequence

import sqlite_vec

from ..db import connect
from .chunk import chunk_text

DIM = 384
Embedder = Callable[[Sequence[str]], list[list[float]]]

KB_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS kb_source (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    fetched_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    origin TEXT NOT NULL DEFAULT 'scrape'
);
CREATE TABLE IF NOT EXISTS kb_chunk (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL REFERENCES kb_source(id) ON DELETE CASCADE,
    ord INTEGER NOT NULL,
    text TEXT NOT NULL
);
CREATE VIRTUAL TABLE IF NOT EXISTS kb_vec USING vec0(embedding float[{DIM}] distance_metric=cosine);
"""

_embedder_singleton = None


def default_embedder() -> Embedder:
    global _embedder_singleton
    if _embedder_singleton is None:
        from fastembed import TextEmbedding

        model = TextEmbedding("BAAI/bge-small-en-v1.5")
        _embedder_singleton = lambda texts: [v.tolist() for v in model.embed(list(texts))]
    return _embedder_singleton


def _pack(vec: Sequence[float]) -> bytes:
    return struct.pack(f"{len(vec)}f", *vec)


def _load_vec(conn: sqlite3.Connection) -> None:
    conn.enable_load_extension(True)
    sqlite_vec.load(conn)
    conn.enable_load_extension(False)


def init_kb() -> None:
    with connect() as conn:
        _load_vec(conn)
        conn.executescript(KB_SCHEMA)


def upsert_source(
    key: str, url: str, title: str, text: str, embed: Embedder, origin: str = "scrape"
) -> str:
    """Insert or refresh a source. Returns 'new' | 'changed' | 'unchanged'."""
    digest = hashlib.sha256(text.encode()).hexdigest()
    with connect() as conn:
        _load_vec(conn)
        row = conn.execute("SELECT id, sha256 FROM kb_source WHERE key = ?", (key,)).fetchone()
        if row and row["sha256"] == digest:
            return "unchanged"
        status = "changed" if row else "new"
        if row:
            old = [r[0] for r in conn.execute("SELECT id FROM kb_chunk WHERE source_id = ?", (row["id"],))]
            for cid in old:
                conn.execute("DELETE FROM kb_vec WHERE rowid = ?", (cid,))
            conn.execute("DELETE FROM kb_chunk WHERE source_id = ?", (row["id"],))
            conn.execute(
                "UPDATE kb_source SET url=?, title=?, sha256=?, origin=?, "
                "fetched_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=?",
                (url, title, digest, origin, row["id"]),
            )
            sid = row["id"]
        else:
            sid = conn.execute(
                "INSERT INTO kb_source (key, url, title, sha256, origin) VALUES (?,?,?,?,?)",
                (key, url, title, digest, origin),
            ).lastrowid
        chunks = chunk_text(text)
        vectors = embed(chunks) if chunks else []
        for i, (c, v) in enumerate(zip(chunks, vectors)):
            cid = conn.execute(
                "INSERT INTO kb_chunk (source_id, ord, text) VALUES (?,?,?)", (sid, i, c)
            ).lastrowid
            conn.execute("INSERT INTO kb_vec (rowid, embedding) VALUES (?, ?)", (cid, _pack(v)))
        return status


def search(query: str, embed: Embedder, k: int = 6) -> list[dict]:
    with connect() as conn:
        _load_vec(conn)
        qv = _pack(embed([query])[0])
        rows = conn.execute(
            """
            SELECT c.text, c.ord, s.key, s.title, s.url, s.fetched_at, s.origin, v.distance
            FROM (SELECT rowid, distance FROM kb_vec WHERE embedding MATCH ? AND k = ?) v
            JOIN kb_chunk c ON c.id = v.rowid
            JOIN kb_source s ON s.id = c.source_id
            ORDER BY v.distance
            """,
            (qv, k),
        ).fetchall()
        return [dict(r) for r in rows]


def list_sources() -> list[dict]:
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT key, title, url, fetched_at, origin, sha256 FROM kb_source ORDER BY key")]
