"""Document storage: encrypted file in the vault, encrypted extraction in the DB, findings computed on demand."""
import json
import re
import sqlite3
from datetime import date

from cryptography.fernet import InvalidToken
from pydantic import ValidationError

from . import audit, cases, identity, vault
from .checks import DOC_TYPES, check_document, current_edition_from_text
from .db import connect
from .engine import Finding
from .extract import MAX_BYTES, Extraction, extract, sniff
from .secrets import vault_cipher

ROLES = {"none", "petitioner", "beneficiary"}


class UploadError(ValueError):
    """Raised with a message that is safe to show the user, plus a short machine code."""

    def __init__(self, message: str, code: str = "invalid"):
        super().__init__(message)
        self.code = code


def clean_name(name: str) -> str:
    base = re.split(r"[\\/]", name or "")[-1]
    base = re.sub(r"[\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]", "", base).strip()
    return (base[:100] or "document")


def save_upload(data: bytes, filename: str, doc_type: str, role: str = "none") -> dict:
    if doc_type not in DOC_TYPES:
        raise UploadError("Unknown document type.")
    if role not in ROLES:
        raise UploadError("Unknown role.")
    if not data:
        raise UploadError("The file is empty.", "empty")
    if len(data) > MAX_BYTES:
        raise UploadError(f"The file is larger than {MAX_BYTES // (1024 * 1024)} MB.", "too_big")
    kind = sniff(data)
    if kind is None:
        raise UploadError("Only PDF, PNG, or JPEG files are accepted.", "bad_type")
    vault_id, digest = vault.store(data)
    try:
        with connect() as conn:
            dup = conn.execute("SELECT id FROM document WHERE sha256 = ?", (digest,)).fetchone()
            ex = extract(data, kind, ocr=not doc_type.startswith("photo_"))
            blob = vault_cipher().encrypt(ex.model_dump_json().encode())
            doc_id = conn.execute(
                "INSERT INTO document (doc_type, role, display_name, kind, size, sha256, vault_id, extract_enc) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (doc_type, role, vault_cipher().encrypt(clean_name(filename).encode()).decode(),
                 kind, len(data), digest, vault_id, blob),
            ).lastrowid
    except Exception:
        vault.delete(vault_id)  # never leave an orphaned encrypted file
        raise
    audit.log("document_uploaded", f"type={doc_type} kind={kind} bytes={len(data)}")
    return {"id": doc_id, "duplicate_of": dup["id"] if dup else None}


def _row_to_dict(r: sqlite3.Row) -> dict:
    d = {k: r[k] for k in ("id", "doc_type", "role", "display_name", "kind", "size", "uploaded_at")}
    try:
        d["display_name"] = vault_cipher().decrypt(d["display_name"].encode()).decode()
    except InvalidToken:
        d["display_name"] = "document"
    return d


def list_documents() -> list[dict]:
    with connect() as conn:
        return [_row_to_dict(r) for r in conn.execute("SELECT * FROM document ORDER BY id")]


def get_extraction(doc_id: int) -> Extraction | None:
    with connect() as conn:
        r = conn.execute("SELECT extract_enc FROM document WHERE id = ?", (doc_id,)).fetchone()
    if not r or r["extract_enc"] is None:
        return None
    try:
        return Extraction.model_validate(json.loads(vault_cipher().decrypt(r["extract_enc"])))
    except (InvalidToken, ValidationError, ValueError):
        return None  # never let a corrupt row put PII into a traceback


def delete(doc_id: int) -> bool:
    with connect() as conn:
        r = conn.execute("SELECT vault_id FROM document WHERE id = ?", (doc_id,)).fetchone()
        if not r:
            return False
        conn.execute("DELETE FROM document WHERE id = ?", (doc_id,))
    vault.delete(r["vault_id"])
    audit.log("document_deleted", f"id={doc_id}")
    return True


def sweep_orphans() -> int:
    with connect() as conn:
        known = {r["vault_id"] for r in conn.execute("SELECT vault_id FROM document")}
    return vault.sweep_orphans(known)


def kb_i129f_edition() -> str | None:
    try:
        with connect() as conn:
            rows = conn.execute(
                "SELECT c.text FROM kb_chunk c JOIN kb_source s ON s.id = c.source_id WHERE s.key = 'uscis-i129f-form'"
            ).fetchall()
    except sqlite3.OperationalError:
        return None
    return current_edition_from_text("\n".join(r["text"] for r in rows))


def findings_for(doc: dict, today: date | None = None) -> list[Finding]:
    ex = get_extraction(doc["id"])
    if ex is None:
        return []
    return check_document(doc["doc_type"], ex, cases.get_facts(), identity.get(),
                          kb_i129f_edition(), today)


def duplicate_groups() -> list[list[int]]:
    with connect() as conn:
        rows = conn.execute("SELECT sha256, GROUP_CONCAT(id) ids FROM document GROUP BY sha256 HAVING COUNT(*) > 1").fetchall()
    return [[int(i) for i in r["ids"].split(",")] for r in rows]
