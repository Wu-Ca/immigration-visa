"""Persistence for the single local case. Facts are Fernet-encrypted at rest."""
import json

from cryptography.fernet import InvalidToken

from .db import connect
from .engine import CaseFacts
from .secrets import vault_cipher


def get_facts() -> CaseFacts:
    with connect() as conn:
        row = conn.execute("SELECT facts_json FROM case_facts WHERE id = 1").fetchone()
    if not row:
        return CaseFacts()
    raw = row["facts_json"]
    try:
        return CaseFacts.model_validate(json.loads(vault_cipher().decrypt(raw.encode())))
    except InvalidToken:
        if raw.lstrip().startswith("{"):
            return CaseFacts.model_validate_json(raw)  # legacy plaintext row; re-encrypted on next save
        raise  # ciphertext that this key cannot open: surface it (the app shows a clear key message)


def save_facts(facts: CaseFacts) -> None:
    token = vault_cipher().encrypt(facts.model_dump_json().encode()).decode()
    with connect() as conn:
        conn.execute(
            "INSERT INTO case_facts (id, facts_json) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET facts_json = excluded.facts_json, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            (token,),
        )
