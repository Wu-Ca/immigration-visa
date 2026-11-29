"""Persistence for the single local case. Facts hold dates and yes/no answers only (no identifiers)."""
from .db import connect
from .engine import CaseFacts


def get_facts() -> CaseFacts:
    with connect() as conn:
        row = conn.execute("SELECT facts_json FROM case_facts WHERE id = 1").fetchone()
    return CaseFacts.model_validate_json(row["facts_json"]) if row else CaseFacts()


def save_facts(facts: CaseFacts) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO case_facts (id, facts_json) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET facts_json = excluded.facts_json, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            (facts.model_dump_json(),),
        )
