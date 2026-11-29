"""Names and dates of birth, entered once by the user and used for cross-document checks.
Stored Fernet-encrypted so the SQLite file holds no readable PII."""
import json
import unicodedata

from pydantic import BaseModel

from .db import connect
from .secrets import vault_cipher


class Person(BaseModel):
    family_name: str = ""
    given_name: str = ""
    middle_name: str = ""
    dob: str = ""          # ISO date, or empty


class Identity(BaseModel):
    petitioner: Person = Person()
    beneficiary: Person = Person()
    extra_terms: list[str] = []        # anything else to always hide: city, employer, parents' names, ...


def norm_name(s: str) -> str:
    """Accent-, case-, spacing- and punctuation-insensitive form for comparing names."""
    s = unicodedata.normalize("NFKD", s)
    return "".join(ch for ch in s.casefold() if ch.isalpha())


def get() -> Identity:
    with connect() as conn:
        row = conn.execute("SELECT blob FROM identity WHERE id = 1").fetchone()
    if not row:
        return Identity()
    return Identity.model_validate(json.loads(vault_cipher().decrypt(row["blob"])))


def save(ident: Identity) -> None:
    blob = vault_cipher().encrypt(ident.model_dump_json().encode())
    with connect() as conn:
        conn.execute(
            "INSERT INTO identity (id, blob) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET blob = excluded.blob",
            (blob,),
        )
