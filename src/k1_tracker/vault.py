"""Encrypted-at-rest storage for uploaded documents."""
import hashlib
import uuid

from .config import settings
from .secrets import vault_cipher


def store(data: bytes) -> tuple[str, str]:
    """Encrypt and save bytes. Returns (vault_id, sha256 of plaintext)."""
    settings.vault_dir.mkdir(parents=True, exist_ok=True)
    vault_id = uuid.uuid4().hex
    (settings.vault_dir / vault_id).write_bytes(vault_cipher().encrypt(data))
    return vault_id, hashlib.sha256(data).hexdigest()


def load(vault_id: str) -> bytes:
    if not vault_id.isalnum():
        raise ValueError("invalid vault id")
    return vault_cipher().decrypt((settings.vault_dir / vault_id).read_bytes())


def delete(vault_id: str) -> None:
    if not vault_id.isalnum():
        raise ValueError("invalid vault id")
    (settings.vault_dir / vault_id).unlink(missing_ok=True)
