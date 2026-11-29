"""Encrypted-at-rest storage for uploaded documents."""
import hashlib
import re
import uuid

from .config import settings
from .secrets import vault_cipher

_ID = re.compile(r"[0-9a-f]{32}")


def _check(vault_id: str) -> None:
    if not _ID.fullmatch(vault_id):
        raise ValueError("invalid vault id")


def sweep_orphans(known_ids: set[str]) -> int:
    """Delete vault files with no DB row (e.g. after a crash between commit and unlink)."""
    if not settings.vault_dir.exists():
        return 0
    n = 0
    for f in settings.vault_dir.iterdir():
        if _ID.fullmatch(f.name) and f.name not in known_ids:
            f.unlink()
            n += 1
    return n


def store(data: bytes) -> tuple[str, str]:
    """Encrypt and save bytes. Returns (vault_id, sha256 of plaintext)."""
    settings.vault_dir.mkdir(parents=True, exist_ok=True)
    vault_id = uuid.uuid4().hex
    (settings.vault_dir / vault_id).write_bytes(vault_cipher().encrypt(data))
    return vault_id, hashlib.sha256(data).hexdigest()


def load(vault_id: str) -> bytes:
    _check(vault_id)
    return vault_cipher().decrypt((settings.vault_dir / vault_id).read_bytes())


def delete(vault_id: str) -> None:
    _check(vault_id)
    (settings.vault_dir / vault_id).unlink(missing_ok=True)
