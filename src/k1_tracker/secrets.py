"""Secrets live in the macOS Keychain, never in files or env. Fails closed; never silently re-keys."""
import getpass
import sqlite3
import threading

import keyring
from cryptography.fernet import Fernet

from .config import settings

VAULT_SERVICE = "k1-tracker-vault-key"
_lock = threading.Lock()


class KeyLostError(RuntimeError):
    """Encrypted data exists but its key is missing from the Keychain."""


class InsecureKeyringError(RuntimeError):
    """The active keyring backend is not the macOS Keychain."""


def _user() -> str:
    return getpass.getuser()


def _require_macos_keychain() -> None:
    kr = keyring.get_keyring()
    if "macOS" not in type(kr).__module__:
        raise InsecureKeyringError(
            f"Refusing to store secrets in keyring backend {type(kr).__module__}.{type(kr).__name__}; "
            "the macOS Keychain is required."
        )


def _has_existing_data() -> bool:
    vault = settings.vault_dir
    if vault.exists() and any(vault.iterdir()):
        return True
    if not settings.db_path.exists():
        return False
    try:
        with sqlite3.connect(settings.db_path) as conn:
            for table in ("document", "identity", "case_facts"):
                try:
                    if conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                        return True
                except sqlite3.OperationalError:
                    continue
    except sqlite3.DatabaseError:
        return True  # unreadable DB: assume data exists rather than risk a re-key
    return False


def get_openrouter_key() -> str | None:
    _require_macos_keychain()
    return keyring.get_password(settings.keychain_service, _user())


def vault_cipher() -> Fernet:
    """Fernet for documents and PII. A key is created only for a brand-new, empty install."""
    _require_macos_keychain()
    with _lock:
        key = keyring.get_password(VAULT_SERVICE, _user())
        if key is None:
            if _has_existing_data():
                raise KeyLostError(
                    "The encryption key is missing from the macOS Keychain, but encrypted data exists. "
                    "Restore the key from your backup (python -m k1_tracker.secrets export-key shows how). "
                    "A new key was NOT created, so your data is untouched."
                )
            key = Fernet.generate_key().decode()
            keyring.set_password(VAULT_SERVICE, _user(), key)
        return Fernet(key.encode())


def main(argv: list[str]) -> int:
    """CLI: `export-key` prints the key for backup; `import-key <key>` restores it."""
    _require_macos_keychain()
    if argv[:1] == ["export-key"]:
        key = keyring.get_password(VAULT_SERVICE, _user())
        print(key or "No key stored.")
        return 0 if key else 1
    if argv[:1] == ["import-key"] and len(argv) == 2:
        Fernet(argv[1].encode())  # validates format
        keyring.set_password(VAULT_SERVICE, _user(), argv[1])
        print("Key stored.")
        return 0
    print("usage: python -m k1_tracker.secrets [export-key | import-key <key>]")
    return 2


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv[1:]))
