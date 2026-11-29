"""Secrets live in the macOS Keychain, never in files or env."""
import getpass

import keyring
from cryptography.fernet import Fernet

from .config import settings

VAULT_SERVICE = "k1-tracker-vault-key"


def _user() -> str:
    return getpass.getuser()


def get_openrouter_key() -> str | None:
    return keyring.get_password(settings.keychain_service, _user())


def vault_cipher() -> Fernet:
    """Fernet key for encrypting uploaded documents; created once, kept in Keychain."""
    key = keyring.get_password(VAULT_SERVICE, _user())
    if key is None:
        key = Fernet.generate_key().decode()
        keyring.set_password(VAULT_SERVICE, _user(), key)
    return Fernet(key.encode())
