import hashlib

import pytest

from k1_tracker.config import settings


@pytest.fixture(autouse=True)
def tmp_data(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)
    monkeypatch.setattr(settings, "sync_enabled", False)  # tests never run git against the real repo


def fake_embed(texts):
    """Deterministic bag-of-words hashing embedder (384-d), no model download."""
    out = []
    for t in texts:
        v = [0.0] * 384
        for w in t.lower().split():
            v[int(hashlib.md5(w.encode()).hexdigest(), 16) % 384] += 1.0
        out.append(v)
    return out


@pytest.fixture
def embed():
    return fake_embed


@pytest.fixture(autouse=True)
def fake_keychain(monkeypatch):
    """Never touch the real macOS Keychain from tests."""
    from cryptography.fernet import Fernet

    cipher = Fernet(Fernet.generate_key())
    for mod in ("k1_tracker.vault", "k1_tracker.documents", "k1_tracker.identity", "k1_tracker.cases"):
        monkeypatch.setattr(f"{mod}.vault_cipher", lambda c=cipher: c)
    return cipher
