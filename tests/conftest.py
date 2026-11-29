import hashlib

import pytest

from k1_tracker.config import settings


@pytest.fixture(autouse=True)
def tmp_data(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)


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
