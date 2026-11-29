import pytest
from fastapi.testclient import TestClient

from k1_tracker import audit, vault
from k1_tracker.config import settings


@pytest.fixture(autouse=True)
def tmp_data(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_dir", tmp_path)


def test_health_and_headers():
    from k1_tracker.main import app

    with TestClient(app) as c:
        r = c.get("/health")
        assert r.json() == {"ok": True}
        assert r.headers["X-Frame-Options"] == "DENY"
        assert "not legal advice" in c.get("/").text


def test_vault_roundtrip_is_encrypted_on_disk(monkeypatch):
    from cryptography.fernet import Fernet

    cipher = Fernet(Fernet.generate_key())
    monkeypatch.setattr(vault, "vault_cipher", lambda: cipher)
    vid, digest = vault.store(b"passport 123456789")
    assert b"passport" not in (settings.vault_dir / vid).read_bytes()
    assert vault.load(vid) == b"passport 123456789"
    assert len(digest) == 64
    with pytest.raises(ValueError):
        vault.load("../etc/passwd")


def test_audit_log_writes():
    from k1_tracker.db import connect, init_db

    init_db()
    audit.log("test_event", "x")
    with connect() as conn:
        assert conn.execute("SELECT event FROM audit_log").fetchone()["event"] == "test_event"
