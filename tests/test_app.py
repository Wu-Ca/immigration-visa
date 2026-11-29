import pytest
from fastapi.testclient import TestClient

from k1_tracker import audit, vault
from k1_tracker.config import settings


def test_health_and_headers():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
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


def test_dashboard_roundtrip_and_validation():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
        r = c.post("/facts", data={
            "petitioner_us_citizen": "yes", "i129f_filing_date": "2026-06-01",
            "met_in_person_date": "2020-01-01", "meeting_exception": "bogus",
            "prior_k_petitions": "abc", "admission_date": "not-a-date",
        }, follow_redirects=True)
        assert r.status_code == 200
        assert "more than 2 years" in r.text           # engine finding rendered
        assert "Evidence of petitioner" in r.text      # checklist rendered
        from k1_tracker import cases
        f = cases.get_facts()
        assert f.meeting_exception == "none" and f.prior_k_petitions == 0 and f.admission_date is None


def test_dashboard_escapes_html():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
        r = c.post("/facts", data={"meeting_exception": "<script>alert(1)</script>"}, follow_redirects=True)
        assert "<script>alert(1)" not in r.text


def test_dns_rebinding_and_cross_site_posts_are_blocked():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
        assert c.get("/", headers={"host": "evil.example.com"}).status_code == 403
        assert c.post("/facts", data={}, headers={"origin": "https://evil.example.com"}).status_code == 403
        assert c.post("/facts", data={}, headers={"sec-fetch-site": "cross-site"}).status_code == 403
        ok = c.post("/facts", data={}, headers={"origin": "http://127.0.0.1:8765"}, follow_redirects=False)
        assert ok.status_code == 303


def test_checklist_marks_uploaded_item_and_pages_render():
    import io

    from PIL import Image

    from k1_tracker import documents
    from k1_tracker.main import app as app_

    img = io.BytesIO()
    Image.new("RGB", (60, 60), "white").save(img, "PNG")
    documents.save_upload(img.getvalue(), "id.png", "us_citizenship_evidence")
    with TestClient(app_, base_url="http://127.0.0.1:8765") as c:
        home = c.get("/").text
        assert 'aria-label="document uploaded"' in home and "does not mean the document is correct" in home
        src = c.get("/sources")
        assert src.status_code == 200 and "travel.state.gov" in src.text and "Not saved" in src.text
        act = c.get("/activity")
        assert act.status_code == 200 and "document_uploaded" in act.text
        assert "sk-or" not in act.text and "id.png" not in act.text


def test_pdf_export_names_are_opt_in():
    import io

    from pypdf import PdfReader

    from k1_tracker import identity
    from k1_tracker.main import app as app_

    identity.save(identity.Identity(
        petitioner=identity.Person(family_name="Zzyzxson", given_name="Quillan", middle_name="", dob="1990-01-02"),
        beneficiary=identity.Person(family_name="Wexford", given_name="Marisol", middle_name="", dob="1992-03-04"),
        extra_terms=["Springfield"]))

    def text(url):
        r = c.get(url)
        assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
        return "".join(p.extract_text() for p in PdfReader(io.BytesIO(r.content)).pages)

    with TestClient(app_, base_url="http://127.0.0.1:8765") as c:
        plain = text("/export.pdf")
        assert "Zzyzxson" not in plain and "1990-01-02" not in plain and "not included" in plain
        full = text("/export.pdf?names=1")
        assert "Quillan" in full and "Zzyzxson" in full and "1992-03-04" in full and "Springfield" not in full
        from k1_tracker.db import connect

        with connect() as conn:
            events = [r["event"] for r in conn.execute("SELECT event FROM audit_log")]
        assert "pdf_exported" in events and "pdf_exported_with_names" in events
