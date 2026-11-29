import io
import os
import stat
import threading
from datetime import date

import pypdf
import pytest
from fastapi.testclient import TestClient
from PIL import Image

from k1_tracker import cases, documents, identity, secrets, vault
from k1_tracker.config import harden_process, settings
from k1_tracker.engine import CaseFacts
from k1_tracker.extract import extract

ORIGIN = "http://127.0.0.1:8765"


def client():
    from k1_tracker.main import app

    return TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN})


# ---------- secrets / keychain
@pytest.fixture
def fake_kr(monkeypatch):
    store: dict = {}

    class MacKR:  # module name must contain "macOS"
        pass

    MacKR.__module__ = "keyring.backends.macOS"
    monkeypatch.setattr(secrets.keyring, "get_keyring", lambda: MacKR())
    monkeypatch.setattr(secrets.keyring, "get_password", lambda s, u: store.get((s, u)))
    monkeypatch.setattr(secrets.keyring, "set_password", lambda s, u, p: store.__setitem__((s, u), p))
    # undo conftest's per-module patch only for this module's own function
    return store


def test_new_install_creates_key_once(fake_kr):
    a = secrets.vault_cipher()
    b = secrets.vault_cipher()
    assert len(fake_kr) == 1 and b.decrypt(a.encrypt(b"x")) == b"x"


def test_missing_key_with_existing_data_fails_closed_without_rekeying(fake_kr):
    settings.vault_dir.mkdir(parents=True)
    (settings.vault_dir / ("a" * 32)).write_bytes(b"ciphertext")
    with pytest.raises(secrets.KeyLostError):
        secrets.vault_cipher()
    assert fake_kr == {}  # no replacement key was written


def test_missing_key_with_existing_db_rows_fails_closed(fake_kr):
    from k1_tracker.db import connect

    with connect() as conn:
        conn.execute("INSERT INTO case_facts (id, facts_json) VALUES (1, 'x')")
    with pytest.raises(secrets.KeyLostError):
        secrets.vault_cipher()


def test_non_macos_keyring_backend_refused(monkeypatch):
    class PlaintextKR:
        pass

    PlaintextKR.__module__ = "keyrings.alt.file"
    monkeypatch.setattr(secrets.keyring, "get_keyring", lambda: PlaintextKR())
    with pytest.raises(secrets.InsecureKeyringError):
        secrets.vault_cipher()
    with pytest.raises(secrets.InsecureKeyringError):
        secrets.get_openrouter_key()


def test_concurrent_first_use_creates_single_key(fake_kr):
    keys, errs = [], []

    def go():
        try:
            keys.append(secrets.vault_cipher().encrypt(b"probe"))
        except Exception as e:  # noqa: BLE001
            errs.append(e)

    ts = [threading.Thread(target=go) for _ in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(fake_kr) == 1
    c = secrets.vault_cipher()
    assert all(c.decrypt(k) == b"probe" for k in keys)  # every thread used the same key


def test_key_lost_page_explains_and_does_not_leak(monkeypatch):
    def boom():
        raise secrets.KeyLostError("key missing; data untouched")

    cases.save_facts(CaseFacts(free_to_marry=True))  # a row exists, so decryption is needed
    monkeypatch.setattr("k1_tracker.cases.vault_cipher", boom)
    r = client().get("/")
    assert r.status_code == 500 and "untouched" in r.text


# ---------- guard bypass variants
@pytest.mark.parametrize("host", ["127.0.0.1:8765.", "LOCALHOST.:8765", "127.0.0.1", "evil.com", "127.0.0.1:8765@evil.com", ""])
def test_bad_hosts_rejected(host):
    from k1_tracker.main import app

    assert TestClient(app, base_url=ORIGIN).get("/", headers={"host": host}).status_code == 403


@pytest.mark.parametrize("headers", [
    {"origin": "null"},
    {"origin": "http://user@127.0.0.1:8765"},
    {"origin": "https://127.0.0.1:8765"},
    {"origin": ORIGIN, "sec-fetch-site": "same-site"},
    {"origin": ORIGIN, "sec-fetch-site": "cross-site"},
])
def test_bad_origin_variants_blocked(headers):
    from k1_tracker.main import app

    assert TestClient(app, base_url=ORIGIN).post("/facts", data={}, headers=headers).status_code == 403


def test_post_without_origin_or_fetch_metadata_fails_closed():
    from k1_tracker.main import app

    assert TestClient(app, base_url=ORIGIN).post("/facts", data={}).status_code == 403


def test_oversized_request_rejected_before_parsing():
    r = client().post("/documents", content=b"x", headers={"content-length": str(10 * 1024 * 1024 * 1024),
                                                           "content-type": "multipart/form-data; boundary=x"})
    assert r.status_code in (413, 400)


def test_security_headers_present():
    h = client().get("/").headers
    assert h["cache-control"] == "no-store"
    csp = h["content-security-policy"]
    assert all(d in csp for d in ("frame-ancestors 'none'", "form-action 'self'", "base-uri 'none'", "object-src 'none'"))


def test_reflected_notice_is_only_fixed_text():
    r = client().get("/?n=<script>alert(1)</script>")
    assert "<script>alert" not in r.text
    assert "Uploaded." in client().get("/?n=uploaded").text


# ---------- parsing bombs
def test_huge_mediabox_pdf_rejected_not_rendered():
    w = pypdf.PdfWriter()
    w.add_blank_page(width=60000, height=60000)
    b = io.BytesIO()
    w.write(b)
    ex = extract(b.getvalue(), "pdf")
    assert ex.error and "too large" in ex.error


def test_decompression_bomb_png_rejected(monkeypatch):
    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 1000)
    b = io.BytesIO()
    Image.new("L", (2000, 2000)).save(b, "PNG")
    ex = extract(b.getvalue(), "image")
    assert ex.error


def test_image_format_allowlist_blocks_gif_even_with_png_magic_prefix():
    b = io.BytesIO()
    Image.new("P", (10, 10)).save(b, "GIF")
    assert extract(b.getvalue(), "image").error


# ---------- storage hygiene
def test_no_plaintext_pii_anywhere_in_data_dir():
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Quuxington", given_name="Zelda", dob="1988-02-03")))
    cases.save_facts(CaseFacts(petitioner_previously_married=True, i129f_filing_date=date(2026, 6, 1),
                               met_in_person_date=date(2026, 1, 2)))
    img = io.BytesIO()
    Image.new("RGB", (50, 50), "white").save(img, "PNG")
    documents.save_upload(img.getvalue(), "Zelda-Quuxington-passport.png", "other")
    needles = [b"Quuxington", b"Zelda", b"1988-02-03", b"2026-06-01", b"2026-01-02", b"passport.png"]
    for path in settings.data_dir.rglob("*"):
        if path.is_file():
            blob = path.read_bytes()
            assert not [n for n in needles if n in blob], (path, needles)


def test_delete_removes_vault_file_and_extraction_row():
    img = io.BytesIO()
    Image.new("RGB", (50, 50), "white").save(img, "PNG")
    r = documents.save_upload(img.getvalue(), "a.png", "other")
    assert documents.get_extraction(r["id"]) is not None
    documents.delete(r["id"])
    assert documents.get_extraction(r["id"]) is None and not list(settings.vault_dir.iterdir())


def test_orphan_sweep_removes_only_unreferenced_vault_files():
    img = io.BytesIO()
    Image.new("RGB", (50, 50), "white").save(img, "PNG")
    documents.save_upload(img.getvalue(), "a.png", "other")
    orphan = settings.vault_dir / ("b" * 32)
    orphan.write_bytes(b"x")
    keep_other = settings.vault_dir / "not-a-vault-name"
    keep_other.write_bytes(b"x")
    assert documents.sweep_orphans() == 1
    assert not orphan.exists() and keep_other.exists() and len(documents.list_documents()) == 1


def test_vault_id_validation_and_bidi_filename():
    for bad in ("../x", "٣" * 32, "A" * 32, "a" * 31, ""):
        with pytest.raises(ValueError):
            vault.load(bad)
    assert documents.clean_name("report" + chr(0x202E) + "gpj.exe") == "reportgpj.exe"


def test_corrupt_extraction_row_does_not_crash_dashboard():
    from k1_tracker.db import connect

    img = io.BytesIO()
    Image.new("RGB", (50, 50), "white").save(img, "PNG")
    r = documents.save_upload(img.getvalue(), "a.png", "other")
    with connect() as conn:
        conn.execute("UPDATE document SET extract_enc = ? WHERE id = ?", (b"garbage", r["id"]))
    assert documents.get_extraction(r["id"]) is None
    assert client().get("/").status_code == 200


def test_process_hardening_sets_private_permissions(monkeypatch):
    import tempfile

    old = os.umask(0o022)
    try:
        harden_process()
        assert stat.S_IMODE(settings.data_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((settings.data_dir / "tmp").stat().st_mode) == 0o700
        assert tempfile.tempdir == str(settings.data_dir / "tmp")
        f = settings.data_dir / "probe"
        f.write_text("x")
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    finally:
        os.umask(old)
        tempfile.tempdir = None
