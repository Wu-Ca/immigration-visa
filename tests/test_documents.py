import io
from datetime import date
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw, ImageFont

from k1_tracker import checks, documents, identity
from k1_tracker.checks import check_document
from k1_tracker.config import settings
from k1_tracker.db import connect
from k1_tracker.engine import CaseFacts
from k1_tracker.extract import Extraction, extract, sniff

TODAY = date(2026, 11, 28)
REAL_I129F = Path(__file__).parents[1] / "data/untrusted/i129f/i-129f.pdf"


def png(w=800, h=800, text=None) -> bytes:
    img = Image.new("RGB", (w, h), "white")
    if text:
        ImageDraw.Draw(img).text((40, 40), text, fill="black", font=ImageFont.load_default(size=56))
    b = io.BytesIO()
    img.save(b, "PNG")
    return b.getvalue()


def pdf_from_image(**kw) -> bytes:
    b = io.BytesIO()
    Image.open(io.BytesIO(png(**kw))).convert("RGB").save(b, "PDF")
    return b.getvalue()


# ---------- extraction
def test_sniff_uses_magic_bytes_not_names():
    assert sniff(b"%PDF-1.7 ...") == "pdf" and sniff(png()) == "image"
    assert sniff(b"MZ\x90\x00 exe") is None and sniff(b"<html>") is None and sniff(b"") is None


def test_image_extraction_dimensions_and_ocr():
    ex = extract(png(900, 300, "MARRIAGE CERTIFICATE"), "image")
    assert (ex.width, ex.height) == (900, 300) and ex.ocr_used
    assert "MARRIAGE" in ex.text.upper()


def test_scanned_pdf_falls_back_to_ocr():
    ex = extract(pdf_from_image(w=1400, h=500, text="BIRTH CERTIFICATE"), "pdf")
    assert ex.pages == 1 and ex.ocr_used and "BIRTH" in ex.text.upper()


def test_corrupt_files_report_error_not_crash():
    assert extract(b"%PDF-1.4 garbage", "pdf").error
    assert extract(b"\x89PNG\r\n\x1a\n broken", "image").error


def test_too_many_pages_rejected(monkeypatch):
    monkeypatch.setattr("k1_tracker.extract.MAX_PAGES", 1)
    b = io.BytesIO()
    imgs = [Image.new("RGB", (50, 50), "white") for _ in range(3)]
    imgs[0].save(b, "PDF", save_all=True, append_images=imgs[1:])
    assert "limit" in (extract(b.getvalue(), "pdf").error or "")


@pytest.mark.skipif(not REAL_I129F.exists(), reason="blank I-129F not downloaded")
def test_real_blank_i129f_is_parsed_including_encryption():
    ex = extract(REAL_I129F.read_bytes(), "pdf")
    assert ex.error is None and ex.pages == 12
    assert ex.form_id == "I-129F" and ex.form_edition == "01/20/25"
    assert not any("BarCode" in k for k in ex.fields)
    out = check_document("i129f_form", ex, CaseFacts(), identity.Identity(), "01/20/25", TODAY)
    blanks = [f for f in out if f.rule_id == "doc.required_blank"]
    assert len(blanks) == len(checks.I129F_REQUIRED)
    assert any(f.rule_id == "doc.edition" and f.severity == "ok" for f in out)


# ---------- pure checks
def i129f_ex(**fields):
    return Extraction(kind="pdf", pages=12, text="x", form_id="I-129F", form_edition="01/20/25",
                      fields={**{k: "v" for k in checks.I129F_REQUIRED}, **fields})


def test_outdated_edition_warns_and_current_ok():
    ex = i129f_ex()
    ex.form_edition = "11/01/20"
    out = check_document("i129f_form", ex, CaseFacts(), identity.Identity(), "01/20/25", TODAY)
    assert any(f.rule_id == "doc.edition" and f.severity == "warn" for f in out)


def test_wrong_form_detected():
    ex = i129f_ex()
    ex.form_id = "I-134"
    out = check_document("i129f_form", ex, CaseFacts(), identity.Identity(), "01/20/25", TODAY)
    assert [f.rule_id for f in out] == ["doc.form_id"] and out[0].severity == "error"


def test_identity_mismatches_names_accents_and_dob():
    ident = identity.Identity(
        petitioner=identity.Person(family_name="Smith", given_name="Jo", dob="1990-01-02"),
        beneficiary=identity.Person(family_name="García", given_name="María", dob="1992-03-04"))
    ok = i129f_ex(Pt1Line6a_FamilyName="SMITH", Pt1Line6b_GivenName="Jo", Pt1Line22_DateofBirth="01/02/1990",
                  Pt2Line1a_FamilyName="Garcia", Pt2Line1b_GivenName="maria", Pt2Line4_DateOfBirth="03/04/1992")
    assert not [f for f in check_document("i129f_form", ok, CaseFacts(), ident, "01/20/25", TODAY)
                if f.rule_id == "doc.identity"]
    bad = i129f_ex(Pt1Line6a_FamilyName="Smyth", Pt1Line6b_GivenName="Jo", Pt1Line22_DateofBirth="02/01/1990",
                   Pt2Line1a_FamilyName="Garcia", Pt2Line1b_GivenName="Maria", Pt2Line4_DateOfBirth="garbage")
    msgs = [f for f in check_document("i129f_form", bad, CaseFacts(), ident, "01/20/25", TODAY)
            if f.rule_id == "doc.identity"]
    assert len(msgs) == 3 and {m.severity for m in msgs} == {"error", "warn"}


def test_signature_date_future_and_after_filing():
    fut = i129f_ex(Pt5Line4_DateOfSignature="12/25/2026")
    assert any(f.rule_id == "doc.signature_date" for f in
               check_document("i129f_form", fut, CaseFacts(), identity.Identity(), None, TODAY))
    after = i129f_ex(Pt5Line4_DateOfSignature="06/10/2026")
    facts = CaseFacts(i129f_filing_date=date(2026, 6, 1))
    assert any(f.rule_id == "doc.signature_date" for f in
               check_document("i129f_form", after, facts, identity.Identity(), None, TODAY))


def test_flattened_form_skips_field_checks_with_info():
    ex = Extraction(kind="pdf", pages=3, text="Form I-129F petition ...")
    out = check_document("i129f_form", ex, CaseFacts(), identity.Identity(), "01/20/25", TODAY)
    assert out[0].rule_id == "doc.form_fields" and out[0].severity == "info"


def test_photo_checks_shape_and_exif_date():
    sq = Extraction(kind="image", pages=1, width=600, height=600, exif_date=date(2026, 11, 1))
    out = check_document("photo_petitioner", sq, CaseFacts(i129f_filing_date=date(2026, 11, 20)), identity.Identity(), None, TODAY)
    assert {f.rule_id: f.severity for f in out}["doc.photo_shape"] == "ok"
    assert {f.rule_id: f.severity for f in out}["doc.photo_date"] == "ok"
    old = sq.model_copy(update={"exif_date": date(2026, 1, 1), "width": 600, "height": 800})
    res = {f.rule_id: f.severity for f in check_document("photo_petitioner", old, CaseFacts(), identity.Identity(), None, TODAY)}
    assert res["doc.photo_shape"] == "warn" and res["doc.photo_date"] == "warn"
    nodate = sq.model_copy(update={"exif_date": None})
    assert {f.rule_id: f.severity for f in check_document("photo_petitioner", nodate, CaseFacts(), identity.Identity(), None, TODAY)}["doc.photo_date"] == "info"


def test_type_mismatch_and_low_ocr_quality():
    ex = Extraction(kind="image", pages=1, text="grocery list eggs milk", ocr_used=True, ocr_confidence=40)
    ids = {f.rule_id for f in check_document("marriage_termination_evidence", ex, CaseFacts(), identity.Identity(), None, TODAY)}
    assert {"doc.type_mismatch", "doc.ocr_quality"} <= ids
    good = Extraction(kind="pdf", pages=1, text="Final Decree of Divorce")
    assert not [f for f in check_document("marriage_termination_evidence", good, CaseFacts(), identity.Identity(), None, TODAY)
                if f.rule_id == "doc.type_mismatch"]


def test_every_checklist_doc_type_is_selectable():
    from k1_tracker.engine import load_rules

    needed = {t for r in load_rules()["requirements"] for t in r.get("doc_types", [])}
    assert needed <= set(checks.DOC_TYPES), needed - set(checks.DOC_TYPES)


def test_edition_from_kb_text():
    assert checks.current_edition_from_text("a Edition 01/20/25 b Edition 01/20/25 Edition 11/01/20") == "01/20/25"
    assert checks.current_edition_from_text("nothing") is None


# ---------- storage
def test_upload_validation_errors():
    with pytest.raises(documents.UploadError):
        documents.save_upload(b"MZ not a pdf", "evil.pdf", "other")
    with pytest.raises(documents.UploadError):
        documents.save_upload(png(), "a.png", "nonsense")
    with pytest.raises(documents.UploadError):
        documents.save_upload(png(), "a.png", "other", role="admin")
    with pytest.raises(documents.UploadError):
        documents.save_upload(b"", "a.png", "other")
    assert not list(settings.vault_dir.glob("*")) if settings.vault_dir.exists() else True


def test_oversize_rejected(monkeypatch):
    monkeypatch.setattr("k1_tracker.documents.MAX_BYTES", 10)
    with pytest.raises(documents.UploadError, match="larger"):
        documents.save_upload(png(), "a.png", "other")


def test_pii_is_encrypted_at_rest_and_roundtrips():
    secret = "PASSPORT X1234567 JOHN QPUBLIC"
    documents.save_upload(png(1600, 300, secret), "scan.png", "other")
    raw_db = settings.db_path.read_bytes()
    assert b"X1234567" not in raw_db and b"JOHN" not in raw_db
    assert all(b"X1234567" not in p.read_bytes() for p in settings.vault_dir.iterdir())
    (doc,) = documents.list_documents()
    assert "X1234567" in documents.get_extraction(doc["id"]).text.replace(" ", "")


def test_identity_encrypted_at_rest():
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Zxqwv", given_name="A", dob="1990-01-01")))
    assert b"Zxqwv" not in settings.db_path.read_bytes()
    assert identity.get().petitioner.family_name == "Zxqwv"


def test_filename_sanitized_duplicates_and_delete():
    r1 = documents.save_upload(png(), "../../etc/passwd\x00.png", "other")
    r2 = documents.save_upload(png(), "same.png", "other")
    assert r2["duplicate_of"] == r1["id"]
    assert documents.list_documents()[0]["display_name"] == "passwd.png"
    assert documents.duplicate_groups() == [[r1["id"], r2["id"]]]
    with connect() as conn:
        n_before = conn.execute("SELECT count(*) FROM document").fetchone()[0]
    files_before = len(list(settings.vault_dir.iterdir()))
    assert documents.delete(r1["id"]) and not documents.delete(9999)
    assert len(list(settings.vault_dir.iterdir())) == files_before - 1
    assert len(documents.list_documents()) == n_before - 1


def test_audit_log_has_no_filenames_or_pii():
    documents.save_upload(png(), "john-smith-passport.png", "other")
    with connect() as conn:
        details = " ".join(r["detail"] for r in conn.execute("SELECT detail FROM audit_log"))
    assert "john" not in details.lower() and "type=other" in details


# ---------- routes
def test_upload_route_end_to_end_and_rejections():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
        r = c.post("/documents", files={"file": ("<img src=x onerror=1>.png", png(), "image/png")},
                   data={"doc_type": "photo_petitioner", "role": "petitioner"}, follow_redirects=True)
        assert r.status_code == 200 and "<img src=x" not in r.text and "&lt;img" in r.text
        assert "Passport-style photo" in r.text and "square" in r.text
        bad = c.post("/documents", files={"file": ("x.pdf", b"MZ evil", "application/pdf")},
                     data={"doc_type": "other"}, follow_redirects=True)
        assert "Only PDF, PNG, or JPEG" in bad.text
        assert len(documents.list_documents()) == 1
        dele = c.post(f"/documents/{documents.list_documents()[0]['id']}/delete", follow_redirects=True)
        assert dele.status_code == 200 and not documents.list_documents()


def test_identity_route_saves_encrypted():
    from k1_tracker.main import app

    with TestClient(app, base_url="http://127.0.0.1:8765", headers={"Origin": "http://127.0.0.1:8765"}) as c:
        c.post("/identity", data={"pet_family": "Doe", "pet_given": "Jane", "pet_dob": "1991-05-06"})
        assert identity.get().petitioner.dob == "1991-05-06"
