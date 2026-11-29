"""Regression tests from the final whole-app audit."""
import io
import json

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from PIL import Image

from k1_tracker import cases, documents, identity, llm, qa, review
from k1_tracker.config import settings, sweep_tmp
from k1_tracker.db import connect
from k1_tracker.engine import CaseFacts
from k1_tracker.extract import Extraction

ORIGIN = "http://127.0.0.1:8765"


def client(**kw):
    from k1_tracker.main import app

    return TestClient(app, base_url=ORIGIN, headers={"Origin": ORIGIN}, **kw)


@pytest.fixture
def doc(monkeypatch):
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Quuxington", given_name="Zelda")))
    img = io.BytesIO()
    Image.new("RGB", (60, 60), "white").save(img, "PNG")
    d = documents.save_upload(img.getvalue(), "a.png", "other")["id"]
    monkeypatch.setattr(documents, "get_extraction", lambda _i: Extraction(kind="pdf", pages=1, text="Zelda Quuxington text"))
    monkeypatch.setattr(review, "_snippets", lambda *a, **k: [])
    monkeypatch.setattr(llm, "get_openrouter_key", lambda: "sk-or-v1-TEST")
    cases.save_facts(CaseFacts())
    return d


def ok_transport():
    def h(req):
        h.seen.append(req)
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps({"summary": "s", "findings": []})}}]})
    h.seen = []
    return h


def test_deleting_a_document_discards_pending_previews_via_route(doc):
    prep = review.prepare(doc)
    assert review.get_prepared(prep.sha256)
    client().post(f"/documents/{doc}/delete")
    assert review.get_prepared(prep.sha256) is None and not review._prepared


def test_send_after_delete_is_refused_even_if_purge_is_bypassed(doc):
    prep = review.prepare(doc)
    documents.delete(doc)                       # deleted directly, so the route's purge did not run
    h = ok_transport()
    with pytest.raises(llm.LLMError, match="deleted"):
        review.send(prep.sha256, transport=httpx.MockTransport(h))
    assert h.seen == []                         # nothing left the machine


def test_changing_identity_or_hidden_words_invalidates_open_preview(doc):
    prep = review.prepare(doc)
    identity.save(identity.Identity(petitioner=identity.Person(family_name="Quuxington", given_name="Zelda"),
                                    extra_terms=["Springfield"]))
    h = ok_transport()
    with pytest.raises(llm.LLMError, match="changed after this preview"):
        review.send(prep.sha256, transport=httpx.MockTransport(h))
    assert h.seen == []


def test_identity_change_also_invalidates_qa_preview(embed, monkeypatch):
    from k1_tracker.kb import store

    store.init_kb()
    store.upsert_source("k", "https://u/k", "K-1", "marry within 90 days of admission " * 20, embed)
    monkeypatch.setattr(qa, "NO_MATCH_DISTANCE", 0.9)
    prep = qa.prepare_qa("marry within 90 days", embed)
    identity.save(identity.Identity(extra_terms=["Hanoi"]))
    h = ok_transport()
    with pytest.raises(llm.LLMError, match="changed after this preview"):
        qa.send_qa(prep.sha256, transport=httpx.MockTransport(h))
    assert h.seen == []


def test_unchanged_identity_still_sends(doc):
    prep = review.prepare(doc)
    h = ok_transport()
    review.send(prep.sha256, transport=httpx.MockTransport(h))
    assert len(h.seen) == 1


def test_tmp_spool_files_are_swept_at_startup():
    tmp = settings.data_dir / "tmp"
    tmp.mkdir(parents=True)
    (tmp / "tmpabc").write_bytes(b"plaintext page image")
    (tmp / "sub").mkdir()
    assert sweep_tmp() == 1 and not (tmp / "tmpabc").exists() and (tmp / "sub").exists()


def test_cross_site_get_is_blocked_but_normal_navigation_works():
    c = TestClient(__import__("k1_tracker.main", fromlist=["app"]).app, base_url=ORIGIN)
    for site in ("cross-site", "same-site"):
        assert c.get("/", headers={"sec-fetch-site": site}).status_code == 403
    for site in ("none", "same-origin"):
        assert c.get("/", headers={"sec-fetch-site": site}).status_code == 200
    assert c.get("/").status_code == 200        # non-browser clients send no header


def test_post_without_content_length_is_rejected():
    def body():
        yield b"a=1"

    r = client().post("/facts", content=body(), headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 411


def test_wrong_keychain_key_gives_friendly_message_not_traceback(monkeypatch):
    cases.save_facts(CaseFacts(free_to_marry=True))
    other = Fernet(Fernet.generate_key())
    monkeypatch.setattr("k1_tracker.cases.vault_cipher", lambda: other)
    r = client().get("/")
    assert r.status_code == 500 and "could not be decrypted" in r.text and "import-key" in r.text
    assert "Traceback" not in r.text


def test_honest_ok_labels():
    from datetime import date

    from k1_tracker.checks import check_document

    ex = Extraction(kind="pdf", pages=1, text="some readable text")
    out = check_document("other", ex, CaseFacts(), identity.Identity(), None, date(2026, 11, 28))
    assert out[0].rule_id == "doc.basic" and out[0].severity == "info"
    ph = Extraction(kind="image", pages=1, width=600, height=600, exif_date=date(2026, 11, 1))
    msgs = " ".join(f.message for f in check_document("photo_petitioner", ph, CaseFacts(), identity.Identity(), None, date(2026, 11, 20)))
    assert "can be edited or missing" in msgs


def test_audit_log_survives_and_has_no_leftover_prepared_pii(doc):
    prep = review.prepare(doc)
    review.purge(doc)
    assert not review._prepared
    with connect() as conn:
        assert "Quuxington" not in " ".join(r["detail"] for r in conn.execute("SELECT detail FROM audit_log"))
    assert prep.token_map                       # the object the caller held is theirs; the store no longer references it
