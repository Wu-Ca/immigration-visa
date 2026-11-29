import httpx
import pytest

from k1_tracker.config import settings
from k1_tracker.kb import ingest, store
from k1_tracker.kb.chunk import chunk_text
from k1_tracker.kb.fetch import FetchBlocked, Fetcher, apply_slice, html_text_from_xml


def make_fetcher(handler):
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)
    return Fetcher(client, delay=0)


def test_chunker_respects_size_and_keeps_all_text():
    text = "\n\n".join(f"Paragraph {i}. " + "word " * 60 for i in range(10))
    chunks = chunk_text(text, max_chars=700, overlap=50)
    assert len(chunks) > 3
    assert all(len(c) <= 700 + 60 for c in chunks)
    assert "Paragraph 9." in chunks[-1]
    assert chunk_text("") == []


def test_chunker_splits_single_giant_paragraph():
    assert len(chunk_text("Sentence one. " * 500, max_chars=500)) > 5


def test_apply_slice():
    t = "intro\n(k) Fiance(e) text here\n(l) other"
    assert apply_slice(t, r"\(k\)\s+Fianc", r"\n\s*\(l\)\s") == "(k) Fiance(e) text here"
    assert apply_slice(t, None, None) == t


def test_ecfr_xml_to_text():
    out = html_text_from_xml("<DIV8><HEAD>§ 1</HEAD><P>Hello <I>world</I></P></DIV8>")
    assert "Hello world" in out and "<" not in out


def test_robots_disallow_blocks():
    def h(req):
        if req.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /secret", headers={"content-type": "text/plain"})
        return httpx.Response(200, text="ok")

    f = make_fetcher(h)
    with pytest.raises(FetchBlocked):
        f.get("https://example.gov/secret/page")
    assert f.get("https://example.gov/public").text == "ok"


def test_cloudflare_challenge_and_403_are_reported_not_evaded():
    f = make_fetcher(lambda req: httpx.Response(403, text="<title>Attention Required! | Cloudflare</title>"))
    with pytest.raises(FetchBlocked):
        f.get("https://travel.example.gov/x")


def test_robots_403_treated_as_blocked():
    def h(req):
        return httpx.Response(403) if req.url.path == "/robots.txt" else httpx.Response(200, text="ok")

    with pytest.raises(FetchBlocked):
        make_fetcher(h).get("https://x.gov/page")


def test_upsert_search_and_change_detection(embed):
    store.init_kb()
    visa = "The K-1 visa lets a fiance enter the United States to marry within 90 days. " * 8
    other = "Naturalization requires continuous residence and good moral character. " * 8
    assert store.upsert_source("a", "https://u/a", "K-1", visa, embed) == "new"
    assert store.upsert_source("b", "https://u/b", "Naturalization", other, embed) == "new"
    assert store.upsert_source("a", "https://u/a", "K-1", visa, embed) == "unchanged"

    hits = store.search("marry within 90 days fiance visa", embed, k=2)
    assert hits[0]["key"] == "a"
    assert hits[0]["url"] == "https://u/a" and hits[0]["fetched_at"]

    assert store.upsert_source("a", "https://u/a", "K-1", visa + " Updated rule.", embed) == "changed"
    assert len(store.list_sources()) == 2


def test_refresh_reports_blocked_and_continues(embed, monkeypatch):
    def h(req):
        if "blocked.gov" in str(req.url):
            return httpx.Response(403, text="nope")
        if req.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(200, text="<html><body><article><p>" + "K-1 fiance visa details. " * 30 + "</p></article></body></html>")

    monkeypatch.setattr(ingest, "load_sources", lambda: [
        {"key": "ok", "url": "https://good.gov/p", "title": "Good", "kind": "html"},
        {"key": "bad", "url": "https://blocked.gov/p", "title": "Bad", "kind": "html"},
    ])
    res = ingest.refresh(embed=embed, fetcher=make_fetcher(h))
    assert res == {"ok": "new", "bad": "blocked"}


def test_inbox_import_with_sidecar_url(embed):
    inbox = settings.data_dir / "inbox"
    inbox.mkdir(parents=True)
    (inbox / "k1page.txt").write_text("K-1 visa interview requirements. " * 20)
    (inbox / "k1page.txt.url").write_text("https://travel.state.gov/k1")
    assert ingest.import_inbox(embed=embed) == {"k1page.txt": "new"}
    hit = store.search("interview requirements", embed, k=1)[0]
    assert hit["url"] == "https://travel.state.gov/k1" and hit["origin"] == "manual"


def test_sources_file_is_valid():
    srcs = ingest.load_sources()
    assert len({s["key"] for s in srcs}) == len(srcs)
    assert all(s["kind"] in {"html", "pdf", "ecfr"} for s in srcs)


def test_slice_last_skips_table_of_contents():
    t = "TOC\n(k) Spouses, Fiancées\n(l) Intra\nBODY\n\n(k) Spouses, Fiancées—(1) real text here\n\n(l) Intracompany"
    out = apply_slice(t, r"\(k\) Spouses, Fianc", r"\n\s*\(l\) Intracompany", last=True)
    assert out.startswith("(k) Spouses, Fiancées—(1) real text") and "BODY" not in out


def test_selector_extraction_keeps_statute_body_and_breaks():
    from k1_tracker.kb.fetch import extract_html_selector

    html = ("<html><body><nav>menu</nav><div class='section'><div>(d) first</div>"
            "<div>(1) ninety days</div></div></body></html>")
    out = extract_html_selector(html, "//div[@class='section']")
    assert "menu" not in out and "(d) first\n\n(1) ninety days" in out.replace("\n\n\n", "\n\n")
    assert extract_html_selector(html, "//div[@class='nope']") == ""


def test_refresh_rejects_source_missing_expected_phrases(embed):
    page = "<html><body><article><p>" + "unrelated boilerplate text only. " * 30 + "</p></article></body></html>"
    f = make_fetcher(lambda r: httpx.Response(404) if r.url.path == "/robots.txt" else httpx.Response(200, text=page))
    import k1_tracker.kb.ingest as ing

    ing_sources = [{"key": "x", "url": "https://a.gov/p", "title": "X", "kind": "html", "expect": ["ninety days"]}]
    orig = ing.load_sources
    ing.load_sources = lambda: ing_sources
    try:
        res = ing.refresh(embed=embed, fetcher=f)
    finally:
        ing.load_sources = orig
    assert res["x"].startswith("rejected") and store.list_sources() == []
