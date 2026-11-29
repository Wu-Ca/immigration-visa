"""Build/refresh the knowledge base from sources.yaml and the manual inbox."""
from pathlib import Path

import yaml

from .. import audit
from ..config import settings
from . import store
from .fetch import (
    FetchBlocked,
    Fetcher,
    apply_slice,
    extract_html,
    extract_html_selector,
    extract_pdf,
)

SOURCES_FILE = Path(__file__).with_name("sources.yaml")


def load_sources() -> list[dict]:
    return yaml.safe_load(SOURCES_FILE.read_text())["sources"]


def fetch_source(f: Fetcher, src: dict) -> str:
    kind = src["kind"]
    if kind == "ecfr":
        text = f.ecfr_text(src["url"])
    elif kind == "pdf":
        text = extract_pdf(f.get(src["url"]).content)
    else:
        html = f.get(src["url"]).text
        text = (extract_html_selector(html, src["selector"]) if src.get("selector")
                else extract_html(html))
    return apply_slice(text, src.get("slice_start"), src.get("slice_end"), src.get("slice_last", False))


def missing_expectations(text: str, src: dict) -> list[str]:
    low = text.lower()
    return [p for p in src.get("expect", []) if p.lower() not in low]


def refresh(embed=None, fetcher: Fetcher | None = None, only: set[str] | None = None) -> dict:
    """Scrape all sources. Returns {key: new|changed|unchanged|blocked|error:<msg>|empty}."""
    store.init_kb()
    embed = embed or store.default_embedder()
    f = fetcher or Fetcher()
    results: dict[str, str] = {}
    for src in load_sources():
        if only and src["key"] not in only:
            continue
        try:
            text = fetch_source(f, src)
            if len(text.strip()) < 200:
                results[src["key"]] = "empty"
                continue
            missing = missing_expectations(text, src)
            if missing:  # extraction almost certainly dropped the real content: do not ingest
                results[src["key"]] = f"rejected:missing {missing}"
                continue
            results[src["key"]] = store.upsert_source(
                src["key"], src["url"], src["title"], text, embed)
        except FetchBlocked:
            results[src["key"]] = "blocked"
        except Exception as e:  # noqa: BLE001 - one bad source must not abort the refresh
            results[src["key"]] = f"error:{type(e).__name__}"
    audit.log("kb_refresh", ", ".join(f"{k}={v}" for k, v in results.items()))
    return results


def import_inbox(embed=None) -> dict:
    """Ingest PDFs/HTML/TXT that the user saved by hand into data/inbox/ (e.g. travel.state.gov pages).

    An optional sidecar `<file>.url` holds the original URL for citation.
    """
    store.init_kb()
    embed = embed or store.default_embedder()
    inbox = settings.data_dir / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    out: dict[str, str] = {}
    for p in sorted(inbox.iterdir()):
        if p.suffix.lower() not in {".pdf", ".html", ".htm", ".txt", ".md"}:
            continue
        if p.suffix.lower() == ".pdf":
            text = extract_pdf(p.read_bytes())
        elif p.suffix.lower() in {".html", ".htm"}:
            text = extract_html(p.read_text(errors="ignore"))
        else:
            text = p.read_text(errors="ignore")
        side = p.with_suffix(p.suffix + ".url")
        url = side.read_text().strip() if side.exists() else f"file:{p.name}"
        out[p.name] = store.upsert_source(f"inbox-{p.stem}", url, p.stem, text, embed, origin="manual")
    audit.log("kb_import_inbox", ", ".join(f"{k}={v}" for k, v in out.items()))
    return out
