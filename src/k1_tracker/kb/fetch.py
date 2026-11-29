"""Polite fetching of official sources: robots.txt respected, rate limited, no evasion."""
import io
import re
import time
import urllib.robotparser
from urllib.parse import urlparse

import httpx
import pdfplumber
import trafilatura

UA = "k1-tracker-local/0.1 (personal, non-commercial, local use)"
DELAY_SECONDS = 2.0


class FetchBlocked(Exception):
    """Source refused automated access (robots.txt, 403, bot challenge). Use the inbox instead."""


class Fetcher:
    def __init__(self, client: httpx.Client | None = None, delay: float = DELAY_SECONDS):
        self.client = client or httpx.Client(
            headers={"User-Agent": UA}, follow_redirects=True, timeout=45
        )
        self.delay = delay
        self._robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}
        self._last = 0.0

    def _wait(self) -> None:
        gap = self.delay - (time.monotonic() - self._last)
        if gap > 0:
            time.sleep(gap)
        self._last = time.monotonic()

    def _robots_for(self, url: str):
        p = urlparse(url)
        origin = f"{p.scheme}://{p.netloc}"
        if origin not in self._robots:
            rp = urllib.robotparser.RobotFileParser()
            try:
                self._wait()
                r = self.client.get(f"{origin}/robots.txt")
                if r.status_code == 200 and "html" not in r.headers.get("content-type", ""):
                    rp.parse(r.text.splitlines())
                elif r.status_code in (403, 429) or r.status_code >= 500:
                    rp = None  # cannot confirm permission -> treat as blocked
                else:
                    rp.parse([])  # 404 / HTML fallback page: no robots rules
            except httpx.HTTPError:
                rp = None
            self._robots[origin] = rp
        return self._robots[origin]

    def get(self, url: str) -> httpx.Response:
        rp = self._robots_for(url)
        if rp is None or not rp.can_fetch(UA, url):
            raise FetchBlocked(f"robots.txt disallows or is unavailable for {url}")
        self._wait()
        r = self.client.get(url)
        challenged = "cloudflare" in r.text[:4000].lower() and "Attention Required" in r.text[:2000]
        if r.status_code in (401, 403, 429) or challenged:
            raise FetchBlocked(f"{url} refused automated access (HTTP {r.status_code})")
        r.raise_for_status()
        return r

    def ecfr_text(self, spec: str) -> str:
        """spec like 'ecfr:title-8:part=214:section=214.2'."""
        _, title, part, section = spec.split(":")
        n = title.split("-")[1]
        meta = self.get("https://www.ecfr.gov/api/versioner/v1/titles.json").json()
        date = next(t["up_to_date_as_of"] for t in meta["titles"] if str(t["number"]) == n)
        r = self.get(
            f"https://www.ecfr.gov/api/versioner/v1/full/{date}/title-{n}.xml?{part}&{section}"
        )
        return html_text_from_xml(r.text)


def html_text_from_xml(xml: str) -> str:
    text = re.sub(r"</(P|HEAD|DIV\d|FP|EXTRACT)>", "\n\n", xml)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def extract_html(html: str) -> str:
    return trafilatura.extract(html, include_tables=True, include_links=False) or ""


def extract_html_selector(html: str, xpath: str) -> str:
    """Extract text from the first element matching `xpath`, keeping block-level line breaks."""
    import lxml.html

    nodes = lxml.html.fromstring(html).xpath(xpath)
    if not nodes:
        return ""
    root = nodes[0]
    for el in root.iter("div", "p", "li", "h1", "h2", "h3", "h4", "br"):
        el.tail = "\n\n" + (el.tail or "")
    text = root.text_content()
    return re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t\u00a0]+", " ", text)).strip()


def extract_pdf(data: bytes) -> str:
    with pdfplumber.open(io.BytesIO(data)) as pdf:
        return "\n\n".join((page.extract_text() or "") for page in pdf.pages)


def apply_slice(text: str, start: str | None, end: str | None, last: bool = False) -> str:
    if start:
        matches = list(re.finditer(start, text))
        if matches:
            text = text[(matches[-1] if last else matches[0]).start():]
    if end:
        m = re.search(end, text[1:])
        if m:
            text = text[: m.start() + 1]
    return text
