"""Safe, local extraction from uploaded PDFs and images. Untrusted input: every parser is bounded."""
import io
import re
import time
import warnings
from datetime import date, datetime

import pdfplumber
import pypdf
import pytesseract
from PIL import Image, ImageOps, UnidentifiedImageError
from pydantic import BaseModel

MAX_BYTES = 25 * 1024 * 1024
MAX_PAGES = 60
MAX_OCR_PAGES = 12
MAX_PIXELS = 60_000_000
OCR_TIMEOUT = 40
OCR_TOTAL_BUDGET = 120      # seconds across all pages of one document
OCR_DPI = 200
Image.MAX_IMAGE_PIXELS = MAX_PIXELS


class Extraction(BaseModel):
    kind: str                                   # pdf | image
    pages: int = 0
    text: str = ""
    fields: dict[str, str] = {}
    ocr_used: bool = False
    ocr_confidence: float | None = None         # 0-100, mean word confidence
    width: int | None = None
    height: int | None = None
    exif_date: date | None = None
    form_id: str | None = None                  # e.g. "I-129F" from the form's barcode field
    form_edition: str | None = None             # e.g. "01/20/25"
    error: str | None = None


def sniff(data: bytes) -> str | None:
    """Identify by magic bytes, never by filename or client-supplied content type."""
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")):
        return "image"
    return None


def _short(name: str) -> str:
    return re.sub(r"\[\d+\]", "", name.split(".")[-1])


def _pdf_fields(reader: pypdf.PdfReader) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        raw = reader.get_fields() or {}
    except Exception:  # noqa: BLE001 - malformed forms must not crash intake
        return out
    for key, f in raw.items():
        val = f.get("/V")
        if val in (None, "", "/Off"):
            continue
        out[_short(key)] = str(val)
    return out


def _ocr_image(img: Image.Image) -> tuple[str, float | None]:
    img = ImageOps.exif_transpose(img).convert("L")
    data = pytesseract.image_to_data(img, output_type=pytesseract.Output.DICT, timeout=OCR_TIMEOUT)
    words, confs = [], []
    for w, c in zip(data["text"], data["conf"], strict=True):
        if w.strip():
            words.append(w)
            try:
                if float(c) >= 0:
                    confs.append(float(c))
            except ValueError:
                pass
    return " ".join(words), (sum(confs) / len(confs) if confs else None)


def _extract_pdf(data: bytes, ocr: bool) -> Extraction:
    ex = Extraction(kind="pdf")
    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
        if reader.is_encrypted and not reader.decrypt(""):
            ex.error = "The PDF is password-protected. Remove the password and upload it again."
            return ex
        ex.pages = len(reader.pages)
        if ex.pages == 0:
            ex.error = "The PDF has no pages."
            return ex
        if ex.pages > MAX_PAGES:
            ex.error = f"The PDF has {ex.pages} pages; the limit is {MAX_PAGES}."
            return ex
        ex.fields = _pdf_fields(reader)
        for k, v in ex.fields.items():
            m = re.fullmatch(r"([A-Za-z0-9-]+)\|(\d\d/\d\d/\d\d)\|\d+", v) if "BarCode" in k else None
            if m:
                ex.form_id, ex.form_edition = m.group(1), m.group(2)
                break
        ex.fields = {k: v for k, v in ex.fields.items() if "BarCode" not in k}
        parts: list[str] = []
        try:
            with pdfplumber.open(io.BytesIO(data), password="") as pdf:
                parts = [(p.extract_text() or "") for p in pdf.pages]
        except Exception:  # noqa: BLE001 - fall back to pypdf text
            parts = [(p.extract_text() or "") for p in reader.pages]
        ex.text = "\n\n".join(parts).strip()
        if ocr and len(ex.text) < 30 * ex.pages and not ex.fields:
            ocr_text, confs = [], []
            start = time.monotonic()
            with pdfplumber.open(io.BytesIO(data), password="") as pdf:
                for page in pdf.pages[:MAX_OCR_PAGES]:
                    if page.width * page.height * (OCR_DPI / 72) ** 2 > MAX_PIXELS:
                        ex.error = "A page is too large to scan safely. Re-save the PDF at a normal page size."
                        return ex
                    if time.monotonic() - start > OCR_TOTAL_BUDGET:
                        break
                    t, c = _ocr_image(page.to_image(resolution=OCR_DPI).original)
                    ocr_text.append(t)
                    if c is not None:
                        confs.append(c)
            ex.text, ex.ocr_used = "\n\n".join(ocr_text).strip(), True
            ex.ocr_confidence = sum(confs) / len(confs) if confs else None
    except Exception as e:  # noqa: BLE001 - untrusted file: report, never crash
        ex.error = f"Could not read the PDF ({type(e).__name__})."
    return ex


def _exif_date(img: Image.Image) -> date | None:
    try:
        exif = img.getexif()
        raw = exif.get_ifd(0x8769).get(0x9003) or exif.get(0x0132)
        return datetime.strptime(str(raw)[:10], "%Y:%m:%d").date() if raw else None
    except (ValueError, TypeError, KeyError):
        return None


def _extract_image(data: bytes, ocr: bool) -> Extraction:
    ex = Extraction(kind="image", pages=1)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            img = Image.open(io.BytesIO(data), formats=["PNG", "JPEG"])
            img.load()
            ex.width, ex.height = img.size
            ex.exif_date = _exif_date(img)
            if ocr:
                ex.text, ex.ocr_confidence = _ocr_image(img)
                ex.ocr_used = True
            img.close()
    except (UnidentifiedImageError, OSError, Image.DecompressionBombError, Image.DecompressionBombWarning,
            ValueError) as e:
        ex.error = f"Could not read the image ({type(e).__name__})."
    return ex


def extract(data: bytes, kind: str, ocr: bool = True) -> Extraction:
    return _extract_pdf(data, ocr) if kind == "pdf" else _extract_image(data, ocr)
