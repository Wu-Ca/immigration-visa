"""Regression tests from the second independent audit (leaks, OCR noise, ReDoS)."""
import time

import pytest

from k1_tracker import identity
from k1_tracker.redact import Redactor

P = identity.Person


def red(pet=None, ben=None, extra=()):
    return Redactor(identity.Identity(petitioner=pet or P(family_name="Smith", given_name="John", dob="1985-03-07"),
                                      beneficiary=ben or P(), extra_terms=list(extra)))


def clean(out: str) -> str:
    return out.lower().replace("[", "").replace("]", "")


# ---------- ReDoS / performance
@pytest.mark.parametrize("payload", ["a" * 100_000, "A" * 100_000, "é" * 100_000, "1234567890" * 10_000,
                                     "A1" * 50_000, "A1-" * 33_000, "1-" * 50_000, "<" * 100_000, "a@" * 30_000,
                                     "A" * 60_000 + "<" + "A" * 30_000, " ".join(["Smith"] * 15_000)])
def test_redaction_is_fast_on_adversarial_100kb_inputs(payload):
    r = red(ben=P(family_name="Garcia", given_name="Maria", dob="1990-01-02"))
    t = time.perf_counter()
    r.text(payload)
    assert time.perf_counter() - t < 3.0, f"too slow on {payload[:10]!r}"


def test_prepare_caps_text_before_redaction(monkeypatch):
    import io

    from PIL import Image

    from k1_tracker import cases, documents, review
    from k1_tracker.engine import CaseFacts
    from k1_tracker.extract import Extraction

    identity.save(identity.Identity(petitioner=P(family_name="Smith", given_name="John")))
    b = io.BytesIO()
    Image.new("RGB", (50, 50), "white").save(b, "PNG")
    d = documents.save_upload(b.getvalue(), "a.png", "other")["id"]
    monkeypatch.setattr(documents, "get_extraction", lambda _i: Extraction(kind="pdf", pages=1, text="a" * 2_000_000))
    monkeypatch.setattr(review, "_snippets", lambda *a, **k: [])
    cases.save_facts(CaseFacts())
    t = time.perf_counter()
    prep = review.prepare(d)
    assert time.perf_counter() - t < 5 and len(prep.body["messages"][1]["content"]) < review.MAX_TEXT_CHARS + 6000


# ---------- compound / noisy names
@pytest.mark.parametrize("stored,text", [
    ("O'Brien", "Sean OBRIEN"), ("O'Brien", "OBrien"), ("O'Brien", "O Brien"), ("de la Cruz", "DELACRUZ"),
    ("de la Cruz", "delaCruz"), ("van der Berg", "vanderberg"), ("van der Berg", "P<<VANDERBERG"),
    ("Min-jun", "KIM MINJUN"), ("Min-jun", "Min jun"), ("Sukarno", "Su-karno"), ("García López", "GARCIALOPEZ"),
])
def test_compound_names_with_shifted_separators(stored, text):
    out = red(ben=P(family_name=stored, given_name="")).text(f"x {text} y")
    # only the generic first/last-name word (e.g. 'Kim', 'Sean') may remain; the stored name must be gone
    probe = stored.lower().replace("'", "").replace("-", "").replace(" ", "")
    assert probe not in clean(out).replace(" ", "").replace("<", "").replace("-", ""), (stored, text, out)


@pytest.mark.parametrize("text", ["M a r i a  G a r c i a", "MAR1A GARC1A", "J0hn Sm1th", "Jo hn Sm ith", "S m i t h",
                                  "SM1TH", "J O H N"])
def test_ocr_noise_and_spaced_letters(text):
    out = red(pet=P(family_name="Smith", given_name="John"), ben=P(family_name="Garcia", given_name="Maria")).text(text)
    assert not any(w in clean(out).replace(" ", "") for w in ("maria", "garcia", "john", "smith", "mar1a", "garc1a", "j0hn", "sm1th")), out


# ---------- dates
@pytest.mark.parametrize("text", [
    "4 de julio de 1992", "4 July 1992", "Jul 4, '92", "4th of July 1992", "04 julho 1992", "4. Juli 1992",
    "4 juillet 1992", "0 4 / 0 7 / 1 9 9 2", "July 4 '92", "1992 July 4", "07/04/92", "4/7/92",
])
def test_dob_multilingual_and_noisy(text):
    r = red(pet=P(family_name="Smith", given_name="John", dob="1992-07-04"))
    out = r.text(f"born {text} in town")
    assert "[PETITIONER_DOB]" in out, (text, out)


def test_other_dates_kept_with_new_date_rules():
    out = red(pet=P(dob="1992-07-04")).text("signed 5 July 1992? no: filed 4 de julio de 2026, Jul 5, 1992, 0 5 / 0 7 / 1 9 9 2")
    assert "[PETITIONER_DOB]" not in out and "4 de julio de 2026" in out and "Jul 5, 1992" in out


# ---------- derived ids, postcodes, third parties
@pytest.mark.parametrize("text,needle", [
    ("CURP GARM920704MJCRRR09", "GARM920704"), ("London N8 9HG", "N8 9HG"), ("Toronto M5V 2T6", "M5V"),
    ("Springfield, IL 62704", "62704"), ("zip 94110", "94110"), ("ZIP code 94110-1234", "94110"),
])
def test_curp_and_postcodes(text, needle):
    assert needle not in Redactor(identity.Identity()).text(text)


@pytest.mark.parametrize("text,needle", [
    ("Father: Roberto Garcia Hernandez  Mother: Ana Lopez de Garcia", "Roberto"),
    ("Mother: Ana Lopez de Garcia", "Ana"),
    ("Place of birth: Lagos, Nigeria", "Lagos"), ("Employer: Acme Industries Inc", "Acme"),
    ("Witness: Joe Q. Public", "Joe"), ("born in San Salvador", "Salvador"), ("Spouse Maria Elena Ortiz", "Ortiz"),
])
def test_third_parties_after_labels(text, needle):
    assert needle not in Redactor(identity.Identity()).text(text)


def test_over_redaction_after_changes_stays_small():
    out = Redactor(identity.Identity()).text(
        "Item 12345 on page 3; Form I-129F edition 01/20/25 filed 2026-06-01; fee $12,345.67; the 90 days and 2 years rules; "
        "Mother's day is not relevant")
    for keep in ("Item 12345", "I-129F", "01/20/25", "2026-06-01", "$12,345.67", "90 days", "2 years"):
        assert keep in out, (keep, out)
