"""Local PII redaction applied before anything is sent to an LLM.

Known identity values (names, dates of birth) are replaced first, then generic identifier patterns.
The same value always maps to the same token, so cross-references inside a document stay checkable.
The token map lives in memory only and is used to restore tokens in the model's reply for display.
"""
import re
import unicodedata
from datetime import date

from .identity import Identity

MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]

# Form-field names (suffix of the AcroForm field) whose values are always identifying.
SENSITIVE_FIELD = re.compile(
    r"(FamilyName|GivenName|MiddleName|SSN|AlienNumber|AcctIdentifier|Street|AptSteFlr|CityOrTown|CityTown|"
    r"Province|PostalCode|ZipCode|Telephone|Phone|Mobile|Email|Passport|TravelDoc|DateofBirth|DateOfBirth|"
    r"InCareof|CertificateNumber|(?<!dateof)Signature|Employer|Employed)",
    re.IGNORECASE,
)

FORM_NUMBER = re.compile(r"(?:I|G|N|DS|FS|K|H|L|E|AR|EOIR)-\d{1,4}[A-Z]?")

GENERIC = [
    ("SSN", re.compile(r"\b\d{3}[- ]?\d{2}[- ]?\d{4}\b")),
    ("ANUMBER", re.compile(r"\bA[- ]?\d{7,9}\b", re.IGNORECASE)),
    ("EMAIL", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")),
    # grouped phone numbers (3-4 digit tail groups); date-shaped numbers such as 2026-06-01 do not match
    ("PHONE", re.compile(r"(?<![\w-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}(?![\w-])")),
    ("ADDRESS", re.compile(
        r"\b\d{1,6}\s+[A-Za-z0-9 .'-]{2,40}?\s(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|"
        r"Ct|Court|Way|Pl|Place|Hwy|Highway|Pkwy|Parkway|Ter|Terr|Terrace|Cir|Circle|Trl|Trail|Sq|Square|"
        r"Loop|Aly|Alley|Row|Walk|Plz|Plaza|Run|Pass|Path|Cres|Crescent|Close|Gdns|Gardens|Hts|Heights|"
        r"Park|Pt|Point|Rte|Route)\b\.?", re.IGNORECASE)),
    ("UNIT", re.compile(r"\b(?:Apt|Apartment|Unit|Suite|Ste|Fl|Floor)\.?\s*#?\s*[A-Za-z0-9-]+\b|#\s*\d+[A-Za-z]?\b",
                        re.IGNORECASE)),
    # hyphenated reference numbers such as Z-DOC-555 (form numbers like I-129F are allowed through)
    ("REF", re.compile(r"\b[A-Z0-9]+(?:-[A-Z0-9]+){1,4}\b")),
    ("ZIP", re.compile(r"\b\d{5}(?:-\d{4})?\b")),
    # any alphanumeric run of 6-14 characters containing a digit: passport, document, case numbers
    ("ID", re.compile(r"\b(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z0-9])[A-Z0-9]{6,14}\b")),
]


def fold(s: str) -> str:
    """Remove accents so 'García' and 'Garcia' match; keeps everything else."""
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


def dob_variants(iso: str) -> list[str]:
    try:
        d = date.fromisoformat(iso)
    except ValueError:
        return []
    m, day, y = d.month, d.day, d.year
    month = MONTHS[m - 1]
    return list({
        f"{m:02d}/{day:02d}/{y}", f"{m}/{day}/{y}", f"{day:02d}/{m:02d}/{y}", f"{day}/{m}/{y}",
        f"{y}-{m:02d}-{day:02d}", f"{m:02d}-{day:02d}-{y}", f"{day:02d}.{m:02d}.{y}",
        f"{month} {day}, {y}", f"{month} {day:02d}, {y}", f"{day} {month} {y}", f"{day:02d} {month} {y}",
        f"{month[:3]} {day}, {y}", f"{day} {month[:3]} {y}", f"{day:02d} {month[:3]} {y}",
        f"{m:02d}/{day:02d}/{str(y)[2:]}",
    })


class Redactor:
    def __init__(self, ident: Identity):
        self.value_to_token: dict[str, str] = {}
        self.token_to_value: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self.known: list[str] = []          # raw sensitive strings for the leak check
        self._known_patterns: list[tuple[re.Pattern, str]] = []
        for role, p in (("PETITIONER", ident.petitioner), ("BENEFICIARY", ident.beneficiary)):
            fam, giv = p.family_name.strip(), p.given_name.strip()
            for label, val in (("FAMILY_NAME", fam), ("GIVEN_NAME", giv)):
                if len(val) >= 2:
                    self._add_known(val, f"[{role}_{label}]")
            if fam and giv:  # full-name orders first so they are consumed before the single names
                self._add_known(f"{giv} {fam}", f"[{role}_FULL_NAME]", front=True)
                self._add_known(f"{fam}, {giv}", f"[{role}_FULL_NAME]", front=True)
                self._add_known(f"{fam} {giv}", f"[{role}_FULL_NAME]", front=True)
            if p.dob:
                for v in dob_variants(p.dob):
                    self._add_known(v, f"[{role}_DOB]", front=True, word=False, restore_as=p.dob)
                self.known.append(p.dob)

    def _add_known(self, value: str, token: str, front: bool = False, word: bool = True,
                   restore_as: str | None = None) -> None:
        folded = fold(value)
        pat = re.escape(folded).replace(r"\ ", r"\s+")
        rx = re.compile(rf"(?<!\w){pat}(?!\w)" if word else pat, re.IGNORECASE)
        if front:
            self._known_patterns.insert(0, (rx, token))
        else:
            self._known_patterns.append((rx, token))
        self.known.append(folded)
        self.token_to_value.setdefault(token, restore_as or value)

    def _token(self, kind: str, value: str) -> str:
        key = f"{kind}:{value.strip().lower()}"
        if key not in self.value_to_token:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            tok = f"[{kind}_{self.counters[kind]}]"
            self.value_to_token[key] = tok
            self.token_to_value[tok] = value
        return self.value_to_token[key]

    def text(self, s: str) -> str:
        s = fold(s)
        for rx, tok in self._known_patterns:
            s = rx.sub(tok, s)
        for kind, rx in GENERIC:
            s = rx.sub(lambda m, k=kind: self._generic(k, m.group(0)), s)
        return s

    def _generic(self, kind: str, value: str) -> str:
        if value.startswith("["):
            return value
        if kind == "REF" and (FORM_NUMBER.fullmatch(value) or len(value) < 6
                              or not re.search(r"[A-Z]", value) or not re.search(r"\d", value)):
            return value  # form numbers, dates and short codes are not identifiers
        return self._token(kind, value)

    def fields(self, fields: dict[str, str]) -> dict[str, str]:
        out = {}
        for name, value in fields.items():
            out[name] = self._token("FIELD", value) if SENSITIVE_FIELD.search(name) else self.text(value)
        return out

    def leaks(self, redacted: str) -> list[str]:
        """Known sensitive strings still present after redaction (must be empty before sending)."""
        low = fold(redacted).lower()
        return [k for k in self.known if len(k) >= 3 and k.lower() in low]

    def restore(self, s: str) -> str:
        """Put real values back into the model's reply for local display only."""
        for tok in sorted(self.token_to_value, key=len, reverse=True):
            s = s.replace(tok, self.token_to_value[tok])
        return s
