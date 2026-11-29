"""Local PII redaction applied before anything is sent to an LLM.

Layers, in order: (1) names the user entered, split into parts and matched with flexible separators;
(2) dates of birth, matched by parsing any date-like text rather than by enumerating formats;
(3) generic identifier patterns (SSN, A-number, passport/ID numbers, phones, emails, addresses);
(4) extra terms the user asked to always hide. Form fields are tokenised wholesale unless known-safe.
The same value always maps to the same token. The token map stays in memory and is only used to restore
values in the model's reply for local display. Redaction is best effort: the preview page is the last gate.
"""
import re
import unicodedata
from datetime import date

from .identity import Identity

MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august",
          "september", "october", "november", "december"]
SEP = r"[\s\-'.<,]+"                       # separators allowed between name parts (incl. MRZ '<')

# Fields whose values are kept (still passed through text()); everything else is tokenised.
SAFE_FIELD = re.compile(r"country|checkbox|relationship|age|result|height|date|tofrom|exp", re.IGNORECASE)
UNSAFE_FIELD = re.compile(r"dob|date_?of_?birth|birth_?date", re.IGNORECASE)

FORM_NUMBER = re.compile(r"(?:I|G|N|DS|FS|K|H|L|E|AR|EOIR)-\d{1,4}[A-Z]?")
MRZ = re.compile(r"(?<![A-Z0-9<])[A-Z0-9]{0,12}<[A-Z0-9<]{24,}")   # passport machine-readable zone; must run before name matching
KW_ID = re.compile(
    r"\b(passport|alien|ssn|social security|licen[cs]e|document|doc|id|visa|card|case|receipt|reference|ref|file)\b"
    r"\s*(?:no\.?|number|num|nr|#)?\s*[:#]?\s*((?:[A-Z]{1,3}[ -]?)?\d[A-Z0-9]*(?:[ .-]\d[A-Z0-9]*){0,4})", re.IGNORECASE)
DATE_ONLY = re.compile(r"\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4}")

SSN_RX = re.compile(r"\b\d{3}[-. ]?\d{2}[-. ]?\d{4}\b")
ANUMBER_RX = re.compile(r"\bA[-\s.]?\d(?:[\s.-]?\d){6,8}\b", re.IGNORECASE)

THIRD_PARTY = re.compile(
    r"(?i:\b(?:father|mother|parents?|spouse|wife|husband|witness|employer|sponsor|place of birth|birthplace|born in|"
    r"city of birth|place of marriage|son|daughter|child)(?:'s name)?\b)[:\s,-]*"
    r"((?:[A-ZÀ-Þ][\w'’.-]*\.?,?\s+){0,4}[A-ZÀ-Þ][\w'’.-]*)")

GENERIC = [
    ("SSN", SSN_RX),
    ("ANUMBER", ANUMBER_RX),
    ("EMAIL", re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}")),
    ("PHONE", re.compile(r"(?<![\w-])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3,4}[\s.-]\d{3,4}(?![\w-])")),
    ("POBOX", re.compile(r"\bP\.?\s?O\.?\s?Box\s*\d+\b", re.IGNORECASE)),
    ("ADDRESS", re.compile(
        r"\b\d{1,6}[A-Za-z]?\s+(?:(?:N|S|E|W|NE|NW|SE|SW|North|South|East|West)\.?\s+)?[A-Za-z0-9 .'-]{2,40}?\s"
        r"(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|Way|Pl|Place|Hwy|Highway|"
        r"Pkwy|Parkway|Ter|Terr|Terrace|Cir|Circle|Trl|Trail|Sq|Square|Loop|Aly|Alley|Row|Walk|Plz|Plaza|Run|"
        r"Pass|Path|Cres|Crescent|Close|Gdns|Gardens|Hts|Heights|Park|Pt|Point|Rte|Route)\b\.?"
        r"(?:\s+(?:NW|NE|SW|SE|N|S|E|W)\b)?", re.IGNORECASE)),
    ("ADDRESS", re.compile(
        r"(?:\b\d{1,5}[A-Za-z]?\s+)?\b(?:Calle|Carrer|Carrera|Rue|Via|Viale|Rua|Avenida|Av\.|Strasse|Straße|Str\.|Platz|"
        r"Piazza|Plaza|Gasse|Weg)\s+(?:[\wÀ-ÿ'.-]+\s+){0,3}[\wÀ-ÿ'.-]+(?:\s*,?\s*\d{1,5}[A-Za-z]?)?\b", re.IGNORECASE)),
    ("ADDRESS", re.compile(r"\b[\wÀ-ÿ]+(?:strasse|straße|gasse|weg|platz)\s*\d{1,5}[A-Za-z]?\b", re.IGNORECASE)),
    ("UNIT", re.compile(r"\b(?:Apt|Apartment|Unit|Suite|Ste|Fl|Floor)\b\.?\s*#?\s*(?=[A-Za-z0-9-]*\d)[A-Za-z0-9-]+\b|#\s*\d+[A-Za-z]?\b",
                        re.IGNORECASE)),
    ("ZIP", re.compile(r"(?<![$\d,.])\b(?:\d{5}-\d{4}|(?:(?<=,\s)|(?<=\b[A-Z]{2}\s)|(?<=zip\s)|(?<=zip:\s)|(?<=zip code\s))\d{5})\b",
                      re.IGNORECASE)),
    ("POSTCODE", re.compile(r"\b(?:[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}|[A-Z]\d[A-Z]\s?\d[A-Z]\d)\b")),
    ("REF", re.compile(r"\b[A-Z0-9]+(?:-[A-Z0-9]+){1,4}\b")),
    # alphanumeric run of 6-14 characters containing a digit: passport, document, case numbers (any case)
    ("ID", re.compile(r"(?<![$\d,.])\b(?=[A-Z0-9]*\d)[A-Z0-9]{6,20}\b", re.IGNORECASE)),
]


OCR_CLASS = {"o": "[o0]", "0": "[o0]", "i": "[il1|]", "l": "[il1|]", "1": "[il1|]", "s": "[s5]", "5": "[s5]"}


def loose_rx(word: str) -> re.Pattern:
    """Match a name allowing 0-2 separators between letters (OCR spacing) and common OCR confusions."""
    chars = [OCR_CLASS.get(c.lower(), re.escape(c)) for c in word]
    return re.compile(r"(?<!\w)" + r"[\s\-.'’<]{0,2}".join(chars) + r"(?!\w)", re.IGNORECASE)


def fold(s: str) -> str:
    """Remove accents so 'García' and 'Garcia' match."""
    return "".join(c for c in unicodedata.normalize("NFKD", s) if not unicodedata.combining(c))


MONTH_WORDS = {  # English, Spanish, French, German, Portuguese (accent-folded)
    1: ["january", "enero", "janvier", "januar", "janeiro"], 2: ["february", "febrero", "fevrier", "februar", "fevereiro"],
    3: ["march", "marzo", "mars", "marz", "marco"], 4: ["april", "abril", "avril"], 5: ["may", "mayo", "mai", "maio"],
    6: ["june", "junio", "juin", "juni", "junho"], 7: ["july", "julio", "juillet", "juli", "julho"],
    8: ["august", "agosto", "aout"], 9: ["september", "septiembre", "setiembre", "septembre", "setembro"],
    10: ["october", "octubre", "octobre", "oktober", "outubro"], 11: ["november", "noviembre", "novembre", "novembro"],
    12: ["december", "diciembre", "decembre", "dezember", "dezembro"],
}


def _month(word: str) -> int | None:
    w = fold(word).lower().rstrip(".")
    if len(w) < 3:
        return None
    for i, names in MONTH_WORDS.items():
        if any(n.startswith(w) for n in names) or (w == "sept" and i == 9):
            return i
    return None


def _year_ok(raw: str, y: int) -> bool:
    return int(raw) == y if len(raw) == 4 else (len(raw) == 2 and int(raw) == y % 100)


def dob_variants(iso: str) -> list[str]:
    """Compact numeric forms that cannot be found by the date parser (no separators)."""
    try:
        d = date.fromisoformat(iso)
    except ValueError:
        return []
    return [f"{d.year}{d.month:02d}{d.day:02d}", f"{d.month:02d}{d.day:02d}{d.year}", f"{d.day:02d}{d.month:02d}{d.year}"]


class Redactor:
    def __init__(self, ident: Identity):
        self.value_to_token: dict[str, str] = {}
        self.token_to_value: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        self.known: list[str] = []
        self._patterns: list[tuple[re.Pattern, str]] = []
        self._dobs: list[tuple[date, str]] = []
        combos: list[tuple[re.Pattern, str]] = []
        parts_pats: list[tuple[re.Pattern, str]] = []
        for role, p in (("PETITIONER", ident.petitioner), ("BENEFICIARY", ident.beneficiary)):
            groups = {"FAMILY_NAME": p.family_name, "GIVEN_NAME": p.given_name, "MIDDLE_NAME": p.middle_name}
            split = {k: [x for x in re.split(SEP, fold(v)) if x] for k, v in groups.items() if v.strip()}
            for label, parts in split.items():
                tok = f"[{role}_{label}]"
                self.token_to_value.setdefault(tok, groups[label])
                self._patterns.append((self._rx(parts), tok))
                joined = "".join(parts)
                if len(parts) > 1 and len(joined) >= 4:
                    parts_pats.append((loose_rx(joined), tok))      # 'OBrien', 'delaCruz', 'M a r i a'
                    self.known.append(joined)
                for part in parts:
                    if len(part) >= 4:
                        parts_pats.append((loose_rx(part), tok))
                    elif len(part) == 3:
                        parts_pats.append((self._rx([part]), tok))
                    self.known.append(part)
            fam, giv, mid = (split.get(k, []) for k in ("FAMILY_NAME", "GIVEN_NAME", "MIDDLE_NAME"))
            full_tok = f"[{role}_FULL_NAME]"
            self.token_to_value.setdefault(full_tok, f"{p.given_name} {p.family_name}".strip())
            for order in ([giv, mid, fam], [giv, fam], [fam, giv, mid], [fam, giv], [fam, mid, giv]):
                flat = [x for grp in order for x in grp]
                if len({1 for g in order if g}) and all(order) and len(flat) > 1:
                    combos.append((self._rx(flat), full_tok))
            if p.dob:
                try:
                    self._dobs.append((date.fromisoformat(p.dob), f"[{role}_DOB]"))
                    self.token_to_value[f"[{role}_DOB]"] = p.dob
                    for v in dob_variants(p.dob):
                        parts_pats.append((re.compile(re.escape(v)), f"[{role}_DOB]"))
                except ValueError:
                    pass
        for i, term in enumerate(t for t in ident.extra_terms if len(t.strip()) >= 2):
            fparts = [x for x in re.split(SEP, fold(term)) if x]
            if fparts:
                tok = f"[HIDDEN_TERM_{i + 1}]"
                self.token_to_value[tok] = term.strip()
                combos.append((self._rx(fparts), tok))
                self.known.append(" ".join(fparts))
        combos.sort(key=lambda t: -len(t[0].pattern))      # longest (most specific) first
        self._patterns = combos + self._patterns + parts_pats

    @staticmethod
    def _rx(parts: list[str]) -> re.Pattern:
        return re.compile(rf"(?<!\w){SEP.join(re.escape(x) for x in parts)}(?!\w)", re.IGNORECASE)

    # ---- dates
    def _is_dob(self, y: int | None, m: int, d: int, raw_year: str) -> str | None:
        for dob, tok in self._dobs:
            if (m, d) == (dob.month, dob.day) and _year_ok(raw_year, dob.year):
                return tok
        return None

    def _dates(self, s: str) -> str:
        if not self._dobs:
            return s

        def numeric(m: re.Match) -> str:
            a, b, c = m.group(1), m.group(3), m.group(4)
            for ya, ma, da in ((c, a, b), (c, b, a), (a, b, c), (a, c, b)):   # (year, month, day) readings
                if ya in (a, c) and 1 <= int(ma) <= 12 and 1 <= int(da) <= 31:
                    tok = self._is_dob(None, int(ma), int(da), ya)
                    if tok:
                        return tok
            return m.group(0)

        def d_mon_y(m: re.Match) -> str:
            mon = _month(m.group(2))
            return (self._is_dob(None, mon, int(m.group(1)), m.group(3)) or m.group(0)) if mon else m.group(0)

        def mon_d_y(m: re.Match) -> str:
            mon = _month(m.group(1))
            return (self._is_dob(None, mon, int(m.group(2)), m.group(3)) or m.group(0)) if mon else m.group(0)

        def y_mon_d(m: re.Match) -> str:
            mon = _month(m.group(2))
            return (self._is_dob(None, mon, int(m.group(3)), m.group(1)) or m.group(0)) if mon else m.group(0)

        of = r"(?:\s+(?:of|de|del|d')\s*|[\s.,-]*)"
        word = r"([A-Za-zÀ-ÿ]{3,10})"
        s = re.sub(r"(?<!\d)(\d)\s?(\d)\s*([./-])\s*(\d)\s?(\d)\s*\3\s*(\d)\s?(\d)\s?(\d)\s?(\d)(?!\d)",
                   self._spaced, s)
        s = re.sub(r"(?<![\d/.-])(\d{1,4})([./\- ])(\d{1,2})\2(\d{1,4})(?![\d/.-])", numeric, s)
        s = re.sub(rf"(?<!\w)(\d{{1,2}})(?:st|nd|rd|th)?{of}{word}\.?{of}['’]?(\d{{2,4}})(?!\d)", d_mon_y, s)
        s = re.sub(rf"(?<!\w){word}\.?\s*(\d{{1,2}})(?:st|nd|rd|th)?,?\s+['’]?(\d{{2,4}})(?!\d)", mon_d_y, s)
        return re.sub(rf"(?<!\d)(\d{{4}})[\s.,-]+{word}\.?[\s.,-]+(\d{{1,2}})(?:st|nd|rd|th)?(?!\d)", y_mon_d, s)

    def _spaced(self, m: re.Match) -> str:
        """OCR'd dates such as '0 4 / 0 7 / 1 9 9 2' (digit pairs, separator, digit pairs, four year digits)."""
        first, second = int(m.group(1) + m.group(2)), int(m.group(4) + m.group(5))
        year = "".join(m.group(i) for i in (6, 7, 8, 9))
        for mm, dd in ((first, second), (second, first)):
            if 1 <= mm <= 12 and 1 <= dd <= 31:
                tok = self._is_dob(None, mm, dd, year)
                if tok:
                    return tok
        return m.group(0)

    # ---- tokens
    def _token(self, kind: str, value: str) -> str:
        key = f"{kind}:{re.sub(r'[^a-z0-9]', '', value.lower())}"
        if key not in self.value_to_token:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            tok = f"[{kind}_{self.counters[kind]}]"
            self.value_to_token[key] = tok
            self.token_to_value[tok] = value
        return self.value_to_token[key]

    def _generic(self, kind: str, value: str) -> str:
        if value.startswith("["):
            return value
        if kind == "REF" and (FORM_NUMBER.fullmatch(value) or len(value) < 6
                              or not re.search(r"[A-Z]", value) or not re.search(r"\d", value)):
            return value
        if kind == "ID" and value.isdigit() and len(value) == 8 and self._valid_compact_date(value):
            return value
        return self._token(kind, value)

    @staticmethod
    def _valid_compact_date(v: str) -> bool:
        for y, m, d in ((v[:4], v[4:6], v[6:]), (v[4:], v[:2], v[2:4]), (v[4:], v[2:4], v[:2])):
            try:
                date(int(y), int(m), int(d))
                return True
            except ValueError:
                continue
        return False

    def _kw_id(self, m: re.Match) -> str:
        value = m.group(2)
        if sum(c.isdigit() for c in value) < 5 or DATE_ONLY.fullmatch(value.strip()) or value.startswith("["):
            return m.group(0)
        kind = "SSN" if SSN_RX.fullmatch(value) else "ANUMBER" if ANUMBER_RX.fullmatch(value) else "ID"
        return m.group(0)[: m.start(2) - m.start(0)] + self._token(kind, value)

    def text(self, s: str) -> str:
        s = MRZ.sub(lambda m: self._token("MRZ", m.group(0)), fold(s))
        for rx, tok in self._patterns:
            s = rx.sub(tok, s)
        s = self._dates(s)
        s = KW_ID.sub(self._kw_id, s)
        s = THIRD_PARTY.sub(lambda m: m.group(0)[: m.start(1) - m.start(0)] + self._token("THIRD_PARTY", m.group(1).strip(" ,")), s)
        for kind, rx in GENERIC:
            s = rx.sub(lambda m, k=kind: self._generic(k, m.group(0)), s)
        return s

    def fields(self, fields: dict[str, str]) -> dict[str, str]:
        out = {}
        for name, value in fields.items():
            key = name[:80]
            if UNSAFE_FIELD.search(name) or not SAFE_FIELD.search(name):
                out[key] = self._token("FIELD", value)
            else:
                out[key] = self.text(value)
        return out

    def leaks(self, redacted: str) -> list[str]:
        """Known sensitive strings still present after redaction (must be empty before sending)."""
        low = fold(redacted).lower()
        found = [k for k in self.known if len(k) >= 3 and re.search(rf"(?<!\w){re.escape(k.lower())}(?!\w)", low)]
        if self._dobs and self._dates(redacted) != redacted:
            found.append("date of birth")
        return found

    def restore(self, s: str) -> str:
        for tok in sorted(self.token_to_value, key=len, reverse=True):
            s = s.replace(tok, self.token_to_value[tok])
        return s
