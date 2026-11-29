"""Deterministic, local document checks. Pure functions: extraction + facts in, findings out."""
import re
from datetime import date, datetime

from .engine import CaseFacts, Citation, Finding
from .extract import Extraction
from .identity import Identity, Person, norm_name

# Doc types the user can pick. Keys match `doc_types` in rules/k1.yaml where they overlap.
DOC_TYPES: dict[str, str] = {
    "i129f_form": "Form I-129F (filled)",
    "us_citizenship_evidence": "Evidence of U.S. citizenship",
    "photo_petitioner": "Passport-style photo (petitioner)",
    "photo_beneficiary": "Passport-style photo (beneficiary)",
    "marriage_termination_evidence": "Divorce decree / annulment / death certificate",
    "name_change_evidence": "Legal name change document",
    "intent_to_marry_evidence": "Statement or evidence of intent to marry",
    "in_person_meeting_evidence": "Evidence of in-person meeting",
    "imb_consent": "International marriage broker consent form",
    "relationship_evidence": "Proof of relationship",
    "medical_exam": "Medical examination",
    "ds160_confirmation": "DS-160 confirmation",
    "i134": "Form I-134",
    "marriage_certificate": "Marriage certificate",
    "i797_approval": "I-797 approval notice",
    "photo_id": "Government photo ID",
    "birth_certificate": "Birth certificate",
    "passport_visa_page": "Passport page with visa",
    "i94": "Form I-94",
    "i864": "Form I-864",
    "i693": "Form I-693",
    "other": "Other",
}

# Light keyword sanity check: warn if a document clearly does not look like its slot.
KEYWORDS: dict[str, tuple[str, ...]] = {
    "us_citizenship_evidence": ("passport", "birth", "naturalization", "citizenship", "nacimiento", "fs-240"),
    "marriage_termination_evidence": ("divorce", "dissolution", "annul", "death", "decree"),
    "marriage_certificate": ("marriage", "matrimon", "certificate"),
    "birth_certificate": ("birth", "nacimiento", "born"),
    "i797_approval": ("i-797", "notice of action", "approval"),
}

I129F = Citation(source="uscis-i129f-instructions", ref="Evidence item 5, Photographs")
# Fields a filled I-129F should not leave blank. These come from the form's own structure
# (name, date of birth, signature date), not from a USCIS statement about required items.
I129F_REQUIRED = {
    "Pt1Line6a_FamilyName": "Petitioner family name (Part 1)",
    "Pt1Line6b_GivenName": "Petitioner given name (Part 1)",
    "Pt1Line22_DateofBirth": "Petitioner date of birth (Part 1)",
    "Pt2Line1a_FamilyName": "Beneficiary family name (Part 2)",
    "Pt2Line1b_GivenName": "Beneficiary given name (Part 2)",
    "Pt2Line4_DateOfBirth": "Beneficiary date of birth (Part 2)",
    "Pt2Line8_CountryOfBirth": "Beneficiary country of birth (Part 2)",
    "Pt5Line4_DateOfSignature": "Petitioner signature date (Part 5)",
}


def parse_form_date(s: str) -> date | None:
    for fmt in ("%m/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(s.strip(), fmt).date()
        except ValueError:
            continue
    return None


def _f(rule: str, sev: str, msg: str, cite: Citation | None = None) -> Finding:
    return Finding(rule_id=rule, severity=sev, message=msg, cite=cite)


def _compare_person(label: str, p: Person, fam: str | None, giv: str | None, dob: str | None) -> list[Finding]:
    out: list[Finding] = []
    if p.family_name and fam and norm_name(p.family_name) != norm_name(fam):
        out.append(_f("doc.identity", "error", f"{label} family name on the form ({fam}) does not match the name you entered ({p.family_name})."))
    if p.given_name and giv and norm_name(p.given_name) != norm_name(giv):
        out.append(_f("doc.identity", "error", f"{label} given name on the form ({giv}) does not match the name you entered ({p.given_name})."))
    if p.dob and dob:
        fd = parse_form_date(dob)
        if fd is None:
            out.append(_f("doc.identity", "warn", f"{label} date of birth on the form ('{dob}') is not a readable date."))
        elif fd.isoformat() != p.dob:
            out.append(_f("doc.identity", "error", f"{label} date of birth on the form ({fd}) does not match the date you entered ({p.dob})."))
    return out


def check_i129f(ex: Extraction, facts: CaseFacts, ident: Identity, current_edition: str | None,
                today: date) -> list[Finding]:
    out: list[Finding] = []
    if ex.form_id and ex.form_id != "I-129F":
        out.append(_f("doc.form_id", "error", f"This looks like Form {ex.form_id}, not Form I-129F."))
        return out
    if not ex.fields and not ex.form_id:
        out.append(_f("doc.form_fields", "info",
                      "No fillable form fields were found (a scan or flattened copy), so field-level checks were skipped. "
                      "The text is still available for the AI review."))
        return out
    if ex.form_edition and current_edition:
        if ex.form_edition != current_edition:
            out.append(_f("doc.edition", "warn",
                          f"This form is edition {ex.form_edition}; the edition in the knowledge base is {current_edition}. "
                          "Check uscis.gov/i-129f for whether the older edition is still accepted.",
                          Citation(source="uscis-i129f-form", ref="Form edition")))
        else:
            out.append(_f("doc.edition", "ok", f"Form edition {ex.form_edition} matches the edition in the saved knowledge base. Check uscis.gov/i-129f for anything newer."))
    for key, label in I129F_REQUIRED.items():
        if not ex.fields.get(key, "").strip():
            out.append(_f("doc.required_blank", "warn", f"{label} is blank."))
    out += _compare_person("Petitioner", ident.petitioner, ex.fields.get("Pt1Line6a_FamilyName"),
                           ex.fields.get("Pt1Line6b_GivenName"), ex.fields.get("Pt1Line22_DateofBirth"))
    out += _compare_person("Beneficiary", ident.beneficiary, ex.fields.get("Pt2Line1a_FamilyName"),
                           ex.fields.get("Pt2Line1b_GivenName"), ex.fields.get("Pt2Line4_DateOfBirth"))
    sig = ex.fields.get("Pt5Line4_DateOfSignature")
    if sig:
        sd = parse_form_date(sig)
        if sd and sd > today:
            out.append(_f("doc.signature_date", "error", f"The signature date ({sd}) is in the future."))
        elif sd and facts.i129f_filing_date and sd > facts.i129f_filing_date:
            out.append(_f("doc.signature_date", "error", f"The signature date ({sd}) is after the filing date you entered ({facts.i129f_filing_date})."))
    if not ex.text and not ex.fields:
        out.append(_f("doc.no_text", "warn", "No text could be read from this form."))
    out.append(_f("doc.signature_manual", "info",
                  "A handwritten signature cannot be verified here. Confirm the printed form is signed in ink before filing.",
                  Citation(source="uscis-i129f-instructions", ref="Filing instructions")))
    return out


def check_photo(ex: Extraction, facts: CaseFacts, today: date) -> list[Finding]:
    out: list[Finding] = []
    if ex.width and ex.height:
        ratio = ex.width / ex.height
        if abs(ratio - 1) > 0.02:
            out.append(_f("doc.photo_shape", "warn",
                          f"The photo is {ex.width}x{ex.height}px (not square). USCIS asks for 2 by 2 inch photos.", I129F))
        else:
            out.append(_f("doc.photo_shape", "ok", "The photo is square, consistent with the 2 by 2 inch requirement.", I129F))
    ref = facts.i129f_filing_date or today
    if ex.exif_date:
        age = (ref - ex.exif_date).days
        if age > 30:
            out.append(_f("doc.photo_date", "warn", f"The photo's embedded date ({ex.exif_date}) is {age} days before filing; USCIS requires photos taken within 30 days of filing.", I129F))
        elif age < 0:
            out.append(_f("doc.photo_date", "info", "The photo's embedded date is after the filing date you entered; check the dates."))
        else:
            out.append(_f("doc.photo_date", "ok", f"The photo's embedded date is {age} days before filing (limit 30). This metadata can be edited or missing, so confirm when it was taken.", I129F))
    else:
        out.append(_f("doc.photo_date", "info", "No date is embedded in this photo, so the 30-day rule cannot be checked. Confirm when it was taken.", I129F))
    out.append(_f("doc.photo_manual", "info", "Background, head size and framing are not checked here. Compare against the instructions before printing."))
    return out


def check_document(doc_type: str, ex: Extraction, facts: CaseFacts, ident: Identity,
                   current_edition: str | None = None, today: date | None = None) -> list[Finding]:
    today = today or date.today()
    if ex.error:
        return [_f("doc.unreadable", "error", ex.error)]
    out: list[Finding] = []
    if doc_type.startswith("photo_"):
        return check_photo(ex, facts, today)
    if ex.ocr_used and ex.ocr_confidence is not None and ex.ocr_confidence < 60:
        out.append(_f("doc.ocr_quality", "warn", f"The scan is hard to read (OCR confidence {ex.ocr_confidence:.0f}/100). Upload a clearer scan."))
    if doc_type == "i129f_form":
        out += check_i129f(ex, facts, ident, current_edition, today)
    elif not ex.text.strip() and not ex.fields:
        out.append(_f("doc.no_text", "warn", "No text could be read from this document. Upload a clearer copy."))
    kws = KEYWORDS.get(doc_type)
    if kws and ex.text.strip() and not any(k in ex.text.lower() for k in kws):
        out.append(_f("doc.type_mismatch", "warn", f"This does not look like '{DOC_TYPES.get(doc_type, doc_type)}' (none of the expected words were found). Check that you chose the right slot."))
    if not out:
        out.append(_f("doc.basic", "info", "The file is readable. This is not a content check; run the AI review or read it yourself."))
    return out


def current_edition_from_text(kb_text: str) -> str | None:
    """Most common 'Edition MM/DD/YY' in the knowledge-base text of the blank form."""
    found = re.findall(r"Edition\s+(\d\d/\d\d/\d\d)", kb_text)
    return max(set(found), key=found.count) if found else None
