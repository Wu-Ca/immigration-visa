"""Pure K-1 rules engine: no I/O, fully unit-testable. Dates in, findings and deadlines out."""
from calendar import monthrange
from datetime import date, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel

Severity = Literal["error", "warn", "info", "ok"]
DeadlineStatus = Literal["upcoming", "due_soon", "overdue", "open", "advisory"]
RULES_FILE = Path(__file__).with_name("rules") / "k1.yaml"


class CaseFacts(BaseModel):
    petitioner_us_citizen: bool | None = None
    free_to_marry: bool | None = None          # both parties legally free to marry
    intends_marry_within_90_days: bool | None = None
    met_in_person_date: date | None = None     # most recent in-person meeting
    meeting_exception: Literal["none", "extreme_hardship", "custom"] = "none"
    petitioner_previously_married: bool | None = None
    beneficiary_has_children: bool | None = None  # K-2 children who will accompany
    beneficiary_previously_married: bool | None = None
    names_differ_from_evidence: bool | None = None
    used_imb: bool | None = None
    prior_k_petitions: int = 0                 # K petitions the petitioner filed for other people
    last_approved_k_filing_date: date | None = None
    i129f_filing_date: date | None = None
    i129f_approval_date: date | None = None
    visa_issue_date: date | None = None
    admission_date: date | None = None
    marriage_date: date | None = None
    i485_filing_date: date | None = None
    conditional_card_expiry: date | None = None

    @property
    def multiple_filer_waiver_may_apply(self) -> bool:
        """True when the IMBRA count or 2-year gap limit is hit, so the I-129F waiver request is needed."""
        gap = bool(self.last_approved_k_filing_date and self.i129f_filing_date
                   and self.i129f_filing_date < add_years(self.last_approved_k_filing_date, 2))
        return self.prior_k_petitions >= 2 or gap


class Citation(BaseModel):
    source: str | None
    ref: str


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    message: str
    cite: Citation | None = None


class Deadline(BaseModel):
    id: str
    label: str
    due: date
    status: DeadlineStatus
    basis: str
    cite: Citation


def add_years(d: date, n: int) -> date:
    y = d.year + n
    return d.replace(year=y, day=min(d.day, monthrange(y, d.month)[1]))


def add_months(d: date, n: int) -> date:
    total = d.year * 12 + (d.month - 1) + n
    y, m = divmod(total, 12)
    return date(y, m + 1, min(d.day, monthrange(y, m + 1)[1]))


def _c(source: str, ref: str) -> Citation:
    return Citation(source=source, ref=ref)


def evaluate(f: CaseFacts, today: date | None = None) -> list[Finding]:
    """Evaluate eligibility and consistency of the facts entered so far."""
    today = today or date.today()
    out: list[Finding] = []

    if f.petitioner_us_citizen is False:
        out.append(Finding(rule_id="elig.citizen", severity="error",
                           message="The petitioner must be a U.S. citizen to file Form I-129F for a K-1.",
                           cite=_c("uscis-i129f-instructions", "Who May File")))
    if f.free_to_marry is False:
        out.append(Finding(rule_id="elig.free_to_marry", severity="error",
                           message="Both parties must be legally free to marry.",
                           cite=_c("uscis-i129f-instructions", "Who may file")))
    if f.intends_marry_within_90_days is False:
        out.append(Finding(rule_id="elig.intent", severity="error",
                           message="Both parties must intend to marry within 90 days of the beneficiary's admission.",
                           cite=_c("usc-8-1184", "INA 214(d)(1)")))

    # In-person meeting within 2 years before filing.
    ref_date = f.i129f_filing_date or today
    label = "filing date" if f.i129f_filing_date else "today (planned filing date)"
    if f.met_in_person_date is None:
        if f.meeting_exception == "none":
            out.append(Finding(rule_id="elig.meeting", severity="info",
                               message="Enter the date you last met in person; it must fall within 2 years before filing.",
                               cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(2)")))
    else:
        earliest = add_years(ref_date, -2)
        if f.met_in_person_date > ref_date:
            out.append(Finding(rule_id="elig.meeting", severity="error",
                               message="The meeting date is after the filing date; check the dates.",
                               cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(2)")))
        elif f.met_in_person_date < earliest:
            sev: Severity = "warn" if f.meeting_exception != "none" else "error"
            msg = (f"Last in-person meeting ({f.met_in_person_date}) is more than 2 years before the {label} "
                   f"(earliest allowed {earliest}). ")
            msg += ("An exception (extreme hardship or long-established custom) is claimed; USCIS decides at its discretion and you must document it. For the custom exception you must also show that all other aspects of the traditional arrangements have been or will be met."
                    if f.meeting_exception != "none"
                    else "Without an approved exception the petition is denied. You may re-file after meeting in person.")
            out.append(Finding(rule_id="elig.meeting", severity=sev, message=msg,
                               cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(2)")))
        else:
            slack = (f.met_in_person_date - earliest).days
            if slack <= 30:
                out.append(Finding(rule_id="elig.meeting", severity="warn",
                                   message=f"Meeting date is only {slack} days inside the 2-year window; file before {add_years(f.met_in_person_date, 2)}.",
                                   cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(2)")))
            else:
                out.append(Finding(rule_id="elig.meeting", severity="ok",
                                   message="In-person meeting falls within the 2 years before filing.",
                                   cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(2)")))

    # IMBRA petition limits (INA 214(d)(2)).
    if f.prior_k_petitions >= 2:
        out.append(Finding(rule_id="elig.imbra_count", severity="error",
                           message="The petitioner has filed K petitions for two or more other people. A waiver is required and is granted only at DHS discretion; violent-offense history makes it much harder.",
                           cite=_c("usc-8-1184", "INA 214(d)(2)(A)(i), (B)")))
    gap_ref = f.i129f_filing_date or today
    if f.last_approved_k_filing_date and gap_ref < add_years(f.last_approved_k_filing_date, 2):
        out.append(Finding(
            rule_id="elig.imbra_gap", severity="error",
            message=(f"A previous K petition was approved; 2 years must pass from its filing date "
                     f"({f.last_approved_k_filing_date}), so the earliest filing date is "
                     f"{add_years(f.last_approved_k_filing_date, 2)}, unless a waiver is granted. "
                     "Day counting at the boundary is not defined in the sources; leave a margin."),
            cite=_c("usc-8-1184", "INA 214(d)(2)(A)(ii)")))

    # Date-order sanity.
    chain = [("i129f_filing_date", f.i129f_filing_date), ("i129f_approval_date", f.i129f_approval_date),
             ("visa_issue_date", f.visa_issue_date), ("admission_date", f.admission_date),
             ("marriage_date", f.marriage_date), ("i485_filing_date", f.i485_filing_date)]
    known = [(n, d) for n, d in chain if d]
    for (n1, d1), (n2, d2) in pairwise(known):
        if d2 < d1:
            out.append(Finding(rule_id="dates.order", severity="error",
                               message=f"{n2.replace('_', ' ')} ({d2}) is before {n1.replace('_', ' ')} ({d1}); check the dates."))

    # Marriage must occur within 90 days of admission.
    if f.admission_date and f.marriage_date:
        gap = (f.marriage_date - f.admission_date).days
        if gap > 90:
            out.append(Finding(rule_id="marriage.window", severity="error",
                               message=f"Marriage took place {gap} days after admission; it must be within 90 days. This period cannot be extended. Talk to an immigration attorney.",
                               cite=_c("uscis-k1-process-guide", "Step 3")))
        elif gap >= 0:
            out.append(Finding(rule_id="marriage.window", severity="ok",
                               message=f"Marriage took place {gap} days after admission (limit 90).",
                               cite=_c("uscis-k1-process-guide", "Step 3")))
    return out


def _status(due: date, today: date, soon_days: int = 30) -> DeadlineStatus:
    """The due day itself still counts as upcoming; overdue starts the day after."""
    if due < today:
        return "overdue"
    return "due_soon" if (due - today).days <= soon_days else "upcoming"


def deadlines(f: CaseFacts, today: date | None = None) -> list[Deadline]:
    today = today or date.today()
    out: list[Deadline] = []
    # Petition validity matters for obtaining the visa, so stop showing it once a visa is issued or the fiancé(e) is admitted.
    if f.i129f_approval_date and not f.visa_issue_date and not f.admission_date:
        due = add_months(f.i129f_approval_date, 4)
        out.append(Deadline(
            id="petition_validity", label="I-129F approval validity ends (4 months)", due=due,
            status=_status(due, today),
            basis=(f"Approved {f.i129f_approval_date}. An expired petition can be revalidated by a director or consular "
                   "officer for 4 more months. The approval ends automatically if the petitioner dies or withdraws it "
                   "before the beneficiary arrives."),
            cite=_c("ecfr-8cfr-214-2-k", "214.2(k)(5)")))
    if f.visa_issue_date and not f.admission_date:
        due = add_months(f.visa_issue_date, 6)
        out.append(Deadline(id="visa_validity", label="K-1 visa expires (single entry, up to 6 months)", due=due,
                            status=_status(due, today),
                            basis=f"Issued {f.visa_issue_date}; use the expiry printed on the visa, which is controlling",
                            cite=_c("uscis-k1-process-guide", "Step 2")))
    if f.admission_date and not f.marriage_date:
        due = f.admission_date + timedelta(days=90)
        out.append(Deadline(id="marry_by", label="Marry the petitioner (90 days from admission, not extendable)",
                            due=due, status=_status(due, today, 14), basis=f"Admitted {f.admission_date}",
                            cite=_c("uscis-k1-process-guide", "Step 3")))
    if f.marriage_date and f.admission_date and not f.i485_filing_date:
        out.append(Deadline(
            id="file_i485", label="File Form I-485 as soon as possible after the marriage",
            due=f.admission_date + timedelta(days=90), status="advisory",
            basis=("USCIS gives no fixed filing date: it says to file as soon as possible. The date shown is the end of the "
                   "90-day K-1 admission period, for reference only. Ask an attorney how this applies to your situation."),
            cite=_c("uscis-k1-process-guide", "Step 4")))
    if f.conditional_card_expiry:
        start = f.conditional_card_expiry - timedelta(days=90)
        exp = f.conditional_card_expiry
        win_status: DeadlineStatus = "open" if start <= today <= exp else _status(start, today)
        out.append(Deadline(
            id="i751_window", label="Form I-751 filing window (opens 90 days before the card expires)", due=start,
            status=win_status, basis=f"Conditional card expires {exp}",
            cite=_c("uscis-k1-process-guide", "Step 5")))
        out.append(Deadline(
            id="i751_expiry", label="Conditions must be removed before the conditional card expires",
            due=exp, status=_status(exp, today),
            basis="A conditional card cannot be renewed; if conditions are not removed the person loses permanent resident status",
            cite=_c("uscis-k1-process-guide", "Step 5")))
    return sorted(out, key=lambda d: d.due)


def load_rules() -> dict:
    return yaml.safe_load(RULES_FILE.read_text())


def checklist(f: CaseFacts, stage: str | None = None) -> list[dict]:
    """Requirements that apply to these facts. Conditional ones (any_true) apply only when a fact is True;
    if all gating facts are unknown they are returned with applies='unknown' so nothing is silently dropped."""
    items = []
    for r in load_rules()["requirements"]:
        if stage and r["stage"] != stage:
            continue
        gate = r.get("any_true")
        if gate:
            vals = [getattr(f, g) for g in gate]
            if any(v is True for v in vals):
                applies = "yes"
            elif all(v is False for v in vals):
                continue
            else:
                applies = "unknown"
        else:
            applies = "yes"
        items.append({**r, "applies": applies})
    return items
