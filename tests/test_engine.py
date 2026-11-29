from datetime import date

import pytest

from k1_tracker import engine
from k1_tracker.engine import (
    CaseFacts,
    add_months,
    add_years,
    checklist,
    deadlines,
    evaluate,
)

D = date
TODAY = D(2026, 11, 28)


def by_id(findings, rid):
    return [f for f in findings if f.rule_id == rid]


def test_add_years_leap_day_clamps():
    assert add_years(D(2024, 2, 29), 1) == D(2025, 2, 28)
    assert add_years(D(2026, 5, 10), -2) == D(2024, 5, 10)


def test_add_months_clamps_and_rolls_year():
    assert add_months(D(2026, 10, 31), 4) == D(2027, 2, 28)
    assert add_months(D(2026, 8, 31), 6) == D(2027, 2, 28)
    assert add_months(D(2026, 12, 15), 1) == D(2027, 1, 15)


def test_meeting_exactly_two_years_before_filing_is_allowed_but_warned():
    f = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2024, 6, 1))
    (m,) = by_id(evaluate(f, TODAY), "elig.meeting")
    assert m.severity == "warn" and "days inside" in m.message


def test_meeting_one_day_too_old_is_error():
    f = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2024, 5, 31))
    (m,) = by_id(evaluate(f, TODAY), "elig.meeting")
    assert m.severity == "error" and "denied" in m.message
    assert m.cite.source == "ecfr-8cfr-214-2-k"


def test_meeting_too_old_with_exception_is_warn_not_error():
    f = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2020, 1, 1), meeting_exception="custom")
    (m,) = by_id(evaluate(f, TODAY), "elig.meeting")
    assert m.severity == "warn" and "discretion" in m.message


def test_meeting_recent_ok_and_future_meeting_flagged():
    ok = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2026, 1, 1))
    assert by_id(evaluate(ok, TODAY), "elig.meeting")[0].severity == "ok"
    bad = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2026, 7, 1))
    assert by_id(evaluate(bad, TODAY), "elig.meeting")[0].severity == "error"


def test_uses_today_when_filing_date_unknown():
    f = CaseFacts(met_in_person_date=D(2020, 1, 1))
    (m,) = by_id(evaluate(f, TODAY), "elig.meeting")
    assert m.severity == "error" and "planned filing date" in m.message


def test_missing_meeting_date_prompts_info():
    (m,) = by_id(evaluate(CaseFacts(), TODAY), "elig.meeting")
    assert m.severity == "info"


@pytest.mark.parametrize("field,val,rid", [
    ("petitioner_us_citizen", False, "elig.citizen"),
    ("free_to_marry", False, "elig.free_to_marry"),
    ("intends_marry_within_90_days", False, "elig.intent"),
])
def test_hard_eligibility_failures(field, val, rid):
    assert by_id(evaluate(CaseFacts(**{field: val}), TODAY), rid)[0].severity == "error"


def test_unknown_facts_do_not_raise_false_errors():
    out = evaluate(CaseFacts(), TODAY)
    assert not [f for f in out if f.severity == "error"]


def test_imbra_two_prior_petitions_needs_waiver():
    assert by_id(evaluate(CaseFacts(prior_k_petitions=2), TODAY), "elig.imbra_count")
    assert not by_id(evaluate(CaseFacts(prior_k_petitions=1), TODAY), "elig.imbra_count")


def test_imbra_two_year_gap_after_approved_petition():
    f = CaseFacts(last_approved_k_filing_date=D(2025, 3, 10), i129f_filing_date=D(2027, 3, 9))
    assert by_id(evaluate(f, TODAY), "elig.imbra_gap")
    f2 = f.model_copy(update={"i129f_filing_date": D(2027, 3, 10)})
    assert not by_id(evaluate(f2, TODAY), "elig.imbra_gap")


def test_marriage_within_90_days_boundary():
    ok = CaseFacts(admission_date=D(2026, 1, 1), marriage_date=D(2026, 4, 1))  # day 90
    assert by_id(evaluate(ok, TODAY), "marriage.window")[0].severity == "ok"
    late = CaseFacts(admission_date=D(2026, 1, 1), marriage_date=D(2026, 4, 2))  # day 91
    assert by_id(evaluate(late, TODAY), "marriage.window")[0].severity == "error"


def test_date_order_violation_detected():
    f = CaseFacts(i129f_filing_date=D(2026, 5, 1), i129f_approval_date=D(2026, 4, 1))
    assert by_id(evaluate(f, TODAY), "dates.order")


def test_deadline_petition_validity_four_months():
    f = CaseFacts(i129f_approval_date=D(2026, 10, 31))
    (d,) = [x for x in deadlines(f, TODAY) if x.id == "petition_validity"]
    assert d.due == D(2027, 2, 28) and d.status == "upcoming" and d.cite.source == "ecfr-8cfr-214-2-k"


def test_deadline_overdue_and_due_soon():
    f = CaseFacts(i129f_approval_date=D(2026, 1, 1))
    assert deadlines(f, TODAY)[0].status == "overdue"
    f2 = CaseFacts(i129f_approval_date=D(2026, 8, 1))  # due 2026-12-01
    assert deadlines(f2, TODAY)[0].status == "due_soon"


def test_deadline_marry_by_is_admission_plus_90():
    f = CaseFacts(admission_date=D(2026, 11, 1))
    (d,) = [x for x in deadlines(f, TODAY) if x.id == "marry_by"]
    assert d.due == D(2027, 1, 30)
    assert not [x for x in deadlines(f, TODAY) if x.id == "petition_validity"]


def test_deadline_i751_window_opens_90_days_before_expiry():
    f = CaseFacts(conditional_card_expiry=D(2028, 6, 30))
    (d,) = deadlines(f, TODAY)
    assert d.id == "i751_window" and d.due == D(2028, 4, 1)


def test_deadlines_sorted():
    f = CaseFacts(i129f_approval_date=D(2026, 9, 1), visa_issue_date=D(2026, 10, 1))
    dues = [d.due for d in deadlines(f, TODAY)]
    assert dues == sorted(dues)


def test_checklist_conditional_items():
    base = {r["id"]: r for r in checklist(CaseFacts(), "i129f")}
    assert base["i129f.prior_marriage_end"]["applies"] == "unknown"  # not silently dropped
    yes = {r["id"] for r in checklist(CaseFacts(petitioner_previously_married=True), "i129f") if r["applies"] == "yes"}
    assert "i129f.prior_marriage_end" in yes
    none = {r["id"] for r in checklist(CaseFacts(petitioner_previously_married=False,
                                                 beneficiary_previously_married=False,
                                                 used_imb=False, names_differ_from_evidence=False), "i129f")}
    assert not none & {"i129f.prior_marriage_end", "i129f.imb_consent", "i129f.name_change"}
    assert "i129f.citizenship" in none


def test_rules_file_integrity():
    rules = engine.load_rules()
    stage_ids = {s["id"] for s in rules["stages"]}
    ids = [r["id"] for r in rules["requirements"]]
    assert len(ids) == len(set(ids))
    fact_fields = set(CaseFacts.model_fields)
    from k1_tracker.kb import ingest
    sources = {s["key"] for s in ingest.load_sources()}
    for r in rules["requirements"]:
        assert r["stage"] in stage_ids
        assert set(r.get("any_true", [])) <= fact_fields, r["id"]
        assert "verified" in r and "cite" in r
        if r["verified"]:  # verified rules must cite a real ingested source
            assert r["cite"]["source"] in sources, r["id"]
        else:
            assert r["cite"]["source"] is None or r["cite"]["source"] in sources
