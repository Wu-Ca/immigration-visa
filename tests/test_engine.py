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


def test_i751_window_status_progression_and_expiry_deadline():
    f = CaseFacts(conditional_card_expiry=D(2028, 6, 30))
    win = {d.id: d for d in deadlines(f, D(2028, 3, 1))}
    assert win["i751_window"].due == D(2028, 4, 1) and win["i751_window"].status == "upcoming"
    assert win["i751_expiry"].due == D(2028, 6, 30)
    mid = {d.id: d for d in deadlines(f, D(2028, 5, 15))}
    assert mid["i751_window"].status == "open" and mid["i751_expiry"].status == "upcoming"  # not "overdue"
    late = {d.id: d for d in deadlines(f, D(2028, 7, 1))}
    assert late["i751_window"].status == "overdue" and late["i751_expiry"].status == "overdue"
    assert {d.id: d for d in deadlines(f, D(2028, 6, 30))}["i751_expiry"].status == "due_soon"  # due day is not overdue


def test_i485_is_advisory_never_overdue():
    f = CaseFacts(admission_date=D(2026, 1, 1), marriage_date=D(2026, 2, 1))
    (d,) = [x for x in deadlines(f, D(2027, 6, 1)) if x.id == "file_i485"]
    assert d.status == "advisory" and "as soon as possible" in d.label
    assert not [x for x in deadlines(CaseFacts(marriage_date=D(2026, 2, 1)), TODAY) if x.id == "file_i485"]


def test_petition_validity_hidden_once_visa_issued_and_mentions_revalidation():
    f = CaseFacts(i129f_approval_date=D(2026, 1, 1))
    (d,) = deadlines(f, TODAY)
    assert "revalidated" in d.basis and "withdraws" in d.basis
    f2 = f.model_copy(update={"visa_issue_date": D(2026, 3, 1)})
    assert not [x for x in deadlines(f2, TODAY) if x.id == "petition_validity"]


def test_imbra_gap_uses_today_when_filing_date_unknown():
    f = CaseFacts(last_approved_k_filing_date=D(2025, 3, 10))
    (m,) = by_id(evaluate(f, TODAY), "elig.imbra_gap")
    assert "2027-03-10" in m.message
    assert not by_id(evaluate(CaseFacts(last_approved_k_filing_date=D(2020, 1, 1)), TODAY), "elig.imbra_gap")


def test_custom_exception_message_mentions_traditional_arrangements():
    f = CaseFacts(i129f_filing_date=D(2026, 6, 1), met_in_person_date=D(2020, 1, 1), meeting_exception="custom")
    assert "traditional arrangements" in by_id(evaluate(f, TODAY), "elig.meeting")[0].message


def test_citizen_rule_cites_instructions_not_regulation():
    m = by_id(evaluate(CaseFacts(petitioner_us_citizen=False), TODAY), "elig.citizen")[0]
    assert m.cite.source == "uscis-i129f-instructions"


def test_waiver_and_children_checklist_gating():
    def ids(facts):
        return {r["id"] for r in checklist(facts, "i129f") if r["applies"] == "yes"}

    assert "i129f.multiple_filer_waiver" in ids(CaseFacts(prior_k_petitions=2))
    assert "i129f.multiple_filer_waiver" in ids(
        CaseFacts(last_approved_k_filing_date=D(2025, 1, 1), i129f_filing_date=D(2026, 1, 1)))
    assert "i129f.multiple_filer_waiver" not in {r["id"] for r in checklist(CaseFacts(prior_k_petitions=1), "i129f")}
    assert "i129f.children" in ids(CaseFacts(beneficiary_has_children=True))


def test_adjustment_checklist_matches_uscis_list_and_marriage_cert_cite():
    items = {r["id"]: r for r in checklist(CaseFacts(), "adjustment")}
    assert items["adjustment.marriage_cert"]["cite"]["source"] == "uscis-k1-green-card"
    assert {"adjustment.i797", "adjustment.i864", "adjustment.i693", "adjustment.ead"} <= set(items)
    assert "if required" in items["adjustment.i864"]["detail"]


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
    fact_fields = set(CaseFacts.model_fields) | {"multiple_filer_waiver_may_apply"}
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
