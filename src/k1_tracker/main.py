from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import audit, cases, engine
from .db import init_db

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    audit.log("app_start")
    yield


app = FastAPI(title="K-1 Tracker", lifespan=lifespan, docs_url=None, redoc_url=None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    return resp


TRI_FIELDS = [
    "petitioner_us_citizen", "free_to_marry", "intends_marry_within_90_days",
    "petitioner_previously_married", "beneficiary_previously_married", "beneficiary_has_children",
    "names_differ_from_evidence", "used_imb",
]
DATE_FIELDS = [
    "met_in_person_date", "last_approved_k_filing_date", "i129f_filing_date", "i129f_approval_date",
    "visa_issue_date", "admission_date", "marriage_date", "i485_filing_date", "conditional_card_expiry",
]


def _tri(v: str | None) -> bool | None:
    return {"yes": True, "no": False}.get(v or "")


def _date(v: str | None) -> date | None:
    try:
        return date.fromisoformat(v) if v else None
    except ValueError:
        return None


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    facts = cases.get_facts()
    rules = engine.load_rules()
    return templates.TemplateResponse(request, "index.html", {
        "facts": facts,
        "findings": engine.evaluate(facts),
        "deadlines": engine.deadlines(facts),
        "stages": [
            {**s, "items": engine.checklist(facts, s["id"])} for s in rules["stages"]
        ],
        "tri_fields": TRI_FIELDS,
        "date_fields": DATE_FIELDS,
    })


@app.post("/facts")
async def update_facts(request: Request):
    form = await request.form()
    data: dict = {f: _tri(form.get(f)) for f in TRI_FIELDS}
    data.update({f: _date(form.get(f)) for f in DATE_FIELDS})
    data["meeting_exception"] = (
        form.get("meeting_exception") if form.get("meeting_exception") in {"none", "extreme_hardship", "custom"} else "none"
    )
    try:
        data["prior_k_petitions"] = max(0, min(50, int(form.get("prior_k_petitions") or 0)))
    except ValueError:
        data["prior_k_petitions"] = 0
    cases.save_facts(engine.CaseFacts(**data))
    audit.log("facts_updated")
    return RedirectResponse("/", status_code=303)


@app.get("/health")
def health():
    return {"ok": True}
