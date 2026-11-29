import re
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from typing import Annotated

from cryptography.fernet import InvalidToken
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import (
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import audit, cases, documents, engine, export, identity, llm, qa, review, sync
from .checks import DOC_TYPES
from .config import harden_process, settings, sweep_tmp
from .db import init_db
from .extract import MAX_BYTES
from .secrets import KeyLostError

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")


@asynccontextmanager
async def lifespan(_: FastAPI):
    harden_process()
    sweep_tmp()
    init_db()
    documents.sweep_orphans()
    audit.log("app_start")
    sync.start()
    yield
    sync.stop()


app = FastAPI(title="K-1 Tracker", lifespan=lifespan, docs_url=None, redoc_url=None)
templates.env.globals["sync_label"] = sync.label
templates.env.globals["sync_status"] = sync.status
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")


MAX_BODY = MAX_BYTES + 1024 * 1024
NOTICES = {
    "uploaded": "Uploaded.",
    "duplicate": "That exact file was already uploaded.",
    "bad_type": "Only PDF, PNG, or JPEG files are accepted.",
    "too_big": "That file is larger than the 25 MB limit.",
    "empty": "The file is empty.",
    "invalid": "That document type or role is not valid.",
    "reviewed": "AI review saved below the document.",
}
CONFIRM_MSG = "Tick the box to confirm you read the text that will be sent. Nothing was sent."
UPLOAD_ERRORS = {"bad_type": "bad_type", "too_big": "too_big", "empty": "empty"}


def _allowed_hosts() -> set[str]:
    return {f"127.0.0.1:{settings.port}", f"localhost:{settings.port}"}


def _allowed_origins() -> set[str]:
    return {f"http://{h}" for h in _allowed_hosts()}


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    """Defend a no-login local app against DNS rebinding, cross-site posts and oversized bodies."""
    if request.headers.get("host", "") not in _allowed_hosts():
        return PlainTextResponse("Forbidden host", status_code=403)
    if request.headers.get("sec-fetch-site") in ("cross-site", "same-site"):
        return PlainTextResponse("Cross-site request blocked", status_code=403)   # any method, incl. GET
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        site = request.headers.get("sec-fetch-site")
        origin = request.headers.get("origin")
        if site is None and origin is None:
            return PlainTextResponse("Missing Origin", status_code=403)  # fail closed
        if site not in (None, "same-origin", "none"):
            return PlainTextResponse("Cross-site request blocked", status_code=403)
        if origin is not None and origin not in _allowed_origins():
            return PlainTextResponse("Cross-origin request blocked", status_code=403)
        if "content-length" not in request.headers:
            return PlainTextResponse("Content-Length required", status_code=411)   # no unbounded chunked bodies
        try:
            length = int(request.headers["content-length"])
        except ValueError:
            return PlainTextResponse("Bad Content-Length", status_code=400)
        if length > MAX_BODY:
            return PlainTextResponse("Request too large", status_code=413)
    return await call_next(request)


@app.middleware("http")
async def sync_after_change(request: Request, call_next):
    """After anything that changed the case, ask the background worker to sync soon."""
    resp = await call_next(request)
    if request.method == "POST" and resp.status_code < 400 and request.url.path != "/sync":
        sync.kick()
    return resp


@app.post("/sync")
def sync_now_route():
    sync.sync_now()
    return RedirectResponse("/", status_code=303)


@app.exception_handler(InvalidToken)
async def wrong_key(_: Request, exc: InvalidToken):
    return PlainTextResponse(
        "Stored data could not be decrypted with the key in the Keychain. The key may have been replaced. "
        "Restore your backup with: python -m k1_tracker.secrets import-key <key>. Nothing was changed.", status_code=500)


@app.exception_handler(KeyLostError)
async def key_lost(_: Request, exc: KeyLostError):
    return PlainTextResponse(str(exc), status_code=500)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "same-origin"  # "no-referrer" makes some browsers send "Origin: null" on form posts
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
        "form-action 'self'; base-uri 'none'; object-src 'none'"
    )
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


TRI_LABELS = {
    "petitioner_us_citizen": "Petitioner is a U.S. citizen",
    "free_to_marry": "Both of you are legally free to marry",
    "intends_marry_within_90_days": "Both intend to marry within 90 days of entry",
    "petitioner_previously_married": "Petitioner previously married",
    "beneficiary_previously_married": "Fiancé(e) previously married",
    "beneficiary_has_children": "Fiancé(e) has children who will come too (K-2)",
    "names_differ_from_evidence": "Anyone uses a different name than on the evidence",
    "used_imb": "Met through an international marriage broker",
}
DATE_LABELS = {
    "met_in_person_date": "Last time you met in person",
    "last_approved_k_filing_date": "Filing date of your last approved K petition",
    "i129f_filing_date": "I-129F filing date",
    "i129f_approval_date": "I-129F approval date",
    "visa_issue_date": "K-1 visa issue date",
    "admission_date": "Admission date (entered the U.S.)",
    "marriage_date": "Marriage date",
    "i485_filing_date": "I-485 filing date",
    "conditional_card_expiry": "Conditional green card expiry",
}
MEETING_LABELS = {"none": "None", "extreme_hardship": "Extreme hardship", "custom": "Long-established custom"}


def _case_context() -> dict:
    """Everything the overview page and the PDF export both show, computed once per request."""
    facts = cases.get_facts()
    rules = engine.load_rules()
    docs = [{**d, "findings": documents.findings_for(d), "ai": review.latest_review(d["id"])}
            for d in documents.list_documents()]
    uploaded = {d["doc_type"] for d in docs}
    findings = engine.evaluate(facts)
    deadlines = engine.deadlines(facts)
    stages = [{**s, "items": engine.checklist(facts, s["id"])} for s in rules["stages"]]
    today = date.today()
    for st in stages:
        want = [r for r in st["items"] if r.get("doc_types")]
        st["total"] = len(want)
        st["done"] = sum(1 for r in want if any(t in uploaded for t in r["doc_types"]))
    tracked = [r for s in stages for r in s["items"] if r.get("doc_types")]
    done = sum(1 for r in tracked if any(t in uploaded for t in r["doc_types"]))
    pending = sorted((d for d in deadlines if d.status != "advisory"), key=lambda d: d.due)
    nxt = next((d for d in pending if d.status != "overdue"), None) or (pending[0] if pending else None)
    summary = {
        "errors": sum(1 for f in findings if f.severity == "error"),
        "warns": sum(1 for f in findings if f.severity == "warn"),
        "next": nxt, "next_days": (nxt.due - today).days if nxt else None,
        "check_done": done, "check_total": len(tracked),
        "check_pct": round(100 * done / len(tracked)) if tracked else 0,
    }
    return {
        "today": today, "facts": facts, "docs": docs, "uploaded": uploaded, "findings": findings,
        "deadlines": deadlines, "stages": stages, "summary": summary, "doc_types": DOC_TYPES,
        "tri_labels": TRI_LABELS, "date_labels": DATE_LABELS, "meeting_labels": MEETING_LABELS,
    }


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    ctx = _case_context()
    ctx.update({
        "doc_labels": DOC_TYPES, "ident": identity.get(),
        "notice": NOTICES.get(request.query_params.get("n", ""), ""),
        "tri_fields": TRI_FIELDS, "date_fields": DATE_FIELDS,
    })
    return templates.TemplateResponse(request, "index.html", ctx)


@app.get("/export.pdf")
def export_pdf(names: str = ""):
    """A structured PDF of the case, built locally. Names and birth dates are included only when the box is ticked."""
    ctx = _case_context()
    with_names = names == "1"
    if with_names:
        ctx["identity"] = identity.get()
    data = export.build_pdf(ctx)
    audit.log("pdf_exported_with_names" if with_names else "pdf_exported")
    name = f"k1-case-summary-{date.today().isoformat()}.pdf"
    return Response(data, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}"'})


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


@app.post("/documents")
def upload_document(
    file: Annotated[UploadFile, File()],
    doc_type: Annotated[str, Form()],
    role: Annotated[str, Form()] = "none",
):
    data = file.file.read(MAX_BYTES + 1)
    try:
        res = documents.save_upload(data, file.filename or "", doc_type, role)
    except documents.UploadError as e:
        return RedirectResponse(f"/?n={UPLOAD_ERRORS.get(e.code, 'invalid')}", status_code=303)
    return RedirectResponse(f"/?n={'duplicate' if res['duplicate_of'] else 'uploaded'}", status_code=303)


@app.get("/documents/{doc_id}/review", response_class=HTMLResponse)
def review_preview(request: Request, doc_id: int):
    """Step 1 of 2: show exactly what would leave this computer. Nothing is sent by this request."""
    try:
        prep = review.prepare(doc_id)
    except llm.LLMError as e:
        return templates.TemplateResponse(request, "review.html", {"error": str(e), "prep": None})
    return templates.TemplateResponse(request, "review.html", {
        "prep": prep, "error": None, "messages": prep.body["messages"], "host": "openrouter.ai",
        "model": prep.body["model"],
    })


@app.post("/review/send")
def review_send(request: Request, token: Annotated[str, Form()], confirm: Annotated[str, Form()] = ""):
    """Step 2 of 2: send only the prepared payload whose hash the user saw."""
    if confirm != "yes":
        return templates.TemplateResponse(request, "review.html", {"error": CONFIRM_MSG, "prep": None})
    try:
        review.send(token)
    except llm.LLMError as e:
        return templates.TemplateResponse(request, "review.html", {"error": str(e), "prep": None})
    return RedirectResponse("/?n=reviewed", status_code=303)


@app.post("/documents/{doc_id}/delete")
def delete_document(doc_id: int):
    review.purge(doc_id)
    documents.delete(doc_id)
    return RedirectResponse("/", status_code=303)


@app.post("/identity")
async def update_identity(request: Request):
    f = await request.form()

    def person(prefix: str) -> identity.Person:
        dob = _date(f.get(f"{prefix}_dob"))
        return identity.Person(
            family_name=(f.get(f"{prefix}_family") or "")[:80].strip(),
            given_name=(f.get(f"{prefix}_given") or "")[:80].strip(),
            middle_name=(f.get(f"{prefix}_middle") or "")[:80].strip(),
            dob=dob.isoformat() if dob else "",
        )

    terms = [t.strip()[:80] for t in re.split(r"[\n,;]+", str(f.get("extra_terms") or "")) if t.strip()][:40]
    identity.save(identity.Identity(petitioner=person("pet"), beneficiary=person("ben"), extra_terms=terms))
    audit.log("identity_updated")
    return RedirectResponse("/", status_code=303)


@app.get("/sources", response_class=HTMLResponse)
def sources_page(request: Request):
    """What the knowledge base contains and how fresh it is."""
    from datetime import UTC, datetime

    from .kb import ingest, store

    store.init_kb()
    have = {s["key"]: s for s in store.list_sources()}
    rows = []
    for src in ingest.load_sources():
        h = have.get(src["key"])
        age = None
        if h:
            age = (datetime.now(UTC) - datetime.fromisoformat(h["fetched_at"])).days
        rows.append({**src, "have": h, "age": age, "stale": age is not None and age > qa.STALE_DAYS})
    manual = [s for s in have.values() if s["origin"] == "manual"]
    return templates.TemplateResponse(request, "sources.html", {"rows": rows, "manual": manual})


@app.get("/activity", response_class=HTMLResponse)
def activity_page(request: Request):
    """Every event this app recorded, including each outbound AI call (hashes and sizes only, never content)."""
    from .db import connect

    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT ts, event, detail FROM audit_log ORDER BY id DESC LIMIT 200")]
    return templates.TemplateResponse(request, "activity.html", {"rows": rows})


@app.get("/ask", response_class=HTMLResponse)
def ask_page(request: Request):
    return templates.TemplateResponse(request, "ask.html", {"question": "", "hits": None, "answer": None, "error": None})


@app.post("/ask/search", response_class=HTMLResponse)
def ask_search(request: Request, question: Annotated[str, Form()]):
    """Local-only search of the knowledge base. Nothing leaves this computer."""
    try:
        hits = qa.retrieve(question)
        error = None
    except llm.LLMError as e:
        hits, error = None, str(e)
    return templates.TemplateResponse(request, "ask.html", {
        "question": question[: qa.MAX_QUESTION], "hits": hits, "answer": None, "error": error})


@app.post("/ask/preview", response_class=HTMLResponse)
def ask_preview(request: Request, question: Annotated[str, Form()]):
    try:
        prep = qa.prepare_qa(question)
    except llm.LLMError as e:
        return templates.TemplateResponse(request, "review.html", {"error": str(e), "prep": None})
    return templates.TemplateResponse(request, "review.html", {
        "prep": prep, "error": None, "messages": prep.body["messages"], "host": "openrouter.ai",
        "model": prep.body["model"], "send_action": "/ask/send", "what": "question"})


@app.post("/ask/send", response_class=HTMLResponse)
def ask_send(request: Request, token: Annotated[str, Form()], confirm: Annotated[str, Form()] = ""):
    if confirm != "yes":
        return templates.TemplateResponse(request, "review.html", {"error": CONFIRM_MSG, "prep": None})
    try:
        answer, prep = qa.send_qa(token)
    except llm.LLMError as e:
        return templates.TemplateResponse(request, "review.html", {"error": str(e), "prep": None})
    return templates.TemplateResponse(request, "ask.html", {
        "question": "", "hits": None, "answer": answer, "sources": prep.sources, "error": None})


@app.get("/health")
def health():
    return {"ok": True}
