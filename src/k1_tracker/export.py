"""PDF export of the case: a structured, printable summary built locally with reportlab.

Deliberately omitted: names, birth dates, uploaded file names and any extracted document text.
"""
from datetime import date
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

INK = colors.HexColor("#1c1c1a")
MUTED = colors.HexColor("#6b6962")
LINE = colors.HexColor("#d9d7d0")
PAPER = colors.HexColor("#f6f5f2")
ACCENT = colors.HexColor("#2f4f7f")
SEV_COLOR = {"error": "#a23b2f", "warn": "#8a5a14", "ok": "#2f6b45", "info": "#6b6962"}
SEV_LABEL = {"error": "Error", "warn": "Warning", "ok": "OK", "info": "Note"}
DL_COLOR = {"overdue": "#a23b2f", "due_soon": "#8a5a14", "open": "#8a5a14", "upcoming": "#6b6962", "advisory": "#6b6962"}
TRI = {True: "Yes", False: "No", None: "Unknown"}
MEETING = {"none": "None", "extreme_hardship": "Extreme hardship", "custom": "Long-established custom"}

MARGIN = 0.85 * inch
WIDTH = LETTER[0] - 2 * MARGIN


def _s(name: str, **kw) -> ParagraphStyle:
    base = {"fontName": "Helvetica", "fontSize": 9.5, "leading": 13.5, "textColor": INK, "alignment": TA_LEFT}
    base.update(kw)
    return ParagraphStyle(name, **base)


ST = {
    "title": _s("title", fontName="Helvetica-Bold", fontSize=22, leading=27),
    "sub": _s("sub", fontSize=10, leading=14, textColor=MUTED),
    "h1": _s("h1", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=ACCENT, spaceBefore=22, spaceAfter=2),
    "h2": _s("h2", fontName="Helvetica-Bold", fontSize=10, leading=14, spaceBefore=12, spaceAfter=4),
    "hint": _s("hint", fontSize=8.5, leading=12, textColor=MUTED, spaceAfter=6),
    "cell": _s("cell", fontSize=9, leading=12.5),
    "small": _s("small", fontSize=8, leading=11, textColor=MUTED),
    "head": _s("head", fontName="Helvetica-Bold", fontSize=8, leading=11, textColor=MUTED),
    "figure": _s("figure", fontName="Helvetica-Bold", fontSize=18, leading=22),
    "label": _s("label", fontSize=8, leading=11, textColor=MUTED),
    "note": _s("note", fontSize=8.5, leading=12, textColor=MUTED),
}


def t(value) -> str:
    """Escape for Paragraph markup and keep to characters the built-in Helvetica font can draw."""
    text = escape("" if value is None else str(value))
    return text.encode("cp1252", "replace").decode("cp1252")


def P(text: str, style: str = "cell") -> Paragraph:
    return Paragraph(text, ST[style])


def sev_cell(s: str) -> Paragraph:
    return P(f'<font color="{SEV_COLOR.get(s, "#6b6962")}"><b>{SEV_LABEL.get(s, t(s))}</b></font>')


def cited(message: str, cite) -> Paragraph:
    ref = f' <font color="#6b6962" size="8" name="Courier">[{t(cite.ref)}]</font>' if cite else ""
    return P(t(message) + ref)


def table(rows: list[list], widths: list[float], header: list[str] | None = None) -> Table:
    data = ([[P(h, "head") for h in header]] if header else []) + rows
    tb = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
    ]
    style += [("LEFTPADDING", (0, 0), (0, -1), 0), ("RIGHTPADDING", (-1, 0), (-1, -1), 0)]
    if header:
        style += [("LINEBELOW", (0, 0), (-1, 0), 0.75, MUTED), ("TOPPADDING", (0, 0), (-1, 0), 3)]
    tb.setStyle(TableStyle(style))
    return tb


def heading(text: str, hint: str = "") -> list:
    out = [Paragraph(t(text), ST["h1"])]
    out.append(Table([[""]], colWidths=[WIDTH], rowHeights=[1], style=[("LINEABOVE", (0, 0), (-1, 0), 0.75, ACCENT)]))
    out.append(Spacer(1, 6))
    if hint:
        out.append(Paragraph(t(hint), ST["hint"]))
    return out


class NumberedCanvas(rl_canvas.Canvas):
    """Two-pass canvas so the footer can say 'Page 2 of 5'."""

    def __init__(self, *a, generated: str = "", **kw):
        super().__init__(*a, **kw)
        self._saved: list[dict] = []
        self._generated = generated

    def showPage(self):
        self._saved.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved)
        for state in self._saved:
            self.__dict__.update(state)
            self._footer(total)
            super().showPage()
        super().save()

    def _footer(self, total: int):
        self.setStrokeColor(LINE)
        self.setLineWidth(0.5)
        self.line(MARGIN, 0.6 * inch, LETTER[0] - MARGIN, 0.6 * inch)
        self.setFont("Helvetica", 8)
        self.setFillColor(MUTED)
        self.drawString(MARGIN, 0.42 * inch, f"K-1 case summary  |  {self._generated}  |  Not legal advice")
        self.drawRightString(LETTER[0] - MARGIN, 0.42 * inch, f"Page {self._pageNumber} of {total}")


def _summary_block(ctx: dict) -> Table:
    s = ctx["summary"]
    nxt = s["next"]
    if nxt:
        days = s["next_days"]
        when = f"{-days} days overdue" if days < 0 else ("today" if days == 0 else f"in {days} days")
        nxt_fig, nxt_sub = t(str(nxt.due)), t(f"{nxt.label}, {when}")
    else:
        nxt_fig, nxt_sub = "None yet", "Appears once key dates are entered"
    cells = [
        [P("To resolve", "label"), P("Next deadline", "label"), P("Checklist", "label")],
        [Paragraph(str(s["errors"]), ST["figure"]), Paragraph(nxt_fig, ST["figure"]),
         Paragraph(f'{s["check_done"]} of {s["check_total"]}', ST["figure"])],
        [P(f'{s["errors"]} errors, {s["warns"]} warnings', "small"), P(nxt_sub, "small"),
         P("items have a document uploaded", "small")],
    ]
    w = WIDTH / 3
    tb = Table(cells, colWidths=[w, w, w])
    tb.setStyle(TableStyle([
        ("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LINEAFTER", (0, 0), (1, -1), 0.5, LINE),
        ("BACKGROUND", (0, 0), (-1, -1), PAPER), ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, 0), 10), ("BOTTOMPADDING", (0, -1), (-1, -1), 10),
        ("TOPPADDING", (0, 1), (-1, -1), 1), ("BOTTOMPADDING", (0, 0), (-1, 1), 1),
    ]))
    return tb


def _story(ctx: dict, generated: str) -> list:
    story: list = [
        Paragraph("K-1 case summary", ST["title"]),
        Spacer(1, 2),
        Paragraph(f"Generated {t(generated)} on this computer. " + (
            "Includes names and birth dates; share it carefully. File names are not included."
            if ctx.get("identity") else "Names, birth dates and file names are not included."), ST["sub"]),
        Spacer(1, 12),
    ]
    note = Table([[P("This is an organizing aid, not legal advice. It can miss errors. Confirm against current USCIS and "
                     "State Department instructions, or consult an immigration attorney.", "note")]], colWidths=[WIDTH])
    note.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PAPER), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                              ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    story += [note, Spacer(1, 14), _summary_block(ctx)]

    ident = ctx.get("identity")
    if ident:
        story += heading("Parties")
        rows = []
        for role, person in (("Petitioner", ident.petitioner), ("Beneficiary", ident.beneficiary)):
            name = " ".join(x for x in (person.given_name, person.middle_name, person.family_name) if x)
            rows.append([P(f"<b>{role}</b>"), P(t(name or "Not entered")),
                         P(f'<font name="Courier">{t(person.dob or "DOB not entered")}</font>')])
        story.append(table(rows, [1.1 * inch, WIDTH - 1.1 * inch - 1.4 * inch, 1.4 * inch]))

    # 1. Findings
    story += heading("1. Findings", "OK means no problem was found by these checks. It is not an approval or a guarantee.")
    if ctx["findings"]:
        story.append(table([[sev_cell(f.severity), cited(f.message, f.cite)] for f in ctx["findings"]],
                           [0.8 * inch, WIDTH - 0.8 * inch]))
    else:
        story.append(P("No case details entered yet, so no checks have run.", "hint"))

    # 2. Deadlines
    story += heading("2. Deadlines")
    if ctx["deadlines"]:
        rows = []
        for d in ctx["deadlines"]:
            col = DL_COLOR.get(d.status, "#6b6962")
            rows.append([
                P(f'<font name="Courier-Bold">{t(d.due)}</font>'),
                P(f'{t(d.label)}<br/><font size="8" color="#6b6962">{t(d.basis)} '
                  f'<font name="Courier">[{t(d.cite.ref)}]</font></font>'),
                P(f'<font color="{col}"><b>{t(d.status.replace("_", " ").capitalize())}</b></font>'),
            ])
        story.append(table(rows, [0.95 * inch, WIDTH - 0.95 * inch - 0.85 * inch, 0.85 * inch], ["Date", "Item", "Status"]))
    else:
        story.append(P("Deadlines appear once approval, visa or admission dates are entered.", "hint"))

    # 3. Case details
    f = ctx["facts"]
    story += heading("3. Case details")
    story.append(Paragraph("Eligibility", ST["h2"]))
    rows = [[P(t(label)), P(TRI[getattr(f, name)])] for name, label in ctx["tri_labels"].items()]
    rows.append([P("Meeting exception claimed"), P(t(MEETING.get(f.meeting_exception, f.meeting_exception)))])
    rows.append([P("K petitions filed for other people before"), P(str(f.prior_k_petitions))])
    story.append(table(rows, [WIDTH - 1.4 * inch, 1.4 * inch]))
    story.append(Paragraph("Key dates", ST["h2"]))
    rows = [[P(t(label)), P(f'<font name="Courier">{t(getattr(f, name) or "Not entered")}</font>')]
            for name, label in ctx["date_labels"].items()]
    story.append(table(rows, [WIDTH - 1.4 * inch, 1.4 * inch]))

    # 4. Documents
    story += heading("4. Documents", "Automated checks run on this computer. A passed check is not a guarantee the document is sufficient.")
    if ctx["docs"]:
        for d in ctx["docs"]:
            block = [Paragraph(t(ctx["doc_types"].get(d["doc_type"], d["doc_type"])), ST["h2"])]
            block.append(P(f'{t(d["kind"])}, {round(d["size"] / 1024)} KB, uploaded {t(str(d["uploaded_at"])[:10])}', "small"))
            if d["findings"]:
                block.append(table([[sev_cell(x.severity), cited(x.message, x.cite)] for x in d["findings"]],
                                   [0.8 * inch, WIDTH - 0.8 * inch]))
            ai = d.get("ai")
            if ai:
                block.append(Spacer(1, 4))
                block.append(P(f'<b>AI review</b> <font color="#6b6962" size="8">({t(ai["model"])}). Can be wrong; verify against the official instructions.</font>'))
                block.append(P(t(ai["summary"])))
            story.append(KeepTogether(block[:3]))
            story += block[3:]
    else:
        story.append(P("No documents uploaded yet.", "hint"))

    # 5. Checklist
    story += heading("5. Checklist", "Uploaded means a document was added for that item, not that it is correct or sufficient.")
    uploaded = ctx["uploaded"]
    for stage in ctx["stages"]:
        if not stage["items"]:
            continue
        rows = []
        for r in stage["items"]:
            has = bool(r.get("doc_types")) and any(x in uploaded for x in r["doc_types"])
            status = ('<font color="#2f6b45"><b>Uploaded</b></font>' if has
                      else ('<font color="#6b6962">Open</font>' if r.get("doc_types") else '<font color="#6b6962">No upload</font>'))
            extra = []
            if not r.get("verified"):
                extra.append('<font color="#8a5a14">Unverified, confirm with the embassy.</font>')
            if r.get("applies") == "unknown":
                extra.append("May apply; answer the case questions.")
            if r.get("detail"):
                extra.append(t(r["detail"]))
            sub = f'<br/><font size="8" color="#6b6962">{" ".join(extra)}</font>' if extra else ""
            rows.append([P(t(r["title"]) + sub), P(status)])
        story.append(KeepTogether([Paragraph(t(stage["title"]), ST["h2"]),
                                   table(rows[:1], [WIDTH - 0.95 * inch, 0.95 * inch])]))
        if len(rows) > 1:
            story.append(table(rows[1:], [WIDTH - 0.95 * inch, 0.95 * inch]))
    return story


def build_pdf(ctx: dict) -> bytes:
    today: date = ctx["today"]
    generated = today.strftime("%B %d, %Y").replace(" 0", " ")
    buf = BytesIO()
    doc = BaseDocTemplate(
        buf, pagesize=LETTER, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=0.8 * inch, bottomMargin=0.85 * inch,
        title="K-1 case summary", author="K-1 Tracker", subject="Case summary generated locally",
    )
    frame = Frame(MARGIN, 0.85 * inch, WIDTH, LETTER[1] - 0.8 * inch - 0.85 * inch, id="body", leftPadding=0,
                  rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="page", frames=[frame])])
    doc.build(_story(ctx, generated), canvasmaker=lambda *a, **kw: NumberedCanvas(*a, generated=generated, **kw))
    return buf.getvalue()
