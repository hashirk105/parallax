"""PDF investigation report (reportlab platypus)."""
from __future__ import annotations

import io
import os
from datetime import datetime
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

from ..models import Investigation, Provenance
from .common import (DISCLAIMER, METHODOLOGY, NOT_AVAILABLE, PROVENANCE_LABEL, STATUS_LABEL, clean, prepare,
                     provider_meta)

INK = colors.HexColor("#101828")
MUTED = colors.HexColor("#667085")
ACCENT = colors.HexColor("#1F5FBF")
NAVY = colors.HexColor("#0E1726")
RULE = colors.HexColor("#D0D5DD")
ZEBRA = colors.HexColor("#F5F7FA")
STATUS_COLOR = {"success": "#12B76A", "partial": "#F79009", "no_result": "#98A2B3", "api_key_required": "#2E90FA",
                "rate_limited": "#F04438", "timeout": "#F04438", "unavailable": "#F04438", "error": "#D92D20",
                "unsupported": "#98A2B3"}

_FONT = None


def _fonts() -> tuple[str, str]:
    global _FONT
    if _FONT:
        return _FONT
    candidates = [
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
        ("/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ]
    rl = os.path.join(os.path.dirname(reportlab.__file__), "fonts")
    candidates.append((os.path.join(rl, "Vera.ttf"), os.path.join(rl, "VeraBd.ttf")))
    for reg, bold in candidates:
        if os.path.exists(reg) and os.path.exists(bold):
            try:
                pdfmetrics.registerFont(TTFont("RptSans", reg))
                pdfmetrics.registerFont(TTFont("RptSans-Bold", bold))
                _FONT = ("RptSans", "RptSans-Bold")
                return _FONT
            except Exception:
                continue
    _FONT = ("Helvetica", "Helvetica-Bold")
    return _FONT


def _styles():
    reg, bold = _fonts()
    return {
        "body": ParagraphStyle("body", fontName=reg, fontSize=9.5, leading=13.5, textColor=INK, alignment=TA_LEFT),
        "small": ParagraphStyle("small", fontName=reg, fontSize=8, leading=10.5, textColor=INK),
        "muted": ParagraphStyle("muted", fontName=reg, fontSize=8, leading=10.5, textColor=MUTED),
        "tiny": ParagraphStyle("tiny", fontName=reg, fontSize=6.6, leading=9, textColor=MUTED),
        "cell": ParagraphStyle("cell", fontName=reg, fontSize=7.8, leading=10, textColor=INK),
        "cellh": ParagraphStyle("cellh", fontName=bold, fontSize=7.8, leading=10, textColor=colors.white),
        "h1": ParagraphStyle("h1", fontName=bold, fontSize=15, leading=19, textColor=NAVY, spaceBefore=6, spaceAfter=8),
        "h2": ParagraphStyle("h2", fontName=bold, fontSize=11, leading=14, textColor=NAVY, spaceBefore=10, spaceAfter=5),
        "cover_t": ParagraphStyle("ct", fontName=bold, fontSize=26, leading=31, textColor=colors.white),
        "cover_s": ParagraphStyle("cs", fontName=reg, fontSize=11, leading=15, textColor=colors.HexColor("#C7D2E3")),
    }


def P(text, style) -> Paragraph:
    return Paragraph(escape(clean(text)).replace("\n", "<br/>"), style)


def link(url: str, style) -> Paragraph:
    u = escape(clean(url, 600))
    return Paragraph(f'<link href="{u}" color="#1F5FBF">{u}</link>', style)


def grid(rows, widths, st, header=True, status_col: int | None = None) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    cmds = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.25, RULE),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if header:
        cmds.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    for i in range(1 if header else 0, len(rows)):
        if i % 2 == 0:
            cmds.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    t.setStyle(TableStyle(cmds))
    return t


def draw_logo(c, x: float, y: float, width: float, reg: str, bold: str) -> None:
    """Parallax mark (two rings, amber lens where they overlap) plus wordmark. (x, y) = bottom-left."""
    u = width / 120.0
    r = 30 * u
    cy = y + 40 * u
    c1, c2 = x + 45 * u, x + 75 * u
    c.setStrokeColor(colors.HexColor("#DCE6EE"))
    c.setLineWidth(3.2 * u)
    c.circle(c1, cy, r, stroke=1, fill=0)
    c.circle(c2, cy, r, stroke=1, fill=0)
    p = c.beginPath()
    p.arc(c1 - r, cy - r, c1 + r, cy + r, startAng=-60, extent=120)
    p.arcTo(c2 - r, cy - r, c2 + r, cy + r, startAng=120, extent=120)
    p.close()
    c.setFillColor(colors.HexColor("#E8B04B"))
    c.drawPath(p, stroke=0, fill=1)
    t = c.beginText(x + width + 6 * mm, cy - 3.2 * mm)
    t.setFont(bold, 26)
    t.setCharSpace(2.2)
    t.setFillColor(colors.HexColor("#DCE6EE"))
    t.textOut("PARALLAX")
    c.drawText(t)


def fmt_ts(iso: str | None) -> str:
    if not iso:
        return NOT_AVAILABLE
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso


def build_pdf(inv: Investigation, masked: bool = True, analyst: str = "", organization: str = "",
              classification: str = "UNVERIFIED OSINT — AUTHORISED USE ONLY", title: str | None = None) -> bytes:
    rd = prepare(inv, masked)
    st = _styles()
    reg, bold = _fonts()
    generated = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    report_title = title or inv.title
    buf = io.BytesIO()
    W, H = A4
    margin = 18 * mm
    body_w = W - 2 * margin

    def cover(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, W, H, stroke=0, fill=1)
        canvas.setFillColor(colors.HexColor("#E8B04B"))
        canvas.rect(0, H - 9 * mm, W, 9 * mm, stroke=0, fill=1)
        canvas.setFont(bold, 8)
        canvas.setFillColor(NAVY)
        canvas.drawString(margin, H - 6 * mm, clean(classification, 120))
        draw_logo(canvas, margin, H - 48 * mm, 30 * mm, reg, bold)
        canvas.restoreState()

    def later(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(RULE)
        canvas.line(margin, H - 13 * mm, W - margin, H - 13 * mm)
        canvas.setFont(reg, 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(margin, H - 11 * mm, clean(f"{inv.id} · {report_title}", 110))
        canvas.drawRightString(W - margin, H - 11 * mm, clean(classification, 80))
        canvas.line(margin, 13 * mm, W - margin, 13 * mm)
        canvas.drawString(margin, 9 * mm, f"Generated by Parallax, {generated}")
        canvas.drawRightString(W - margin, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=margin, rightMargin=margin, topMargin=20 * mm,
                            bottomMargin=20 * mm, title=clean(report_title, 200), author=clean(analyst or "Parallax"), creator="Parallax",
                            subject=f"OSINT investigation {inv.id}")
    s: list = []

    # ---- cover ---------------------------------------------------------------------------
    s.append(Spacer(1, 55 * mm))
    s.append(Paragraph("Open-source intelligence report", ParagraphStyle("k", fontName=bold, fontSize=9, textColor=colors.HexColor("#7FA7E8"), leading=12)))
    s.append(Spacer(1, 4 * mm))
    s.append(P(report_title, st["cover_t"]))
    s.append(Spacer(1, 10 * mm))
    cover_rows = [
        ("Investigation ID", inv.id), ("Query type", inv.query_type.value.title()),
        ("Identifier", rd.identifier + (" (masked)" if masked else "")),
        ("Investigation opened", fmt_ts(inv.created_at)), ("Collection completed", fmt_ts(inv.completed_at)),
        ("Report generated", generated), ("Analyst", analyst or NOT_AVAILABLE),
        ("Organisation", organization or NOT_AVAILABLE),
    ]
    ct = Table([[P(k, ParagraphStyle("ck", fontName=reg, fontSize=9, textColor=colors.HexColor("#8EA0BC"))),
                 P(v, ParagraphStyle("cv", fontName=bold, fontSize=10, textColor=colors.white))] for k, v in cover_rows],
               colWidths=[45 * mm, body_w - 45 * mm])
    ct.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#2A3A55")),
                            ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                            ("LEFTPADDING", (0, 0), (-1, -1), 0)]))
    s.append(ct)
    s.append(Spacer(1, 18 * mm))
    s.append(P("Findings in this report are drawn from open sources and must be independently verified. "
               "See the methodology and disclaimer sections.", st["cover_s"]))
    s.append(PageBreak())

    # ---- 1 executive summary ------------------------------------------------------------
    s.append(P("1. Executive summary", st["h1"]))
    for line in rd.summary:
        s.append(Paragraph("• " + escape(clean(rd.text(line))), st["body"]))
        s.append(Spacer(1, 2))

    # ---- 2 scope -------------------------------------------------------------------------
    s.append(P("2. Investigation scope", st["h1"]))
    s.append(P(inv.scope or "No scope or authorisation statement was recorded for this investigation.", st["body"]))
    s.append(Spacer(1, 4))
    norm = inv.normalization.get("phone")
    if norm:
        rows = [[P("Attribute", st["cellh"]), P("Value", st["cellh"])]]
        for k in ("e164", "international", "national", "region", "number_type", "is_valid", "is_possible"):
            v = norm.get(k)
            rows.append([P(k.replace("_", " "), st["cell"]), P(rd.text(v) if v not in (None, "") else NOT_AVAILABLE, st["cell"])])
        s.append(P("Input normalisation", st["h2"]))
        s.append(grid(rows, [50 * mm, body_w - 50 * mm], st))

    # ---- 3 sources & status ----------------------------------------------------------------
    s.append(P("3. Sources consulted and execution status", st["h1"]))
    counts = ", ".join(f"{STATUS_LABEL.get(k, k)}: {v}" for k, v in sorted(rd.status_counts.items()))
    s.append(P(counts or "No sources were run.", st["muted"]))
    s.append(Spacer(1, 4))
    rows = [[P(h, st["cellh"]) for h in ("Source", "Category", "Status", "Summary", "Findings")]]
    for r in inv.results.values():
        m = provider_meta(r.provider)
        col = STATUS_COLOR.get(r.status.value, "#667085")
        rows.append([P(m["name"], st["cell"]), P(m["category"], st["cell"]),
                     Paragraph(f'<font color="{col}">●</font> {escape(STATUS_LABEL.get(r.status.value, r.status.value))}', st["cell"]),
                     P(rd.text(r.summary) or NOT_AVAILABLE, st["cell"]), P(str(len(r.findings)), st["cell"])])
    s.append(grid(rows, [38 * mm, 32 * mm, 26 * mm, body_w - 110 * mm, 14 * mm], st))

    # ---- 4 findings ------------------------------------------------------------------------
    s.append(PageBreak())
    s.append(P("4. Findings", st["h1"]))
    s.append(P("Findings are grouped by provenance. 'Independently corroborated' requires agreement between sources "
               "from different upstream data families.", st["muted"]))
    if rd.pivots_excluded:
        s.append(P(f"{rd.pivots_excluded} search-pivot link(s) were omitted because identifier masking is enabled.", st["muted"]))
    groups = [Provenance.INVESTIGATOR, Provenance.CORROBORATED, Provenance.PROVIDER_REPORTED, Provenance.UNVERIFIED,
              Provenance.ANALYTICAL]
    any_f = False
    for g in groups:
        items = [f for f in rd.findings if f.provenance == g]
        if not items:
            continue
        any_f = True
        s.append(P(f"{PROVENANCE_LABEL[g]} ({len(items)})", st["h2"]))
        rows = [[P(h, st["cellh"]) for h in ("ID", "Finding", "Value", "Source", "Conf.")]]
        for f in items[:400]:
            val = [P(rd.text(f.value), st["cell"])]
            if f.source_url:
                val.append(link(f.source_url, st["cell"]) if f.source_url != f.value else Spacer(1, 0))
            if f.note:
                val.append(P(rd.text(f.note), st["muted"]))
            src = "Investigator" if f.provider == "investigator" else provider_meta(f.provider)["name"]
            rows.append([P(f.id, st["tiny"]), P(rd.text(f.label), st["cell"]), val, P(src, st["cell"]),
                         P(f.confidence.value, st["cell"])])
        s.append(grid(rows, [20 * mm, 40 * mm, body_w - 109 * mm, 34 * mm, 15 * mm], st))
        if len(items) > 400:
            s.append(P(f"{len(items) - 400} further findings omitted from the PDF; see the Excel export.", st["muted"]))
    if not any_f:
        s.append(P("No findings were recorded.", st["body"]))

    # ---- 5 corroboration analysis ----------------------------------------------------------
    s.append(P("5. Corroboration analysis", st["h1"]))
    corr = [f for f in inv.analysis if f.category in ("analysis.agreement", "analysis.conflict", "analysis.single_source")]
    if corr:
        rows = [[P(h, st["cellh"]) for h in ("Field", "Result", "Basis")]]
        for f in corr:
            rows.append([P(f.label, st["cell"]), P(rd.text(f.value), st["cell"]), P(rd.text(f.note), st["cell"])])
        s.append(grid(rows, [55 * mm, 60 * mm, body_w - 115 * mm], st))
    else:
        s.append(P("No fields were available for automated cross-source comparison for this query type.", st["body"]))

    # ---- 6 analytical observations ----------------------------------------------------------
    s.append(P("6. Analytical observations", st["h1"]))
    obs = [f for f in inv.analysis if f not in corr]
    if obs:
        for f in obs:
            s.append(KeepTogether([P(f.label, st["h2"]), P(rd.text(f.value), st["body"]), P(rd.text(f.note), st["muted"])]))
    else:
        s.append(P("No automated analytical observations.", st["body"]))

    # ---- 7 source urls ----------------------------------------------------------------------
    s.append(P("7. Source URLs", st["h1"]))
    if rd.sources:
        rows = [[P(h, st["cellh"]) for h in ("#", "URL", "Reported by")]]
        for i, src in enumerate(rd.sources[:500], 1):
            rows.append([P(str(i), st["muted"]), link(src["url"], st["cell"]), P(src["providers"], st["cell"])])
        s.append(grid(rows, [10 * mm, body_w - 55 * mm, 45 * mm], st))
    else:
        s.append(P("No source URLs were recorded.", st["body"]))

    # ---- 8 evidence ---------------------------------------------------------------------------
    s.append(P("8. Evidence references", st["h1"]))
    if inv.evidence:
        rows = [[P(h, st["cellh"]) for h in ("ID", "Title", "Reference", "Recorded")]]
        for e in inv.evidence:
            ref = [link(e.url, st["cell"])] if e.url else [P(NOT_AVAILABLE, st["muted"])]
            if e.note:
                ref.append(P(rd.text(e.note), st["muted"]))
            rows.append([P(e.id, st["muted"]), P(rd.text(e.title), st["cell"]), ref, P(fmt_ts(e.created_at), st["cell"])])
        s.append(grid(rows, [17 * mm, 45 * mm, body_w - 95 * mm, 33 * mm], st))
    else:
        s.append(P("No evidence items were recorded by the investigator.", st["body"]))

    # ---- 9 investigator notes ---------------------------------------------------------------
    s.append(P("9. Investigator notes", st["h1"]))
    s.append(P(rd.text(inv.notes) or "No investigator notes were recorded.", st["body"]))

    # ---- 10 confidence & limitations ----------------------------------------------------------
    s.append(P("10. Confidence and limitations", st["h1"]))
    s.append(P("Confidence levels: high = authoritative or structured source for that attribute; medium = reliable "
               "source, single report; low = heuristic, pattern-based or homonym-prone; n/a = not a factual claim.",
               st["body"]))
    lims = {(provider_meta(r.provider)["name"], l) for r in inv.results.values() if r.status.value not in ("unsupported",)
            for l in r.limitations}
    if lims:
        rows = [[P("Source", st["cellh"]), P("Limitation", st["cellh"])]]
        for name, l in sorted(lims):
            rows.append([P(name, st["cell"]), P(rd.text(l), st["cell"])])
        s.append(Spacer(1, 4))
        s.append(grid(rows, [45 * mm, body_w - 45 * mm], st))
    failed = [r for r in inv.results.values() if not r.status.produced_data and r.status.value != "no_result"]
    if failed:
        s.append(P("Sources that did not return data", st["h2"]))
        for r in failed:
            s.append(P(f"{provider_meta(r.provider)['name']}: {STATUS_LABEL.get(r.status.value)} — {r.error or r.summary}", st["small"]))

    # ---- 11 conclusion -------------------------------------------------------------------------
    s.append(P("11. Conclusion", st["h1"]))
    if inv.conclusion:
        s.append(P(rd.text(inv.conclusion), st["body"]))
    else:
        s.append(P("No analyst conclusion was recorded. Automated summary: " + " ".join(rd.text(x) for x in rd.summary[:2]),
                   st["body"]))

    # ---- 12/13 methodology & disclaimer ------------------------------------------------------------
    s.append(P("12. Methodology", st["h1"]))
    s.append(P(METHODOLOGY, st["body"]))
    s.append(P("13. Disclaimer", st["h1"]))
    s.append(P(DISCLAIMER, st["body"]))

    doc.build(s, onFirstPage=cover, onLaterPages=later)
    return buf.getvalue()
