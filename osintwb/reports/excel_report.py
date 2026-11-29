"""Excel workbook export (openpyxl)."""
from __future__ import annotations

import io
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from ..models import Investigation
from .common import (DISCLAIMER, METHODOLOGY, NOT_AVAILABLE, PROVENANCE_LABEL, STATUS_LABEL, clean, prepare,
                     provider_meta)

HEAD_FILL = PatternFill("solid", fgColor="1F2A3C")
HEAD_FONT = Font(bold=True, color="FFFFFF")
TITLE_FONT = Font(bold=True, size=14, color="1F2A3C")
LINK_FONT = Font(color="1F5FBF", underline="single")
MISSING_FONT = Font(italic=True, color="9A9A9A")
THIN = Border(bottom=Side(style="thin", color="D0D5DD"))
STATUS_FILL = {
    "success": "D1FADF", "partial": "FEF0C7", "no_result": "EAECF0", "api_key_required": "E0EAFF",
    "rate_limited": "FEE4E2", "timeout": "FEE4E2", "unavailable": "FEE4E2", "error": "FECDCA", "unsupported": "EAECF0",
}


def _set(ws: Worksheet, row: int, col: int, value, *, link: str | None = None, date: bool = False):
    if value is None or value == "":
        c = ws.cell(row=row, column=col, value=NOT_AVAILABLE)
        c.font = MISSING_FONT
        return c
    if date and isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
        except ValueError:
            pass
    if isinstance(value, str):
        value = clean(value, 32000)
    c = ws.cell(row=row, column=col, value=value)
    if isinstance(value, str):
        c.data_type = "s"           # never evaluate provider text as a formula (CSV/formula injection)
    if isinstance(value, datetime):
        c.number_format = "yyyy-mm-dd hh:mm:ss"
    if link and link.startswith(("http://", "https://")):
        c.hyperlink = link
        c.font = LINK_FONT
    c.alignment = Alignment(vertical="top", wrap_text=isinstance(value, str) and len(value) > 40)
    return c


def _table(ws: Worksheet, headers: list[str], rows: list[list], widths: list[int], start_row: int = 1,
           links: dict[int, int] | None = None, dates: set[int] | None = None) -> None:
    for i, h in enumerate(headers, 1):
        c = ws.cell(row=start_row, column=i, value=h)
        c.fill, c.font = HEAD_FILL, HEAD_FONT
        c.alignment = Alignment(vertical="center")
        ws.column_dimensions[get_column_letter(i)].width = widths[i - 1]
    for r, row in enumerate(rows, start_row + 1):
        for ci, val in enumerate(row, 1):
            link = None
            if links and ci in links:
                link = row[links[ci] - 1]
            c = _set(ws, r, ci, val, link=link, date=bool(dates and ci in dates))
            c.border = THIN
    ws.freeze_panes = ws.cell(row=start_row + 1, column=1)
    if rows:
        ws.auto_filter.ref = f"A{start_row}:{get_column_letter(len(headers))}{start_row + len(rows)}"


def build_excel(inv: Investigation, masked: bool = True) -> bytes:
    rd = prepare(inv, masked)
    wb = Workbook()

    # 1. Investigation Summary ------------------------------------------------------------
    ws = wb.active
    ws.title = "Investigation Summary"
    ws["A1"] = "Parallax — OSINT Investigation Report"
    ws["A1"].font = TITLE_FONT
    meta = [
        ("Investigation ID", inv.id), ("Title", inv.title), ("Query type", inv.query_type.value),
        ("Investigated identifier", rd.identifier + (" (masked)" if masked else "")),
        ("Created", inv.created_at), ("Completed", inv.completed_at), ("Report generated", datetime.now().isoformat(timespec="seconds")),
        ("Status", inv.status), ("Scope / authorisation", inv.scope or None),
        ("Sources consulted", len(inv.results)),
        ("Sources with data", sum(1 for r in inv.results.values() if r.status.produced_data)),
        ("Findings (excl. pivots)", len([f for f in rd.findings if f.category != "search.pivot"])),
    ] + [(f"Status: {STATUS_LABEL.get(k, k)}", v) for k, v in sorted(rd.status_counts.items())]
    for i, (k, v) in enumerate(meta, 3):
        ws.cell(row=i, column=1, value=k).font = Font(bold=True)
        _set(ws, i, 2, v, date=k in ("Created", "Completed", "Report generated"))
    r = len(meta) + 4
    ws.cell(row=r, column=1, value="Executive summary").font = TITLE_FONT
    for j, line in enumerate(rd.summary, r + 1):
        _set(ws, j, 1, rd.text(line))
        ws.merge_cells(start_row=j, start_column=1, end_row=j, end_column=2)
    r = r + len(rd.summary) + 2
    for heading, body in (("Methodology", METHODOLOGY), ("Disclaimer", DISCLAIMER)):
        ws.cell(row=r, column=1, value=heading).font = Font(bold=True)
        c = ws.cell(row=r + 1, column=1, value=body)
        c.alignment = Alignment(wrap_text=True, vertical="top")
        ws.merge_cells(start_row=r + 1, start_column=1, end_row=r + 1, end_column=2)
        ws.row_dimensions[r + 1].height = 110
        r += 3
    ws.column_dimensions["A"].width = 32
    ws.column_dimensions["B"].width = 90

    # 2. Findings ---------------------------------------------------------------------------
    ws = wb.create_sheet("Findings")
    rows = [[f.id, PROVENANCE_LABEL[f.provenance], f.confidence.value, f.category, rd.text(f.label), rd.text(f.value),
             provider_meta(f.provider)["name"] if f.provider not in ("analysis", "investigator") else f.provider,
             f.source_url, rd.text(f.note), rd.text(f.attributes.get("snippet"))] for f in rd.findings]
    _table(ws, ["Finding ID", "Provenance", "Confidence", "Category", "Label", "Value", "Source", "Source URL", "Note",
                "Snippet"], rows, [12, 24, 11, 20, 40, 50, 26, 50, 45, 60], links={8: 8})

    # Analysis kept separate from findings
    ws = wb.create_sheet("Analysis")
    rows = [[f.label, rd.text(f.value), PROVENANCE_LABEL[f.provenance], f.confidence.value, rd.text(f.note)]
            for f in inv.analysis]
    _table(ws, ["Observation", "Detail", "Basis", "Confidence", "Note"], rows, [40, 70, 24, 12, 70])

    # 3. Provider Results -------------------------------------------------------------------
    ws = wb.create_sheet("Provider Results")
    rows = []
    for res in inv.results.values():
        m = provider_meta(res.provider)
        rows.append([m["name"], m["category"], STATUS_LABEL.get(res.status.value, res.status.value), rd.text(res.summary),
                     len(res.findings), res.confidence.value, res.timestamp, res.duration_ms,
                     "; ".join(res.limitations) or None])
    _table(ws, ["Source", "Category", "Status", "Summary", "Findings", "Confidence", "Timestamp", "Duration (ms)",
                "Limitations"], rows, [30, 28, 16, 60, 10, 12, 20, 13, 70], dates={7})
    for i, res in enumerate(inv.results.values(), 2):
        fill = STATUS_FILL.get(res.status.value)
        if fill:
            ws.cell(row=i, column=3).fill = PatternFill("solid", fgColor=fill)

    # 4. Sources ------------------------------------------------------------------------------
    ws = wb.create_sheet("Sources")
    rows = [[s["url"], s["providers"], s["findings"]] for s in rd.sources]
    _table(ws, ["URL", "Reported by", "Findings referencing"], rows, [90, 40, 20], links={1: 1})

    # 5. Evidence -----------------------------------------------------------------------------
    ws = wb.create_sheet("Evidence")
    rows = [[e.id, rd.text(e.title), e.url, rd.text(e.note) or None, e.finding_id, e.created_at] for e in inv.evidence]
    _table(ws, ["Evidence ID", "Title", "URL", "Note", "Linked finding", "Recorded"], rows,
           [12, 40, 60, 60, 14, 20], links={3: 3}, dates={6})

    # 6. Analyst Notes ----------------------------------------------------------------------
    ws = wb.create_sheet("Analyst Notes")
    ws["A1"] = "Analyst notes"
    ws["A1"].font = TITLE_FONT
    c = ws.cell(row=2, column=1, value=rd.text(inv.notes) or NOT_AVAILABLE)
    c.data_type = "s"
    c.alignment = Alignment(wrap_text=True, vertical="top")
    ws.column_dimensions["A"].width = 120
    ws.row_dimensions[2].height = max(30, min(400, 15 * (inv.notes.count("\n") + 1 + len(inv.notes) // 110)))
    rows = [[f.id, rd.text(f.label), rd.text(f.value), f.source_url, rd.text(f.note)] for f in inv.investigator_findings]
    _table(ws, ["Finding ID", "Label", "Value", "Source URL", "Note"], rows, [120, 40, 50, 50, 50], start_row=4, links={4: 4})

    # 7. Provider Status --------------------------------------------------------------------
    ws = wb.create_sheet("Provider Status")
    rows = []
    for res in inv.results.values():
        m = provider_meta(res.provider)
        rows.append([res.provider, m["name"], STATUS_LABEL.get(res.status.value), res.error, m.get("integration"),
                     m.get("keys"), m["homepage"]])
    _table(ws, ["Slug", "Source", "Status", "Error detail", "Integration", "Credentials", "Homepage"], rows,
           [18, 30, 16, 60, 30, 40, 50], links={7: 7})

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
