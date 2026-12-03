"""Professional branded PDF report (ReportLab).

Layout:
  - Cover page with DARKSCAN branding.
  - Table of contents (manual numbering).
  - Executive summary with stat cards.
  - Security score and methodology.
  - Scanner status table.
  - OWASP and CWE summary tables.
  - Detailed findings (paginated).
  - Remediation recommendations.
  - Scan limitations.
  - Page numbers and generation timestamp on every page.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate,
    PageTemplate,
    Frame,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether,
)
from reportlab.platypus.flowables import HRFlowable

from darkscan import __version__
from darkscan.config import APP_NAME
from darkscan.models import Finding, ScanRecord
from darkscan.scanner.cwe_mapper import summarize as cwe_summary
from darkscan.scanner.owasp_mapper import summarize as owasp_summary
from darkscan.scanner.risk_priority import assess, distribution
from darkscan.scanner.scoring import methodology_text
from darkscan.utils.helpers import sanitize_for_html


# ---------------------------------------------------------------------------
# Colors (match the QSS / HTML report)
# ---------------------------------------------------------------------------

C_BG = colors.HexColor("#0a0e14")
C_PANEL = colors.HexColor("#131922")
C_PANEL2 = colors.HexColor("#1b2330")
C_GREEN = colors.HexColor("#00ff88")
C_CYAN = colors.HexColor("#00ccff")
C_PURPLE = colors.HexColor("#b388ff")
C_TEXT = colors.HexColor("#c8d3e0")
C_MUTED = colors.HexColor("#6b7686")

C_SEV = {
    "critical": colors.HexColor("#ff0044"),
    "high": colors.HexColor("#ff4400"),
    "medium": colors.HexColor("#ffcc00"),
    "low": colors.HexColor("#00ccff"),
    "informational": colors.HexColor("#888888"),
}


# ---------------------------------------------------------------------------
# Page templates
# ---------------------------------------------------------------------------

def _draw_cover_bg(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(C_BG)
    canvas.rect(0, 0, w, h, stroke=0, fill=1)
    # Top neon bar
    canvas.setFillColor(C_GREEN)
    canvas.rect(0, h - 8 * mm, w, 8 * mm, stroke=0, fill=1)
    # Logo block (stylized "D")
    canvas.setFillColor(C_PANEL2)
    canvas.rect(20 * mm, h - 80 * mm, 30 * mm, 30 * mm, stroke=0, fill=1)
    canvas.setFillColor(C_GREEN)
    canvas.setFont("Helvetica-Bold", 36)
    canvas.drawString(28 * mm, h - 72 * mm, "D")
    # Title
    canvas.setFillColor(C_GREEN)
    canvas.setFont("Helvetica-Bold", 36)
    canvas.drawString(20 * mm, h - 110 * mm, "DARKSCAN")
    canvas.setFillColor(C_CYAN)
    canvas.setFont("Helvetica", 13)
    canvas.drawString(20 * mm, h - 122 * mm, "APPLICATION SECURITY INTELLIGENCE")
    canvas.setFillColor(C_MUTED)
    canvas.setFont("Helvetica-Oblique", 11)
    canvas.drawString(20 * mm, h - 132 * mm, "Advanced Code Analysis. Vulnerability Detection. Security Intelligence.")
    canvas.restoreState()


def _draw_body_bg(canvas, doc):
    canvas.saveState()
    w, h = A4
    canvas.setFillColor(C_BG)
    canvas.rect(0, 0, w, h, stroke=0, fill=1)
    # Header strip
    canvas.setFillColor(C_PANEL)
    canvas.rect(0, h - 14 * mm, w, 14 * mm, stroke=0, fill=1)
    canvas.setFillColor(C_GREEN)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(15 * mm, h - 9 * mm, "DARKSCAN")
    canvas.setFillColor(C_MUTED)
    canvas.setFont("Helvetica", 9)
    canvas.drawString(45 * mm, h - 9 * mm, "Security Report")
    # Footer page number
    canvas.setFillColor(C_MUTED)
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(w - 15 * mm, 8 * mm, f"Page {doc.page}")
    canvas.drawString(15 * mm, 8 * mm, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    canvas.restoreState()


# ---------------------------------------------------------------------------
# Styles
# ---------------------------------------------------------------------------

def _styles():
    base = getSampleStyleSheet()
    s = {}
    s["cover_meta"] = ParagraphStyle("cover_meta", parent=base["Normal"], textColor=C_TEXT, fontName="Helvetica", fontSize=11, leading=18)
    s["score_big"] = ParagraphStyle("score_big", parent=base["Normal"], textColor=C_GREEN, fontName="Helvetica-Bold", fontSize=48, leading=56, spaceBefore=6, spaceAfter=10)
    s["h1"] = ParagraphStyle("h1", parent=base["Heading1"], textColor=C_GREEN, fontName="Helvetica-Bold", fontSize=16, spaceBefore=14, spaceAfter=8)
    s["h2"] = ParagraphStyle("h2", parent=base["Heading2"], textColor=C_CYAN, fontName="Helvetica-Bold", fontSize=12, spaceBefore=10, spaceAfter=6)
    s["body"] = ParagraphStyle("body", parent=base["Normal"], textColor=C_TEXT, fontName="Helvetica", fontSize=10, leading=15)
    s["muted"] = ParagraphStyle("muted", parent=base["Normal"], textColor=C_MUTED, fontName="Helvetica", fontSize=9, leading=13)
    s["mono"] = ParagraphStyle("mono", parent=base["Normal"], textColor=C_TEXT, fontName="Courier", fontSize=8.5, leading=11)
    s["cell"] = ParagraphStyle("cell", parent=base["Normal"], textColor=C_TEXT, fontName="Helvetica", fontSize=9, leading=12)
    s["cell_h"] = ParagraphStyle("cell_h", parent=base["Normal"], textColor=C_GREEN, fontName="Helvetica-Bold", fontSize=9, leading=12)
    return s


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate(record: ScanRecord, findings: List[Finding], scanner_statuses: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = BaseDocTemplate(
        str(path),
        pagesize=A4,
        leftMargin=15 * mm, rightMargin=15 * mm,
        topMargin=22 * mm, bottomMargin=15 * mm,
        title="DARKSCAN Security Report",
        author="DARKSCAN",
    )
    cover_frame = Frame(15 * mm, 15 * mm, A4[0] - 30 * mm, A4[1] - 90 * mm, id="cover", showBoundary=0)
    body_frame = Frame(15 * mm, 15 * mm, A4[0] - 30 * mm, A4[1] - 35 * mm, id="body", showBoundary=0)
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame], onPage=_draw_cover_bg),
        PageTemplate(id="body", frames=[body_frame], onPage=_draw_body_bg),
    ])

    s = _styles()
    story: list = []

    # ----- Cover -----
    story.append(Spacer(1, 60 * mm))
    story.append(Paragraph(f"<b>Project:</b> {sanitize_for_html(record.project_name)}", s["cover_meta"]))
    story.append(Paragraph(f"<b>Path:</b> <font face='Courier'>{sanitize_for_html(record.project_path)}</font>", s["cover_meta"]))
    story.append(Paragraph(f"<b>Scan ID:</b> <font face='Courier'>{sanitize_for_html(record.scan_id)}</font>", s["cover_meta"]))
    story.append(Paragraph(f"<b>Profile:</b> {sanitize_for_html(record.profile)}", s["cover_meta"]))
    story.append(Paragraph(f"<b>Started:</b> {sanitize_for_html(record.started_at.replace('T', ' '))}", s["cover_meta"]))
    story.append(Paragraph(f"<b>Finished:</b> {sanitize_for_html(record.finished_at.replace('T', ' '))}", s["cover_meta"]))
    story.append(Paragraph(f"<b>Duration:</b> {int(record.duration_seconds // 60)}m {int(record.duration_seconds % 60)}s", s["cover_meta"]))
    story.append(PageBreak())

    # Switch to body template for the rest
    from reportlab.platypus import NextPageTemplate
    story.insert(0, NextPageTemplate("cover"))
    story.append(NextPageTemplate("body"))

    # ----- TOC -----
    story.append(Paragraph("Table of Contents", s["h1"]))
    toc_items = [
        "1. Executive Summary",
        "2. Security Score & Methodology",
        "3. Scanner Status",
        "4. OWASP Top 10 Mapping",
        "5. CWE Mapping",
        "6. Detailed Findings",
        "7. Remediation Recommendations",
        "8. Scan Limitations & Disclaimer",
    ]
    for item in toc_items:
        story.append(Paragraph(item, s["body"]))
    story.append(PageBreak())

    # ----- Executive Summary -----
    story.append(Paragraph("1. Executive Summary", s["h1"]))
    story.append(Paragraph(
        "This report summarizes the results of a DARKSCAN security audit performed on the "
        "project listed on the cover page. The scan combines built-in static analysis, "
        "bug-detection, vulnerability-detection, secret-scanning and dependency-analysis "
        "engines, together with any external scanners enabled by the selected profile.",
        s["body"],
    ))
    story.append(Spacer(1, 6 * mm))

    stat_data = [
        [Paragraph("Files Discovered", s["cell_h"]), Paragraph("Files Analyzed", s["cell_h"]),
         Paragraph("Files Skipped", s["cell_h"]), Paragraph("Files Failed", s["cell_h"])],
        [Paragraph(str(record.files_discovered), s["cell"]), Paragraph(str(record.files_analyzed), s["cell"]),
         Paragraph(str(record.files_skipped), s["cell"]), Paragraph(str(record.files_failed), s["cell"])],
    ]
    story.append(_styled_table(stat_data, col_widths=[42 * mm] * 4))

    story.append(Spacer(1, 4 * mm))
    sev_data = [
        [Paragraph("Critical", s["cell_h"]), Paragraph("High", s["cell_h"]),
         Paragraph("Medium", s["cell_h"]), Paragraph("Low", s["cell_h"]),
         Paragraph("Info", s["cell_h"])],
        [Paragraph(str(record.findings_critical), s["cell"]),
         Paragraph(str(record.findings_high), s["cell"]),
         Paragraph(str(record.findings_medium), s["cell"]),
         Paragraph(str(record.findings_low), s["cell"]),
         Paragraph(str(record.findings_informational), s["cell"])],
    ]
    story.append(_styled_table(sev_data, col_widths=[33 * mm] * 5))

    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(f"Total findings: <b>{len(findings)}</b>", s["body"]))
    story.append(Paragraph(f"Risk level: <b>{sanitize_for_html(record.risk_level)}</b>", s["body"]))

    # Risk-priority distribution (triage tiers, NOT CVSS).
    prio = distribution(findings)
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(
        "Risk priority (triage tier, not CVSS): "
        f"P1: {prio['P1']} · P2: {prio['P2']} · P3: {prio['P3']} · P4: {prio['P4']} · P5: {prio['P5']}",
        s["body"],
    ))
    story.append(PageBreak())

    # ----- Security Score -----
    story.append(Paragraph("2. Security Score &amp; Methodology", s["h1"]))
    score_style = ParagraphStyle("score_inline", parent=s["score_big"],
                                  textColor=_score_color(record.security_score))
    story.append(Paragraph(f"{record.security_score}/100", score_style))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph(f"Risk band: <b>{sanitize_for_html(record.risk_level)}</b>", s["body"]))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Methodology", s["h2"]))
    methodology = methodology_text()
    for line in methodology.splitlines():
        story.append(Paragraph(sanitize_for_html(line) or "&nbsp;", s["mono"]))
    story.append(PageBreak())

    # ----- Scanner Status -----
    story.append(Paragraph("3. Scanner Status", s["h1"]))
    story.append(Paragraph(
        "Each engine reports one of: ok (with finding count), disabled, or error. "
        "DARKSCAN never reports a successful check when the engine did not run.",
        s["body"],
    ))
    story.append(Spacer(1, 4 * mm))
    scanner_rows = [[Paragraph("Scanner", s["cell_h"]), Paragraph("Status", s["cell_h"])]]
    for name, status in scanner_statuses.items():
        scanner_rows.append([Paragraph(sanitize_for_html(name), s["cell"]),
                             Paragraph(sanitize_for_html(status), s["cell"])])
    if len(scanner_rows) == 1:
        scanner_rows.append([Paragraph("(none)", s["muted"]), Paragraph("", s["muted"])])
    story.append(_styled_table(scanner_rows, col_widths=[60 * mm, 110 * mm]))
    story.append(PageBreak())

    # ----- OWASP -----
    story.append(Paragraph("4. OWASP Top 10 Mapping", s["h1"]))
    owasp = owasp_summary(findings)
    if owasp:
        rows = [[Paragraph("Category", s["cell_h"]), Paragraph("Findings", s["cell_h"]),
                 Paragraph("Files", s["cell_h"]), Paragraph("Severity", s["cell_h"]),
                 Paragraph("Remediation", s["cell_h"])]]
        for e in owasp:
            rows.append([
                Paragraph(sanitize_for_html(str(e["owasp"])), s["cell"]),
                Paragraph(str(e["count"]), s["cell"]),
                Paragraph(str(e["files"]), s["cell"]),
                Paragraph(sanitize_for_html(str(e["severity"])), s["cell"]),
                Paragraph(sanitize_for_html(str(e["remediation"])[:120]), s["cell"]),
            ])
        story.append(_styled_table(rows, col_widths=[55*mm, 18*mm, 14*mm, 22*mm, 61*mm]))
    else:
        story.append(Paragraph("No OWASP-mapped findings.", s["muted"]))
    story.append(PageBreak())

    # ----- CWE -----
    story.append(Paragraph("5. CWE Mapping", s["h1"]))
    cwe = cwe_summary(findings)
    if cwe:
        rows = [[Paragraph("CWE", s["cell_h"]), Paragraph("Description", s["cell_h"]),
                 Paragraph("Count", s["cell_h"]), Paragraph("Files", s["cell_h"])]]
        for e in cwe:
            rows.append([
                Paragraph(sanitize_for_html(str(e["cwe"])), s["cell"]),
                Paragraph(sanitize_for_html(str(e["description"])[:120]), s["cell"]),
                Paragraph(str(e["count"]), s["cell"]),
                Paragraph(str(e["files"]), s["cell"]),
            ])
        story.append(_styled_table(rows, col_widths=[24*mm, 110*mm, 16*mm, 20*mm]))
    else:
        story.append(Paragraph("No CWE-mapped findings.", s["muted"]))
    story.append(PageBreak())

    # ----- Detailed findings -----
    story.append(Paragraph("6. Detailed Findings", s["h1"]))
    story.append(Paragraph(
        f"{len(findings)} findings are listed below, sorted by severity (highest first).",
        s["body"],
    ))
    story.append(Spacer(1, 4 * mm))

    sorted_findings = sorted(findings, key=lambda f: -f.severity.rank)
    for f in sorted_findings:
        sev_color_hex = _hex(C_SEV.get(f.severity.value, C_MUTED))
        cyan_hex = _hex(C_CYAN)
        sev_str = f.severity.value.upper()
        loc = f"{sanitize_for_html(f.file_path)}:{f.line_number}"
        title = sanitize_for_html(f.title)
        rule = sanitize_for_html(f.rule_id) if f.rule_id else ""
        desc = sanitize_for_html(f.description or "")
        snippet = sanitize_for_html(f.code_snippet or "")
        remediation = sanitize_for_html(f.remediation or "")
        refs = ", ".join(sanitize_for_html(r) for r in (f.references or [])[:3])
        prio = assess(f)

        head_text = f"<font color='#{sev_color_hex}'>[{sev_str}]</font> {title}"
        if rule:
            head_text += f" &nbsp;<font size='8' color='#{cyan_hex}'>{rule}</font>"
        block = [
            Paragraph(head_text, s["h2"]),
            Paragraph(f"<font face='Courier' color='#{cyan_hex}'>{loc}</font> &nbsp; scanner: {sanitize_for_html(f.scanner)} &nbsp; confidence: {f.confidence.value} &nbsp; priority: {prio.level}", s["muted"]),
            Paragraph(desc, s["body"]),
        ]
        if snippet:
            block.append(Paragraph(f"<pre>{snippet}</pre>", s["mono"]))
        if f.cwe or f.owasp or f.cve:
            tags = []
            if f.cwe:
                tags.append(f"CWE: {sanitize_for_html(f.cwe)}")
            if f.owasp:
                tags.append(sanitize_for_html(f.owasp))
            if f.cve:
                tags.append(f"CVE: {sanitize_for_html(f.cve)}")
            block.append(Paragraph(" · ".join(tags), s["muted"]))
        if remediation:
            block.append(Paragraph(f"<b>Remediation:</b> {remediation}", s["body"]))
        if prio.reasons:
            block.append(Paragraph("<b>Priority reasons:</b> " + sanitize_for_html(" · ".join(prio.reasons)), s["muted"]))
        if prio.missing_intelligence:
            block.append(Paragraph("<b>Missing intelligence:</b> " + sanitize_for_html(" · ".join(prio.missing_intelligence)), s["muted"]))
        if refs:
            block.append(Paragraph(f"<b>References:</b> {refs}", s["muted"]))
        block.append(HRFlowable(width="100%", thickness=0.4, color=C_PANEL2, spaceBefore=4, spaceAfter=6))
        story.append(KeepTogether(block))

    story.append(PageBreak())

    # ----- Remediation -----
    story.append(Paragraph("7. Remediation Recommendations", s["h1"]))
    recs = []
    if record.findings_critical or record.findings_high:
        recs.append("Treat critical and high-severity findings as P1 work items. Fix them before the next release.")
    if any(f.category == "secret" for f in findings):
        recs.append("Rotate any exposed secrets immediately. Remove them from source and use a secrets manager.")
    if any(f.category == "dependency" for f in findings):
        recs.append("Update vulnerable dependencies to the recommended fixed versions and re-run a scan to confirm.")
    if any(f.cwe == "CWE-89" for f in findings):
        recs.append("Move all SQL queries to parameterized prepared statements.")
    if any(f.cwe == "CWE-79" for f in findings):
        recs.append("Sanitize all user-provided HTML before insertion into the DOM. Prefer textContent over innerHTML.")
    if not recs:
        recs.append("No high-priority remediation backlog was detected. Continue running periodic scans.")
    for r in recs:
        story.append(Paragraph(f"• {sanitize_for_html(r)}", s["body"]))
    story.append(PageBreak())

    # ----- Limitations -----
    story.append(Paragraph("8. Scan Limitations &amp; Disclaimer", s["h1"]))
    limitations = [
        "Static analysis cannot detect runtime-only vulnerabilities that depend on data flow or environment state.",
        "External scanners were invoked only when installed and enabled by the chosen scan profile.",
        "Dependency checks use a curated local advisory database unless OSV online lookup was explicitly enabled.",
        "DARKSCAN never executes scanned source code; findings are based on static patterns and metadata.",
        "CVE identifiers are only included when a real advisory applies. They are never invented.",
        "The security score is a heuristic risk indicator. It is NOT a guarantee that the application is secure.",
    ]
    for lim in limitations:
        story.append(Paragraph(f"• {sanitize_for_html(lim)}", s["body"]))

    story.append(Spacer(1, 8 * mm))
    story.append(Paragraph(
        f"Report generated by {APP_NAME} v{__version__} at {datetime.now(timezone.utc).isoformat()}",
        s["muted"],
    ))

    doc.build(story)
    return path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _styled_table(rows, col_widths):
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), C_PANEL2),
        ("TEXTCOLOR", (0, 0), (-1, 0), C_GREEN),
        ("BACKGROUND", (0, 1), (-1, -1), C_PANEL),
        ("GRID", (0, 0), (-1, -1), 0.4, C_PANEL2),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


def _score_color(score: int):
    if score >= 80:
        return C_GREEN
    if score >= 60:
        return colors.HexColor("#ffcc00")
    if score >= 40:
        return colors.HexColor("#ff8800")
    return colors.HexColor("#ff0044")


def _hex(color) -> str:
    """Return the 6-digit hex RGB of a reportlab color (no leading #)."""
    val = color.hexval()  # '0xRRGGBB' or '0xRRGGBBAA'
    # Take chars after '0x' up to 6 hex digits.
    return val[2:8]
