"""
ZeroRespond — rendering for the three report artifacts.

  - PDF incident report      → /api/v1/reports/<id>/pdf
  - DPDP Board notice        → /api/v1/reports/<id>/board-notice
  - Individual notice        → /api/v1/reports/<id>/individual-notice

The PDF is built with reportlab from the same payload the JSON report
uses. The two notices are plaintext, rendered here so they're stable
across regenerations.
"""
import io
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)


def _esc(s) -> str:
    return (str(s or "")
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;"))


def _pdf_styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle(name="ZrTitle", parent=s["Title"],
                         fontSize=20, leading=24, textColor=colors.HexColor("#111827"),
                         spaceAfter=4))
    s.add(ParagraphStyle(name="ZrH1", parent=s["Heading1"],
                         fontSize=13, leading=17, textColor=colors.HexColor("#c81e2b"),
                         spaceBefore=14, spaceAfter=6))
    s.add(ParagraphStyle(name="ZrBody", parent=s["BodyText"],
                         fontSize=9.5, leading=13, textColor=colors.HexColor("#111827")))
    s.add(ParagraphStyle(name="ZrMono", parent=s["BodyText"],
                         fontName="Courier", fontSize=8, leading=11,
                         textColor=colors.HexColor("#374151")))
    return s


def build_pdf_report(payload: dict) -> bytes:
    """Render the payload into a PDF. Returns bytes."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=18*mm, rightMargin=18*mm,
        topMargin=18*mm, bottomMargin=18*mm,
        title=f"Incident report {payload['case']['caseRef']}",
        author="ZeroRespond",
    )
    styles = _pdf_styles()
    story  = []

    case = payload["case"]
    org  = payload["organisation"]
    meta = payload.get("generatedAt") or datetime.utcnow().isoformat()

    story.append(Paragraph("INCIDENT REPORT", styles["ZrTitle"]))
    story.append(Paragraph(
        f"{_esc(org['name'])}, {_esc(org['city'])}", styles["ZrBody"]))
    story.append(Paragraph(
        "<i>Regulatory reporting record — ZeroRespond v1.0</i>", styles["ZrBody"]))
    story.append(Spacer(1, 8*mm))

    # Report info
    story.append(Paragraph("Report Information", styles["ZrH1"]))
    info_rows = [
        ["Report ID",       case["caseRef"]],
        ["Incident ID",     case["caseRef"]],
        ["Organisation",    org["name"]],
        ["Data Officer",    org.get("dpoName") or "—"],
        ["Report Generated", meta],
        ["Platform",        "ZeroRespond v1.0 — Team Zero, KCT"],
    ]
    t = Table([[Paragraph(_esc(a), styles["ZrBody"]),
                Paragraph(_esc(b), styles["ZrBody"])] for a, b in info_rows],
              colWidths=[50*mm, 120*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f3f4f6")),
        ("GRID",       (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
        ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",(0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)

    # Breach details
    story.append(Paragraph("Breach Details", styles["ZrH1"]))
    detail_rows = [
        ["Type of Incident",  case["threatType"]],
        ["System Affected",   case.get("agent") or "—"],
        ["Source IP",         case.get("sourceIp") or "—"],
        ["Target Account",    case.get("targetUser") or "—"],
        ["Data Categories",   case.get("dataCategories") or "—"],
        ["People Affected",   str(case.get("personsAffected") or 0)],
        ["Severity",          (case.get("severity") or "medium").upper()],
        ["Discovered",        case.get("openedAtIst") or "—"],
    ]
    t = Table([[Paragraph(_esc(a), styles["ZrBody"]),
                Paragraph(_esc(b), styles["ZrBody"])] for a, b in detail_rows],
              colWidths=[50*mm, 120*mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#fef2f2")),
        ("GRID",       (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
        ("VALIGN",     (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING",(0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)

    # Response actions
    story.append(Paragraph("Response Actions Taken", styles["ZrH1"]))
    actions = [
        e for e in payload.get("events", [])
        if e.get("kind") in ("step_done", "step_run")
    ]
    if actions:
        for e in actions:
            ts = (e.get("createdAtIst") or "").split(", ")[-1]
            story.append(Paragraph(
                f"<b>{_esc(ts)}</b> — {_esc(e.get('message'))}",
                styles["ZrBody"]))
    else:
        story.append(Paragraph("(no response actions recorded)", styles["ZrBody"]))

        # Evidence
    story.append(Paragraph("Evidence Attached", styles["ZrH1"]))
    evidence = payload.get("evidence", [])
    if evidence:
        for e in evidence:
            size = ""
            if e.get("fileSize"):
                size = f" · {e['fileSize']} bytes"
            note = e.get("notes") or ""
            story.append(Paragraph(
                f"<b>{_esc(e.get('filename'))}</b> — {_esc(e.get('kind'))}{size}",
                styles["ZrBody"]))

            # Inline the thumbnail for images that fit within the cap
            thumb_b64 = e.get("thumbnailB64")
            if thumb_b64:
                try:
                    import base64, io as _io
                    from reportlab.platypus import Image
                    img_bytes = base64.b64decode(thumb_b64)
                    img = Image(_io.BytesIO(img_bytes))
                    # Scale to fit the page: max 160mm wide, 100mm tall,
                    # preserving aspect ratio.
                    max_w, max_h = 160*mm, 100*mm
                    iw, ih = img.imageWidth, img.imageHeight
                    scale = min(max_w / iw, max_h / ih, 1.0)
                    img.drawWidth  = iw * scale
                    img.drawHeight = ih * scale
                    img.hAlign = "LEFT"
                    story.append(Spacer(1, 2*mm))
                    story.append(img)
                    story.append(Spacer(1, 2*mm))
                except Exception as e2:
                    story.append(Paragraph(
                        f"<i>(could not embed image: {_esc(str(e2))})</i>",
                        styles["ZrMono"]))

            if note:
                story.append(Paragraph(_esc(note[:600]), styles["ZrMono"]))
            story.append(Spacer(1, 3*mm))
    else:
        story.append(Paragraph("(no evidence attached)", styles["ZrBody"]))


# ── Named notices ────────────────────────────────────────────────────────
def build_board_notice(payload: dict) -> str:
    """DPDP Board notice — 72-hour reporting, per Section 8(6)."""
    case = payload["case"]
    org  = payload["organisation"]
    when = case.get("openedAtIst") or "—"
    lines = [
        "NOTICE TO THE DATA PROTECTION BOARD OF INDIA",
        "Digital Personal Data Protection Act 2023, Section 8(6)",
        "─────────────────────────────────────────────────────────",
        "",
        f"Organisation:            {org['name']}",
        f"Registered address:      {org['city']}, {org['state']}",
        f"Data Protection Officer: {org.get('dpoName') or '—'}",
        f"DPO contact:             {org.get('dpoEmail') or '—'}",
        "",
        f"Case reference:          {case['caseRef']}",
        f"Incident type:           {case['threatType']}",
        f"Affected system:         {case.get('agent') or '—'}",
        f"Severity:                {(case.get('severity') or 'medium').upper()}",
        f"Date of discovery:       {when}",
        "",
        f"Categories of personal data affected:",
        f"  {case.get('dataCategories') or 'Not yet classified'}",
        "",
        f"Approximate number of Data Principals affected:",
        f"  {case.get('personsAffected') or 0}",
        "",
        "Summary of the incident:",
        f"  {case.get('description') or '(see attached incident report)'}",
        "",
        "Immediate containment and remediation measures taken:",
    ]
    actions = [e for e in payload.get("events", []) if e.get("kind") == "step_done"]
    if actions:
        for i, e in enumerate(actions, 1):
            lines.append(f"  {i}. {e.get('message')}")
    else:
        lines.append("  (see attached incident report)")
    lines += [
        "",
        "A formal incident report with the full timeline, evidence, and",
        "technical details is attached to this notice.",
        "",
        "Submitted by:",
        f"  {org.get('dpoName') or 'Data Protection Officer'}",
        f"  {org.get('dpoEmail') or ''}",
        f"  {org['name']}, {org['city']}",
        "",
        f"Generated: {datetime.utcnow().isoformat()}Z",
    ]
    return "\n".join(lines)


def build_individual_notice(payload: dict) -> str:
    """Plain-language individual data breach notice."""
    case = payload["case"]
    org  = payload["organisation"]
    when = case.get("openedAtIst") or "—"
    cats = case.get("dataCategories") or "personal information"
    lines = [
        f"Notice to affected individuals — {org['name']}",
        "─────────────────────────────────────────────────────────",
        "",
        "Dear Data Principal,",
        "",
        f"We are writing to inform you of a personal data breach that may",
        f"affect you. Your privacy is important to us, and we are taking",
        f"this incident seriously.",
        "",
        "What happened:",
        f"  On {when}, our monitoring systems detected a {case['threatType'].lower()}",
        f"  incident affecting the system known as '{case.get('agent') or 'unknown'}'.",
        "",
        "What information was involved:",
        f"  {cats}",
        "",
        "What we have done:",
        "  - Immediately initiated our incident response procedure.",
        "  - Contained the affected system and blocked the attacker.",
        "  - Reported the incident to the relevant authorities under the",
        "    Digital Personal Data Protection Act 2023.",
    ]
    actions = [e for e in payload.get("events", []) if e.get("kind") == "step_done"]
    if actions:
        for i, e in enumerate(actions, 1):
            lines.append(f"  - {e.get('message')}")
    lines += [
        "",
        "What you can do:",
        "  - Change your password for any account associated with the",
        "    affected system if you have not done so recently.",
        "  - Be alert for phishing emails, SMS, or phone calls.",
        "  - If you notice suspicious activity, contact us immediately.",
        "",
        "Contact for this incident:",
        f"  {org.get('dpoName') or 'Data Protection Officer'}",
        f"  {org.get('dpoEmail') or ''}",
        f"  {org['name']}, {org['city']}",
        "",
        f"Incident reference: {case['caseRef']}",
        "",
        "We sincerely apologise for any concern this may cause.",
        "",
        f"{org.get('dpoName') or 'Data Protection Officer'}",
        f"{org['name']}",
    ]
    return "\n".join(lines)