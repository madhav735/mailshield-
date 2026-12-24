"""PDF security report."""
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def generate_security_report(scan, findings):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"MailShield Report #{scan['id']}")
    st = getSampleStyleSheet()
    p = lambda t, s="BodyText": Paragraph(escape(str(t)), st[s])
    details = scan.get("details") or {}
    level = details.get("level", "-")
    colour = {"High": colors.HexColor("#dc2626"), "Medium": colors.HexColor("#d97706"),
              "Low": colors.HexColor("#16a34a")}.get(level, colors.grey)

    story = [p("MailShield Security Report", "Title"),
             p(f"Scan #{scan['id']} | {scan.get('scanned_at', '')}"), Spacer(1, 6)]

    summary = [["Sender", scan.get("sender") or "-"],
               ["Subject", scan.get("subject") or "-"],
               ["Verdict", scan.get("result")],
               ["Risk score", f"{scan.get('risk_score')} / 100 ({level} risk)"]]
    t = Table(summary, colWidths=[35 * mm, 135 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                           ("BACKGROUND", (0, 0), (0, -1), colors.whitesmoke),
                           ("TEXTCOLOR", (1, 3), (1, 3), colour),
                           ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [t, Spacer(1, 10), p("Score breakdown", "Heading2")]

    rows = [["Check", "Score", "Effective weight"]]
    for b in details.get("breakdown", []):
        rows.append([b["label"], b["score"] if b["available"] else "no data",
                     f"{b['weight']}%" if b["available"] else "-"])
    bt = Table(rows, colWidths=[70 * mm, 45 * mm, 55 * mm])
    bt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0"))]))
    story += [bt, Spacer(1, 10)]

    if details.get("patterns"):
        story.append(p("Correlated threat patterns", "Heading2"))
        story += [p("- " + x) for x in details["patterns"]]
    story.append(p("Findings", "Heading2"))
    story += [p("- " + f) for f in (findings or ["No findings"])]
    story += [Spacer(1, 10),
              p("Note: This is an automated heuristic analysis; real SPF/DKIM is not verified via DNS. "
                "Risk weights are not validated.", "Italic")]
    doc.build(story)
    return buf.getvalue()
