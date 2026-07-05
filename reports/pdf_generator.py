"""
PDF Report Generator — produces CISO-ready audit evidence package
"""
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
import io
from datetime import datetime

AWS_ORANGE = colors.HexColor("#FF9900")
DARK = colors.HexColor("#0F1923")
PANEL = colors.HexColor("#151E27")
MUTED = colors.HexColor("#6E7A87")
CRITICAL = colors.HexColor("#FF4C4C")
HIGH = colors.HexColor("#FF8C00")
MEDIUM = colors.HexColor("#FFD700")
LOW = colors.HexColor("#00C896")
PASS_C = colors.HexColor("#00C896")
WHITE = colors.white
LIGHT_GRAY = colors.HexColor("#F4F6F8")
BORDER = colors.HexColor("#1E2D3D")

SEV_COLORS = {"CRITICAL": CRITICAL, "HIGH": HIGH, "MEDIUM": MEDIUM, "LOW": LOW, "PASS": PASS_C}

def generate_pdf_report(results, run_time):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.75*inch,
        leftMargin=0.75*inch,
        topMargin=0.75*inch,
        bottomMargin=0.75*inch
    )

    styles = getSampleStyleSheet()
    story = []

    # Title block
    title_style = ParagraphStyle("Title", fontName="Helvetica-Bold", fontSize=18, textColor=DARK, spaceAfter=4)
    subtitle_style = ParagraphStyle("Sub", fontName="Helvetica", fontSize=10, textColor=MUTED, spaceAfter=2)
    body_style = ParagraphStyle("Body", fontName="Helvetica", fontSize=9, textColor=DARK, spaceAfter=4, leading=14)
    label_style = ParagraphStyle("Label", fontName="Helvetica-Bold", fontSize=7, textColor=MUTED, spaceAfter=2)
    section_style = ParagraphStyle("Section", fontName="Helvetica-Bold", fontSize=11, textColor=DARK, spaceBefore=16, spaceAfter=8)
    finding_title_style = ParagraphStyle("FindTitle", fontName="Helvetica-Bold", fontSize=9, textColor=DARK, spaceAfter=2)
    finding_body_style = ParagraphStyle("FindBody", fontName="Helvetica", fontSize=8.5, textColor=colors.HexColor("#333333"), spaceAfter=3, leading=13)
    remed_style = ParagraphStyle("Remed", fontName="Helvetica-Oblique", fontSize=8.5, textColor=colors.HexColor("#CC7700"), spaceAfter=6, leading=13)

    # Header
    story.append(Paragraph("AWS Security Control Assurance Framework", title_style))
    story.append(Paragraph("Security Audit Evidence Package", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=AWS_ORANGE, spaceAfter=12))

    # Meta table
    score = results["score"]
    meta_data = [
        ["Report Generated", run_time, "AWS Account", results.get("account", "N/A")],
        ["Framework", results.get("framework", "NIST CSF + SOC 2 + CIS"), "Region", results.get("region", "us-east-1")],
        ["Services Audited", ", ".join(results.get("services", [])), "Security Score", f"{score['grade']} ({score['pct']}%)"],
        ["Total Findings", str(score["total"]), "Controls Passing", str(score["passed"])],
    ]
    meta_table = Table(meta_data, colWidths=[1.4*inch, 2.8*inch, 1.4*inch, 1.4*inch])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (0,-1), LIGHT_GRAY),
        ("BACKGROUND", (2,0), (2,-1), LIGHT_GRAY),
        ("FONTNAME", (0,0), (-1,-1), "Helvetica"),
        ("FONTNAME", (0,0), (0,-1), "Helvetica-Bold"),
        ("FONTNAME", (2,0), (2,-1), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 8.5),
        ("TEXTCOLOR", (0,0), (-1,-1), DARK),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#DDDDDD")),
        ("PADDING", (0,0), (-1,-1), 6),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 16))

    # Executive Summary
    story.append(Paragraph("Executive Summary", section_style))

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "PASS": 0}
    for f in results["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    summary_data = [
        ["Severity", "Count", "Risk Level", "Immediate Action Required"],
        ["CRITICAL", str(counts["CRITICAL"]), "Extreme", "Yes — resolve within 24 hours"],
        ["HIGH", str(counts["HIGH"]), "Significant", "Yes — resolve within 7 days"],
        ["MEDIUM", str(counts["MEDIUM"]), "Moderate", "Within 30 days"],
        ["LOW", str(counts["LOW"]), "Minor", "Within 90 days"],
        ["PASS", str(counts["PASS"]), "—", "Control operating effectively"],
    ]
    sev_colors_map = {
        "CRITICAL": CRITICAL, "HIGH": HIGH, "MEDIUM": MEDIUM, "LOW": LOW, "PASS": PASS_C
    }
    sum_table = Table(summary_data, colWidths=[1.2*inch, 0.7*inch, 1.3*inch, 3.8*inch])
    sum_table_style = [
        ("BACKGROUND", (0,0), (-1,0), DARK),
        ("TEXTCOLOR", (0,0), (-1,0), WHITE),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"),
        ("FONTSIZE", (0,0), (-1,-1), 8.5),
        ("GRID", (0,0), (-1,-1), 0.5, colors.HexColor("#DDDDDD")),
        ("PADDING", (0,0), (-1,-1), 6),
        ("ROWBACKGROUNDS", (0,1), (-1,-1), [WHITE, LIGHT_GRAY]),
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
    ]
    for i, sev in enumerate(["CRITICAL","HIGH","MEDIUM","LOW","PASS"], 1):
        sum_table_style.append(("TEXTCOLOR", (0,i), (0,i), sev_colors_map[sev]))
        sum_table_style.append(("FONTNAME", (0,i), (0,i), "Helvetica-Bold"))
    sum_table.setStyle(TableStyle(sum_table_style))
    story.append(sum_table)
    story.append(Spacer(1, 16))

    # Findings detail
    story.append(Paragraph("Detailed Findings", section_style))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#DDDDDD"), spaceAfter=8))

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "PASS": 4}
    sorted_findings = sorted(results["findings"], key=lambda x: sev_order.get(x["severity"], 5))

    for f in sorted_findings:
        sev = f["severity"]
        sc = sev_colors_map.get(sev, DARK)

        # Finding header row
        header_data = [[
            Paragraph(f'<font color="#{sc.hexval()[2:]}"><b>{f["id"]}</b></font> &nbsp; {f["title"]}', finding_title_style),
            Paragraph(f'<font color="#{sc.hexval()[2:]}"><b>{sev}</b></font>', ParagraphStyle("SevRight", fontName="Helvetica-Bold", fontSize=8.5, alignment=TA_RIGHT))
        ]]
        header_table = Table(header_data, colWidths=[5.5*inch, 1.5*inch])
        header_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,-1), LIGHT_GRAY),
            ("LINEBELOW", (0,0), (-1,-1), 2, sc),
            ("PADDING", (0,0), (-1,-1), 8),
            ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ]))
        story.append(header_table)

        # Resource
        story.append(Paragraph(f"<b>Resource:</b> {f.get('resource','—')}", ParagraphStyle("Resource", fontName="Helvetica", fontSize=8, textColor=MUTED, spaceAfter=4, leftIndent=4)))

        # Framework tags
        if f.get("frameworks"):
            story.append(Paragraph(f"<b>Controls:</b> {' · '.join(f['frameworks'])}", ParagraphStyle("Tags", fontName="Helvetica", fontSize=8, textColor=colors.HexColor("#0066CC"), spaceAfter=4, leftIndent=4)))

        # Description
        story.append(Paragraph(f["description"], ParagraphStyle("FindBody2", fontName="Helvetica", fontSize=8.5, textColor=DARK, spaceAfter=4, leftIndent=4, leading=13)))

        # Remediation
        story.append(Paragraph(f"<b>Remediation:</b> {f['remediation']}", ParagraphStyle("Remed2", fontName="Helvetica-Oblique", fontSize=8.5, textColor=colors.HexColor("#CC7700"), spaceAfter=12, leftIndent=4, leading=13)))

    # Footer
    story.append(HRFlowable(width="100%", thickness=1, color=AWS_ORANGE, spaceBefore=12, spaceAfter=8))
    story.append(Paragraph(
        f"CONFIDENTIAL — AWS Security Control Assurance Framework | Generated: {run_time} | This report contains security-sensitive findings. Distribute only to authorized personnel.",
        ParagraphStyle("Footer", fontName="Helvetica", fontSize=7, textColor=MUTED, alignment=TA_CENTER)
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer.read()
