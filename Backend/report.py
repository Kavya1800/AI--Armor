from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from datetime import datetime
import tempfile

def generate_pdf(filename: str, vulns: list) -> str:
    path = tempfile.mktemp(suffix=".pdf")
    doc = SimpleDocTemplate(path, pagesize=A4)
    styles = getSampleStyleSheet()
    story = [Paragraph("ShieldScan Security Report", styles["Title"]),
             Paragraph(f"File: {filename} | {datetime.utcnow().strftime('%Y-%m-%d %H:%M')}", styles["Normal"]),
             Spacer(1, 20)]

    if not vulns:
        story.append(Paragraph("No vulnerabilities found.", styles["Heading2"]))
    else:
        for v in vulns:
            data = [["Severity", v.get("severity")], ["Type", v.get("type")], ["Line", str(v.get("line"))],
                    ["Why", v.get("why")], ["Fix", v.get("fix")]]
            t = Table(data, colWidths=[80, 400])
            t.setStyle(TableStyle([("GRID", (0,0), (-1,-1), 0.5, colors.grey)]))
            story.append(t)
            story.append(Spacer(1, 12))

    doc.build(story)
    return path