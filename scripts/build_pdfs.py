from pathlib import Path
from xml.sax.saxutils import escape
import re

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Flowable
)

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "submissions"
OUT.mkdir(exist_ok=True)


class ArchitectureDiagram(Flowable):
    def __init__(self):
        super().__init__()
        self.width = 500
        self.height = 105

    def draw(self):
        c = self.canv
        labels = [
            ("AI Agents", 5),
            ("Identity", 105),
            ("Policy Engine", 205),
            ("Decision", 305),
            ("Enterprise Tools", 405),
        ]
        for label, x in labels:
            c.setStrokeColor(colors.HexColor("#294766"))
            c.setFillColor(colors.HexColor("#EAF1F8"))
            c.roundRect(x, 48, 85, 32, 5, stroke=1, fill=1)
            c.setFillColor(colors.HexColor("#142D46"))
            c.setFont("Helvetica-Bold", 11)
            c.drawCentredString(x + 42.5, 60, label)
        c.setStrokeColor(colors.HexColor("#294766"))
        for x in (90, 190, 290, 390):
            c.line(x, 64, x + 14, 64)
            c.line(x + 10, 67, x + 14, 64)
            c.line(x + 10, 61, x + 14, 64)
        c.setFillColor(colors.HexColor("#333333"))
        c.setFont("Helvetica", 11)
        c.drawCentredString(250, 25, "Output inspection: prompt injection + DLP")
        c.drawCentredString(250, 10, "HMAC audit trail  |  Human approval for sensitive actions")


class CountCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pages = []

    def showPage(self):
        self.pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        count = len(self.pages)
        for state in self.pages:
            self.__dict__.update(state)
            self.setFont("Helvetica", 11)
            self.setFillColor(colors.grey)
            self.drawString(18 * mm, 11 * mm, "SentinelX | Technical Submission")
            self.drawRightString(192 * mm, 11 * mm, f"Page {self._pageNumber} of {count}")
            canvas.Canvas.showPage(self)
        canvas.Canvas.save(self)


styles = getSampleStyleSheet()
styles.add(ParagraphStyle(
    name="DocTitle", parent=styles["Title"], fontName="Helvetica-Bold",
    fontSize=19, leading=23, alignment=TA_CENTER, spaceAfter=8
))
styles.add(ParagraphStyle(
    name="Subtitle", parent=styles["Normal"], fontSize=11,
    leading=15, alignment=TA_CENTER, textColor=colors.HexColor("#40566D"),
    spaceAfter=12
))
styles.add(ParagraphStyle(
    name="H1x", parent=styles["Heading1"], fontSize=15,
    leading=19, spaceBefore=10, spaceAfter=6, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="H2x", parent=styles["Heading2"], fontSize=12,
    leading=15, spaceBefore=8, spaceAfter=4, keepWithNext=True
))
styles.add(ParagraphStyle(
    name="BodyX", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=11, leading=14.5, spaceAfter=5
))
styles.add(ParagraphStyle(
    name="BulletX", parent=styles["BodyText"], fontName="Helvetica",
    fontSize=11, leading=14.5, leftIndent=14, firstLineIndent=-8,
    spaceAfter=3
))
styles.add(ParagraphStyle(
    name="TableX", parent=styles["BodyText"], fontSize=11,
    leading=13.5, spaceAfter=1
))


def inline(text):
    text = escape(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`(.+?)`", r'<font name="Courier">\1</font>', text)
    text = re.sub(r"\*(.+?)\*", r"<i>\1</i>", text)
    return text


def make_table(rows):
    data = []
    for row in rows:
        cells = [x.strip() for x in row.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{3,}:?", x.replace(" ", "")) for x in cells):
            continue
        data.append([Paragraph(inline(x), styles["TableX"]) for x in cells])
    if not data:
        return []
    widths = [None] * len(data[0])
    table = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E5EDF5")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#173653")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#B8C5D1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    return [Spacer(1, 4), table, Spacer(1, 7)]


def convert(source, destination, include_diagram=False):
    lines = source.read_text().splitlines()
    story = []
    i = 0
    first_heading = True

    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            continue

        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(lines[i].strip())
                i += 1
            story.extend(make_table(rows))
            continue

        if line.startswith("# "):
            story.append(Paragraph(inline(line[2:]), styles["DocTitle"] if first_heading else styles["H1x"]))
            first_heading = False
            i += 1
            continue

        if line.startswith("## "):
            heading = line[3:]
            if heading.startswith("Technical Proposal") or heading.startswith("Techfest"):
                story.append(Paragraph(inline(heading), styles["Subtitle"]))
            else:
                story.append(Paragraph(inline(heading), styles["H1x"]))
            i += 1
            continue

        if line.startswith("### "):
            story.append(Paragraph(inline(line[4:]), styles["H2x"]))
            i += 1
            continue

        if line.startswith("```"):
            i += 1
            code = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(escape(lines[i]))
                i += 1
            story.append(Paragraph("<br/>".join(code), styles["TableX"]))
            i += 1
            continue

        if line.startswith("- ") or re.match(r"^\d+\.\s", line):
            text = re.sub(r"^(?:- |\d+\.\s)", "", line)
            story.append(Paragraph("• " + inline(text), styles["BulletX"]))
            i += 1
            continue

        if include_diagram and "architecture diagram is provided" in line.lower():
            story.append(Paragraph(inline(line), styles["BodyX"]))
            story.append(ArchitectureDiagram())
            i += 1
            continue

        if line == "---":
            story.append(Spacer(1, 8))
            i += 1
            continue

        story.append(Paragraph(inline(line), styles["BodyX"]))
        i += 1

    doc = SimpleDocTemplate(
        str(destination), pagesize=A4,
        rightMargin=18 * mm, leftMargin=18 * mm,
        topMargin=17 * mm, bottomMargin=19 * mm,
        title=source.stem.replace("-", " ").title(),
        author="SentinelX"
    )
    doc.build(story, canvasmaker=CountCanvas)


items = [
    ("docs/proposal.md", "submissions/SentinelX-Technical-Proposal.pdf", True),
    ("docs/evaluation-report.md", "submissions/SentinelX-Evaluation-Report.pdf", False),
]

for src, dst, diagram in items:
    convert(ROOT / src, ROOT / dst, diagram)
    print(f"Created: {dst}")
