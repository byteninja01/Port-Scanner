"""
pdf_exporter.py — Generates a professional PDF report from a Q-Guardian scan.
Uses reportlab (pip install reportlab).
"""
import io
from datetime import datetime

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_RIGHT
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, KeepTogether
)
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics import renderPDF

# ── Colour palette (matches the dark UI) ──────────────────────────────────────
C_BG        = colors.HexColor('#0d1117')
C_PANEL     = colors.HexColor('#161b22')
C_ACCENT    = colors.HexColor('#c8ff00')
C_BLUE      = colors.HexColor('#00c8ff')
C_CRITICAL  = colors.HexColor('#ff2d55')
C_HIGH      = colors.HexColor('#ff6b35')
C_MEDIUM    = colors.HexColor('#ffd60a')
C_LOW       = colors.HexColor('#30d158')
C_TEXT      = colors.HexColor('#e6edf3')
C_SUBTEXT   = colors.HexColor('#8b949e')
C_BORDER    = colors.HexColor('#30363d')
C_WHITE     = colors.white

PAGE_W, PAGE_H = A4

RISK_COLOUR = {
    'CRITICAL': C_CRITICAL,
    'HIGH':     C_HIGH,
    'MEDIUM':   C_MEDIUM,
    'LOW':      C_LOW,
}

PORT_RISK_COLOUR = {
    'Critical': C_CRITICAL,
    'High':     C_HIGH,
    'Medium':   C_MEDIUM,
    'Low':      C_LOW,
    'Unknown':  C_SUBTEXT,
}


# ── Style helpers ─────────────────────────────────────────────────────────────
def _styles():
    base = getSampleStyleSheet()
    s = {}
    s['title'] = ParagraphStyle('title', fontSize=22, leading=28,
                                 textColor=C_ACCENT, fontName='Helvetica-Bold',
                                 alignment=TA_LEFT)
    s['subtitle'] = ParagraphStyle('subtitle', fontSize=10, leading=14,
                                    textColor=C_SUBTEXT, fontName='Helvetica',
                                    alignment=TA_LEFT)
    s['section'] = ParagraphStyle('section', fontSize=13, leading=17,
                                   textColor=C_BLUE, fontName='Helvetica-Bold',
                                   spaceBefore=14, spaceAfter=6)
    s['body'] = ParagraphStyle('body', fontSize=9, leading=13,
                                textColor=C_TEXT, fontName='Helvetica')
    s['mono'] = ParagraphStyle('mono', fontSize=8, leading=12,
                                textColor=C_TEXT, fontName='Courier')
    s['badge'] = ParagraphStyle('badge', fontSize=8, leading=11,
                                 textColor=C_WHITE, fontName='Helvetica-Bold',
                                 alignment=TA_CENTER)
    s['small'] = ParagraphStyle('small', fontSize=7.5, leading=11,
                                 textColor=C_SUBTEXT, fontName='Helvetica')
    s['rec'] = ParagraphStyle('rec', fontSize=8.5, leading=13,
                               textColor=C_TEXT, fontName='Helvetica',
                               leftIndent=8)
    return s


def _risk_colour_for(score: int) -> colors.Color:
    if score >= 80:
        return C_CRITICAL
    if score >= 50:
        return C_HIGH
    if score >= 20:
        return C_MEDIUM
    return C_LOW


def _score_bar_drawing(score: int, width=160, height=14) -> Drawing:
    """Horizontal progress bar showing the risk score."""
    d = Drawing(width, height)
    # background track
    d.add(Rect(0, 0, width, height, rx=4, ry=4,
               fillColor=C_BORDER, strokeColor=None))
    # filled portion
    filled = max(4, int(width * score / 100))
    d.add(Rect(0, 0, filled, height, rx=4, ry=4,
               fillColor=_risk_colour_for(score), strokeColor=None))
    # score label centred on the bar
    label = str(score)
    d.add(String(width / 2, 3, label,
                 fontName='Helvetica-Bold', fontSize=7,
                 fillColor=C_WHITE, textAnchor='middle'))
    return d


def _sev_table(counts: dict, styles: dict) -> Table:
    """2-col table: severity label | count."""
    rows = []
    for sev, col in [('Critical', C_CRITICAL), ('High', C_HIGH),
                     ('Medium', C_MEDIUM), ('Low', C_LOW)]:
        cnt = counts.get(sev, 0)
        rows.append([
            Paragraph(f'<font color="#{col.hexval()[2:]}">●</font>  {sev}',
                      styles['body']),
            Paragraph(f'<b>{cnt}</b>', styles['body']),
        ])
    t = Table(rows, colWidths=[80, 30])
    t.setStyle(TableStyle([
        ('TEXTCOLOR',    (0,0), (-1,-1), C_TEXT),
        ('FONTSIZE',     (0,0), (-1,-1), 8),
        ('ROWBACKGROUNDS', (0,0), (-1,-1), [colors.transparent, colors.transparent]),
        ('TOPPADDING',   (0,0), (-1,-1), 2),
        ('BOTTOMPADDING',(0,0), (-1,-1), 2),
    ]))
    return t


def _port_table(ports: list, styles: dict) -> Table:
    """Full-width ports table."""
    header = [
        Paragraph('<b>Port</b>',    styles['badge']),
        Paragraph('<b>Service</b>', styles['badge']),
        Paragraph('<b>Version</b>', styles['badge']),
        Paragraph('<b>Risk</b>',    styles['badge']),
        Paragraph('<b>CVEs</b>',    styles['badge']),
    ]
    rows = [header]
    for p in ports:
        risk     = p.get('risk_level', 'Unknown')
        risk_col = PORT_RISK_COLOUR.get(risk, C_SUBTEXT)
        cve_names = ', '.join(v['name'] for v in p.get('vulnerabilities', []))
        version   = ' '.join(filter(None, [p.get('product',''), p.get('version','')])) or '—'
        rows.append([
            Paragraph(f'<b>{p["port"]}</b>', styles['mono']),
            Paragraph(p.get('service','').upper(), styles['body']),
            Paragraph(version[:45], styles['small']),
            Paragraph(f'<font color="#{risk_col.hexval()[2:]}"><b>{risk}</b></font>',
                      styles['badge']),
            Paragraph(cve_names[:60] or '—', styles['small']),
        ])

    col_widths = [38, 52, 82, 42, 120]
    t = Table(rows, colWidths=col_widths, repeatRows=1)
    t.setStyle(TableStyle([
        # header row
        ('BACKGROUND',   (0,0), (-1,0), C_PANEL),
        ('TEXTCOLOR',    (0,0), (-1,0), C_ACCENT),
        ('FONTNAME',     (0,0), (-1,0), 'Helvetica-Bold'),
        ('FONTSIZE',     (0,0), (-1,0), 8),
        ('ALIGN',        (0,0), (-1,-1), 'LEFT'),
        ('VALIGN',       (0,0), (-1,-1), 'MIDDLE'),
        # data rows alternating
        ('ROWBACKGROUNDS', (0,1), (-1,-1),
         [colors.HexColor('#0d1117'), colors.HexColor('#111820')]),
        ('TEXTCOLOR',    (0,1), (-1,-1), C_TEXT),
        ('FONTSIZE',     (0,1), (-1,-1), 8),
        # grid
        ('LINEBELOW',    (0,0), (-1,-2), 0.3, C_BORDER),
        ('LINEBELOW',    (0,-1),(-1,-1), 0.5, C_BORDER),
        ('TOPPADDING',   (0,0), (-1,-1), 4),
        ('BOTTOMPADDING',(0,0), (-1,-1), 4),
        ('LEFTPADDING',  (0,0), (-1,-1), 5),
        ('RIGHTPADDING', (0,0), (-1,-1), 5),
        ('ROUNDEDCORNERS', (0,0), (-1,-1), [3,3,3,3]),
    ]))
    return t


# ── Public entry point ────────────────────────────────────────────────────────
def generate_pdf(context: dict) -> bytes:
    """
    Given the same `context` dict that app.py passes to result.html,
    returns raw PDF bytes.
    """
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        topMargin=20*mm, bottomMargin=20*mm,
        leftMargin=18*mm, rightMargin=18*mm,
        title='Q-Guardian Scan Report',
        author='Q-Guardian SPSD',
    )

    styles  = _styles()
    story   = []
    ra      = context.get('risk_analysis', {})
    target  = context.get('target', 'Unknown')
    s_type  = context.get('scan_type', 'quick').upper()
    s_dur   = context.get('scan_duration', 0)
    timeline = context.get('timeline', [])
    recs    = context.get('recommendations', [])
    simulations = ra.get('attack_simulations', [])

    now_str = datetime.now().strftime('%Y-%m-%d  %H:%M:%S')
    score   = ra.get('score', 0)
    level   = ra.get('level', 'LOW')

    # ── Page background canvas callback ──────────────────────────────────────
    def _bg(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(C_BG)
        canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
        # top accent bar
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, PAGE_H - 6, PAGE_W, 6, fill=1, stroke=0)
        # bottom bar
        canvas.setFillColor(C_BORDER)
        canvas.rect(0, 0, PAGE_W, 3, fill=1, stroke=0)
        # footer text
        canvas.setFont('Helvetica', 7)
        canvas.setFillColor(C_SUBTEXT)
        canvas.drawString(18*mm, 8*mm,
                          'Q-Guardian Smart Port Scanner Dashboard  |  '
                          'Authorized use only  |  '
                          f'Generated {now_str}')
        canvas.drawRightString(PAGE_W - 18*mm, 8*mm,
                               f'Page {canvas.getPageNumber()}')
        canvas.restoreState()

    # ── Header block ─────────────────────────────────────────────────────────
    story.append(Paragraph('Q-GUARDIAN', styles['title']))
    story.append(Paragraph('Smart Port Scanner Dashboard  —  Security Report', styles['subtitle']))
    story.append(Spacer(1, 6))
    story.append(HRFlowable(width='100%', thickness=0.5, color=C_BORDER))
    story.append(Spacer(1, 8))

    # Meta row
    meta_rows = [[
        Paragraph(f'<b>Target:</b>  <font color="#00c8ff">{target}</font>', styles['body']),
        Paragraph(f'<b>Scan Type:</b>  {s_type}', styles['body']),
        Paragraph(f'<b>Duration:</b>  {s_dur}s', styles['body']),
        Paragraph(f'<b>Generated:</b>  {now_str}', styles['body']),
    ]]
    meta_t = Table(meta_rows, colWidths=[90, 70, 60, 120])
    meta_t.setStyle(TableStyle([
        ('BACKGROUND',  (0,0), (-1,-1), C_PANEL),
        ('TEXTCOLOR',   (0,0), (-1,-1), C_TEXT),
        ('FONTSIZE',    (0,0), (-1,-1), 8),
        ('TOPPADDING',  (0,0), (-1,-1), 6),
        ('BOTTOMPADDING',(0,0),(-1,-1), 6),
        ('LEFTPADDING', (0,0), (-1,-1), 8),
        ('RIGHTPADDING',(0,0), (-1,-1), 8),
        ('ROUNDEDCORNERS', (0,0), (-1,-1), [4,4,4,4]),
    ]))
    story.append(meta_t)
    story.append(Spacer(1, 14))

    # ── Risk summary row ─────────────────────────────────────────────────────
    story.append(Paragraph('Risk Overview', styles['section']))

    level_col = RISK_COLOUR.get(level, C_LOW)
    bar_draw  = _score_bar_drawing(score, width=180, height=16)

    summary_rows = [[
        # Left: score + bar
        [Paragraph(f'<font color="#{level_col.hexval()[2:]}"><b>{level}</b>  —  {score}/100</font>',
                   styles['body']),
         Spacer(1, 4),
         bar_draw],
        # Right: severity counts
        _sev_table(ra.get('severity_counts', {}), styles),
    ]]
    sum_t = Table(summary_rows, colWidths=[210, 130])
    sum_t.setStyle(TableStyle([
        ('BACKGROUND',  (0,0), (-1,-1), C_PANEL),
        ('VALIGN',      (0,0), (-1,-1), 'TOP'),
        ('TOPPADDING',  (0,0), (-1,-1), 10),
        ('BOTTOMPADDING',(0,0),(-1,-1), 10),
        ('LEFTPADDING', (0,0), (-1,-1), 12),
        ('RIGHTPADDING',(0,0), (-1,-1), 12),
        ('LINEAFTER',   (0,0),(0,-1), 0.5, C_BORDER),
        ('ROUNDEDCORNERS', (0,0), (-1,-1), [4,4,4,4]),
    ]))
    story.append(sum_t)
    story.append(Spacer(1, 14))

    # ── Scan Timeline ─────────────────────────────────────────────────────────
    if timeline:
        story.append(Paragraph('Scan Timeline', styles['section']))
        tl_header = [Paragraph('<b>Phase</b>', styles['badge']),
                     Paragraph('<b>Duration (s)</b>', styles['badge'])]
        tl_rows   = [tl_header]
        for ph in timeline:
            tl_rows.append([
                Paragraph(ph.get('phase', ''), styles['body']),
                Paragraph(str(ph.get('duration', 0)), styles['mono']),
            ])
        tl_t = Table(tl_rows, colWidths=[280, 60])
        tl_t.setStyle(TableStyle([
            ('BACKGROUND',   (0,0), (-1,0), C_PANEL),
            ('TEXTCOLOR',    (0,0), (-1,0), C_ACCENT),
            ('ROWBACKGROUNDS', (0,1), (-1,-1),
             [colors.HexColor('#0d1117'), colors.HexColor('#111820')]),
            ('FONTSIZE',     (0,0), (-1,-1), 8),
            ('LINEBELOW',    (0,0), (-1,-2), 0.3, C_BORDER),
            ('TOPPADDING',   (0,0), (-1,-1), 3),
            ('BOTTOMPADDING',(0,0), (-1,-1), 3),
            ('LEFTPADDING',  (0,0), (-1,-1), 6),
        ]))
        story.append(tl_t)
        story.append(Spacer(1, 14))

    # ── Open Ports ────────────────────────────────────────────────────────────
    ports = ra.get('ports', [])
    story.append(Paragraph(f'Open Ports  ({len(ports)} found)', styles['section']))
    if ports:
        story.append(_port_table(ports, styles))
    else:
        story.append(Paragraph('No open ports detected in the scanned range.', styles['body']))
    story.append(Spacer(1, 14))

    # ── Attack Simulations ────────────────────────────────────────────────────
    if simulations:
        story.append(KeepTogether([
            Paragraph('Risk Insights & Attack Simulation', styles['section']),
            Spacer(1, 4),
        ] + [Paragraph(f'▸  {sim}', styles['rec']) for sim in simulations]))
        story.append(Spacer(1, 14))

    # ── Remediation Plan ──────────────────────────────────────────────────────
    if recs:
        story.append(Paragraph('Remediation Plan', styles['section']))
        for rec in recs:
            # Strip the [PRIORITY] bracket for PDF, colour the prefix instead
            if '] ' in rec:
                tag, rest = rec.split('] ', 1)
                tag = tag.lstrip('[')
                if 'CRITICAL' in tag:
                    colour = C_CRITICAL
                elif 'HIGH' in tag:
                    colour = C_HIGH
                elif 'MEDIUM' in tag:
                    colour = C_MEDIUM
                elif 'SAFE' in tag:
                    colour = C_LOW
                else:
                    colour = C_SUBTEXT
                hex_col = colour.hexval()[2:]
                ptext = (f'<font color="#{hex_col}"><b>[{tag}]</b></font>  {rest}')
            else:
                ptext = rec
            story.append(Paragraph(ptext, styles['rec']))
            story.append(Spacer(1, 3))

    # ── OS Detection ──────────────────────────────────────────────────────────
    os_matches = ra.get('os_matches', [])
    if os_matches:
        story.append(Spacer(1, 6))
        story.append(Paragraph('Detected OS', styles['section']))
        for osm in os_matches[:3]:
            story.append(Paragraph(
                f'{osm["name"]}  <font color="#8b949e">({osm["accuracy"]}% match)</font>',
                styles['body']))

    # ── Build ─────────────────────────────────────────────────────────────────
    doc.build(story, onFirstPage=_bg, onLaterPages=_bg)
    return buf.getvalue()
