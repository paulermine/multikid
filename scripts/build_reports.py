#!/usr/bin/env python3
"""Build the reviewed report artifacts from the adjacent Markdown sources.

Run with the Codex workspace document runtime when authoring artifacts, or a
Python environment containing python-docx and reportlab when rebuilding locally.
"""
import os
from pathlib import Path
import re
import unicodedata
from xml.sax.saxutils import escape

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted

ROOT = Path(__file__).resolve().parents[1]


def clean(text):
    return re.sub(r'[`*]', '', text).replace('–', '-').replace('—', '-')


def blocks(text):
    lines = text.splitlines()
    pos = 0
    while pos < len(lines):
        line = lines[pos].strip()
        if not line:
            pos += 1
            continue
        if line == '<!-- page -->':
            yield ('page', None)
            pos += 1
            continue
        if line.startswith('```'):
            pos += 1
            code = []
            while pos < len(lines) and not lines[pos].startswith('```'):
                code.append(lines[pos])
                pos += 1
            pos += 1
            yield ('code', '\n'.join(code))
            continue
        if line.startswith('|'):
            rows = []
            while pos < len(lines) and lines[pos].strip().startswith('|'):
                cells = [clean(x.strip()) for x in lines[pos].strip().strip('|').split('|')]
                if not all(re.fullmatch(r':?-+:?', x) for x in cells):
                    rows.append(cells)
                pos += 1
            yield ('table', rows)
            continue
        if line.startswith('#'):
            level = len(line) - len(line.lstrip('#'))
            yield ('heading', (level, clean(line.lstrip('#').strip())))
            pos += 1
            continue
        paragraph = [line]
        pos += 1
        while pos < len(lines) and lines[pos].strip() and not lines[pos].strip().startswith(('#', '|', '```', '<!-- page -->')):
            paragraph.append(lines[pos].strip())
            pos += 1
        yield ('paragraph', clean(' '.join(paragraph)))


def set_cell(cell, name, value):
    element = OxmlElement('w:' + name)
    for key, val in value.items():
        element.set(qn('w:' + key), str(val))
    cell._tc.get_or_add_tcPr().append(element)


def docx_report():
    doc = Document()
    section = doc.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)
    section.top_margin, section.bottom_margin = Cm(2.3), Cm(2.2)
    section.left_margin, section.right_margin = Cm(2.5), Cm(2.3)
    for name in ('Normal', 'Title', 'Heading 1', 'Heading 2', 'Heading 3'):
        style = doc.styles[name]
        style.font.name = 'DejaVu Sans'
        style.font.color.rgb = RGBColor(0, 0, 0)
        style.paragraph_format.space_after = Pt(10)
        for border in list(style.element.xpath('.//w:pBdr')):
            border.getparent().remove(border)
    normal = doc.styles['Normal']
    normal.font.size = Pt(11.5)
    normal.paragraph_format.line_spacing = 1.22
    doc.styles['Title'].font.size = Pt(24)
    doc.styles['Heading 1'].font.size = Pt(18)
    doc.styles['Heading 2'].font.size = Pt(14)
    header = section.header.paragraphs[0]
    header.text = 'MULTIKID  |  ĐỒ ÁN THEO DOAN01  |  BẢN KỸ THUẬT CẦN NGHIỆM THU WINDOWS'
    header.runs[0].font.size = Pt(7.5)
    header.runs[0].font.name = 'DejaVu Sans'
    footer = section.footer.paragraphs[0]
    footer.text = 'MultiKid - 14 tháng 11 năm 2026                                             Trang '
    footer.runs[0].font.size = Pt(8)
    field = OxmlElement('w:fldSimple')
    field.set(qn('w:instr'), 'PAGE')
    footer._p.append(field)
    first = True
    for kind, value in blocks((ROOT / 'docs/BaoCao.md').read_text(encoding='utf-8')):
        if kind == 'page':
            doc.add_page_break()
        elif kind == 'heading':
            level, title = value
            paragraph = doc.add_paragraph(title, style='Title' if first else 'Heading 1' if level == 1 else 'Heading 2')
            paragraph.paragraph_format.keep_with_next = True
            first = False
        elif kind == 'paragraph':
            doc.add_paragraph(value)
        elif kind == 'code':
            paragraph = doc.add_paragraph(value)
            for run in paragraph.runs:
                run.font.name = 'DejaVu Sans Mono'
                run.font.size = Pt(8)
        elif kind == 'table':
            n = len(value[0])
            table = doc.add_table(rows=1, cols=n)
            table.alignment = WD_TABLE_ALIGNMENT.CENTER
            table.autofit = False
            widths = {2: [4.5, 11.4], 3: [3.5, 5.4, 7], 4: [2, 4.1, 7, 2.8]}.get(n, [15.9 / n] * n)
            for i, column in enumerate(table.columns):
                column.width = Cm(widths[i])
            for i, text in enumerate(value[0]):
                table.rows[0].cells[i].text = text
            repeat = OxmlElement('w:tblHeader')
            table.rows[0]._tr.get_or_add_trPr().append(repeat)
            for rowvals in value[1:]:
                row = table.add_row()
                for i, text in enumerate(rowvals):
                    row.cells[i].text = text
            for ri, row in enumerate(table.rows):
                # A Word row must not split at a page boundary.
                split = OxmlElement('w:cantSplit')
                row._tr.get_or_add_trPr().append(split)
                for ci, cell in enumerate(row.cells):
                    cell.width = Cm(widths[ci])
                    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
                    set_cell(cell, 'tcMar', {'top': 90, 'bottom': 90, 'left': 110, 'right': 110})
                    borders = OxmlElement('w:tcBorders')
                    for edge in ('top', 'left', 'bottom', 'right'):
                        border = OxmlElement('w:' + edge)
                        for key, val in {'val': 'single', 'sz': '4', 'color': 'D9D9D9'}.items():
                            border.set(qn('w:' + key), val)
                        borders.append(border)
                    cell._tc.get_or_add_tcPr().append(borders)
                    set_cell(cell, 'shd', {'fill': 'E8EEF4' if ri == 0 else 'FFFFFF' if ri % 2 else 'F6F8FA'})
                    for p in cell.paragraphs:
                        p.paragraph_format.space_after = Pt(2)
                        p.paragraph_format.line_spacing = 1.1
                        for run in p.runs:
                            run.font.size = Pt(9.5)
                            run.font.color.rgb = RGBColor(0, 0, 0)
                            if ri == 0:
                                run.bold = True
            doc.add_paragraph().paragraph_format.space_after = Pt(3)
    doc.core_properties.title = 'Báo cáo đồ án MultiKid'
    doc.core_properties.subject = 'DoAn01 và tích hợp hệ thống máy tính trẻ em'
    doc.core_properties.author = 'Nhóm MultiKid'
    doc.core_properties.keywords = 'Bản kỹ thuật; Windows acceptance pending; DoAn01'
    target = ROOT / 'docs/BaoCao.docx'
    doc.save(target)
    print(target)


def _find_fonts():
    win_fonts = Path(os.environ.get('WINDIR', r'C:\Windows')) / 'Fonts'
    candidates = [
        (Path('/usr/share/fonts/truetype/dejavu'), ('DejaVuSans.ttf', 'DejaVuSans-Bold.ttf', 'DejaVuSansMono.ttf')),
        (win_fonts, ('segoeui.ttf', 'segoeuib.ttf', 'consola.ttf')),
        (win_fonts, ('arial.ttf', 'arialbd.ttf', 'consola.ttf')),
    ]
    for directory, files in candidates:
        paths = [directory / filename for filename in files]
        if all(path.exists() for path in paths):
            return paths
    raise FileNotFoundError('No Vietnamese-capable TTF font set found for PDF report generation')


def pdf_report():
    regular, bold, mono = _find_fonts()
    for name, font_path in [('DVS', regular), ('DVSB', bold), ('DVSM', mono)]:
        pdfmetrics.registerFont(TTFont(name, str(font_path)))
    styles = {
        'body': ParagraphStyle('body', fontName='DVS', fontSize=9.5, leading=14, spaceAfter=9, textColor=colors.black),
        'title': ParagraphStyle('title', fontName='DVSB', fontSize=21, leading=27, spaceAfter=18, textColor=colors.black),
        'heading': ParagraphStyle('heading', fontName='DVSB', fontSize=14, leading=20, spaceBefore=12, spaceAfter=10, textColor=colors.black, keepWithNext=True),
        'cell': ParagraphStyle('cell', fontName='DVS', fontSize=8, leading=11, spaceAfter=0),
        'headcell': ParagraphStyle('headcell', fontName='DVSB', fontSize=8, leading=11, spaceAfter=0),
        'code': ParagraphStyle('code', fontName='DVSM', fontSize=6.7, leading=9, spaceAfter=12),
    }
    output = ROOT / 'docs/BaoCaoKyThuatMang.pdf'
    story = []
    first = True
    for kind, value in blocks((ROOT / 'docs/BaoCaoKyThuatMang.md').read_text(encoding='utf-8')):
        if kind == 'heading':
            _, title = value
            story.append(Paragraph(escape(title), styles['title' if first else 'heading']))
            first = False
        elif kind == 'paragraph':
            story.append(Paragraph(escape(value), styles['body']))
        elif kind == 'code':
            diagram = ''.join(c for c in unicodedata.normalize('NFD', value.replace('đ', 'd').replace('Đ', 'D')) if not unicodedata.combining(c))
            story.append(Preformatted(diagram, styles['code']))
        elif kind == 'table':
            n = len(value[0])
            widths = {4: [80, 145, 90, 180], 6: [72, 86, 78, 90, 92, 75]}.get(n, [495 / n] * n)
            content = [[Paragraph(escape(x), styles['headcell' if i == 0 else 'cell']) for x in row] for i, row in enumerate(value)]
            table = Table(content, colWidths=widths, repeatRows=1, hAlign='LEFT')
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#E8EEF4')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F6F8FA')]),
                ('GRID', (0, 0), (-1, -1), .5, colors.HexColor('#D9D9D9')),
                ('TOPPADDING', (0, 0), (-1, -1), 7), ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
                ('LEFTPADDING', (0, 0), (-1, -1), 7), ('RIGHTPADDING', (0, 0), (-1, -1), 7),
                ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ]))
            story.extend([table, Spacer(1, 12)])
    def footer(canvas, doc):
        canvas.setFont('DVS', 7)
        canvas.drawString(1.7 * cm, 1.1 * cm, 'MULTIKID - M1–M6 - BẢN KỸ THUẬT CẦN NGHIỆM THU WINDOWS')
        canvas.drawRightString(A4[0] - 1.7 * cm, 1.1 * cm, str(doc.page))
    SimpleDocTemplate(str(output), pagesize=A4, rightMargin=1.7 * cm, leftMargin=1.7 * cm, topMargin=1.7 * cm, bottomMargin=1.8 * cm,
                      title='Báo cáo kỹ thuật hệ thống và mạng MultiKid', author='Nhóm MultiKid').build(story, onFirstPage=footer, onLaterPages=footer)
    print(output)


if __name__ == '__main__':
    docx_report()
    pdf_report()
