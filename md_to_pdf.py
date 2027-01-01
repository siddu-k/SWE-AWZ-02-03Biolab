#!/usr/bin/env python3
"""
Convert markdown decision note to PDF using reportlab.
Pure Python solution for Windows compatibility.
"""

import markdown2
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
from reportlab.platypus.flowables import HRFlowable
import re
import sys
from pathlib import Path


def markdown_to_pdf_elements(markdown_text):
    """Convert markdown to reportlab flowables."""
    # Convert markdown to HTML - disable syntax highlighting to avoid class attributes
    html = markdown2.markdown(
        markdown_text,
        extras=[
            "tables", "header-ids",
            "break-on-newline", "metadata", "strike"
        ]
    )
    
    # Parse HTML and convert to flowables
    styles = getSampleStyleSheet()
    
    # Custom styles
    styles.add(ParagraphStyle(
        name='CustomTitle',
        parent=styles['Title'],
        fontSize=24,
        textColor=HexColor('#003366'),
        spaceAfter=20,
        alignment=TA_CENTER,
    ))
    
    styles.add(ParagraphStyle(
        name='CustomHeading1',
        parent=styles['Heading1'],
        fontSize=18,
        textColor=HexColor('#003366'),
        spaceBefore=16,
        spaceAfter=8,
        borderWidth=1,
        borderColor=HexColor('#003366'),
        borderPadding=4,
    ))
    
    styles.add(ParagraphStyle(
        name='CustomHeading2',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=HexColor('#003366'),
        spaceBefore=14,
        spaceAfter=6,
    ))
    
    styles.add(ParagraphStyle(
        name='CustomHeading3',
        parent=styles['Heading3'],
        fontSize=14,
        textColor=HexColor('#003366'),
        spaceBefore=12,
        spaceAfter=4,
    ))
    
    styles.add(ParagraphStyle(
        name='CustomBody',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        spaceAfter=6,
        alignment=TA_JUSTIFY,
    ))
    
    styles.add(ParagraphStyle(
        name='CustomCode',
        parent=styles['Code'],
        fontSize=8,
        leading=10,
        spaceAfter=4,
        backColor=HexColor('#F0F0F0'),
        borderWidth=0.5,
        borderColor=HexColor('#CCCCCC'),
        borderPadding=4,
        fontName='Courier',
    ))
    
    styles.add(ParagraphStyle(
        name='CustomBullet',
        parent=styles['Normal'],
        fontSize=10,
        leading=14,
        spaceAfter=3,
        leftIndent=20,
        bulletIndent=10,
    ))
    
    elements = []
    
    # Simple HTML parser for common elements
    # Split by block-level tags
    blocks = re.split(r'(</?(?:h[1-6]|p|ul|ol|li|table|thead|tbody|tr|th|td|pre|code|blockquote|hr|br|strong|em|b|i|u|a)[^>]*>)', html)
    
    in_code_block = False
    code_lines = []
    in_list = False
    list_items = []
    in_table = False
    table_data = []
    current_row = []
    in_header = False
    
    for block in blocks:
        block = block.strip()
        if not block:
            continue
        
        # Headers
        h_match = re.match(r'<h([1-6])[^>]*>(.*?)</h\1>', block, re.DOTALL)
        if h_match:
            level = int(h_match.group(1))
            text = clean_html(h_match.group(2))
            style_name = f'CustomHeading{min(level, 3)}'
            elements.append(Paragraph(text, styles[style_name]))
            continue
        
        # Horizontal rule
        if block.startswith('<hr'):
            elements.append(HRFlowable(width="100%", thickness=1, color=HexColor('#003366'), spaceAfter=10, spaceBefore=10))
            continue
        
        # Line break
        if block.startswith('<br'):
            elements.append(Spacer(1, 6))
            continue
        
        # Code blocks
        if block.startswith('<pre'):
            in_code_block = True
            code_lines = []
            continue
        if block == '</pre>':
            in_code_block = False
            if code_lines:
                code_text = '<br/>'.join(code_lines)
                elements.append(Paragraph(code_text, styles['CustomCode']))
            continue
        if in_code_block:
            if block.startswith('<code'):
                code_text = clean_html(re.sub(r'</?code[^>]*>', '', block))
            else:
                code_text = block.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&')
            code_lines.append(code_text)
            continue
        
        # Inline code (not in pre)
        if block.startswith('<code') and not block.startswith('<pre'):
            code_text = clean_html(re.sub(r'</?code[^>]*>', '', block))
            elements.append(Paragraph(f"<font face='Courier'>{code_text}</font>", styles['CustomBody']))
            continue
        
        # Lists
        if block.startswith('<ul') or block.startswith('<ol'):
            in_list = True
            list_items = []
            continue
        if block in ('</ul>', '</ol>'):
            in_list = False
            for item in list_items:
                elements.append(Paragraph(f"\u2022 {item}", styles['CustomBullet']))
            elements.append(Spacer(1, 6))
            continue
        if block.startswith('<li'):
            text = clean_html(re.sub(r'</?li[^>]*>', '', block))
            list_items.append(text)
            continue
        
        # Tables - simplified
        if block.startswith('<table'):
            in_table = True
            table_data = []
            current_row = []
            in_header = False
            continue
        if block == '</table>':
            in_table = False
            if table_data:
                elements.append(create_table(table_data))
                elements.append(Spacer(1, 10))
            continue
        
        if in_table:
            if block.startswith('<thead'):
                continue
            if block == '</thead>':
                continue
            if block.startswith('<tbody'):
                continue
            if block == '</tbody>':
                continue
            if block.startswith('<tr'):
                current_row = []
                in_header = False
                continue
            if block == '</tr>':
                if current_row:
                    table_data.append((current_row, in_header))
                continue
            if block.startswith('<th'):
                text = clean_html(re.sub(r'</?th[^>]*>', '', block))
                current_row.append(text)
                in_header = True
                continue
            if block.startswith('<td'):
                text = clean_html(re.sub(r'</?td[^>]*>', '', block))
                current_row.append(text)
                continue
        
        # Paragraphs
        if block.startswith('<p') or (not block.startswith('<') and not in_table and not in_code_block and not in_list):
            text = clean_html(block)
            if text:
                # Handle bold/italic in paragraph
                text = text.replace('<strong>', '<b>').replace('</strong>', '</b>')
                text = text.replace('<em>', '<i>').replace('</em>', '</i>')
                elements.append(Paragraph(text, styles['CustomBody']))
            continue
        
        # Blockquotes
        if block.startswith('<blockquote'):
            continue
        if block == '</blockquote>':
            elements.append(Spacer(1, 6))
            continue
    
    return elements


def clean_html(text):
    """Clean HTML tags and entities from text."""
    if not text:
        return ""
    # Remove tags
    text = re.sub(r'<[^>]+>', '', text)
    # Entities
    text = text.replace('&nbsp;', ' ')
    text = text.replace('&amp;', '&')
    text = text.replace('&lt;', '<')
    text = text.replace('&gt;', '>')
    text = text.replace('&quot;', '"')
    text = text.replace('&#39;', "'")
    return text.strip()


def create_table(table_data):
    """Create a reportlab Table from table data."""
    if not table_data:
        return Spacer(1, 0)
    
    # Find max columns
    max_cols = max(len(row[0]) for row in table_data)
    
    # Pad rows
    padded_data = []
    for row, is_header in table_data:
        padded_row = row + [''] * (max_cols - len(row))
        padded_data.append(padded_row)
    
    # Create table
    col_width = 6.5 * inch / max_cols
    table = Table(padded_data, colWidths=[col_width] * max_cols)
    
    # Style
    style_commands = [
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 0.5, HexColor('#CCCCCC')),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
    ]
    
    # Header row styling
    for i, (row, is_header) in enumerate(table_data):
        if is_header:
            style_commands.append(('BACKGROUND', (0, i), (-1, i), HexColor('#003366')))
            style_commands.append(('TEXTCOLOR', (0, i), (-1, i), HexColor('#FFFFFF')))
            style_commands.append(('FONTNAME', (0, i), (-1, i), 'Helvetica-Bold'))
        elif i % 2 == 0:
            style_commands.append(('BACKGROUND', (0, i), (-1, i), HexColor('#F5F5F5')))
    
    table.setStyle(TableStyle(style_commands))
    return table


def main():
    input_file = Path("decision-note.md")
    output_file = Path("decision-note.pdf")
    
    if not input_file.exists():
        print(f"Error: {input_file} not found")
        sys.exit(1)
    
    print(f"Reading {input_file}...")
    markdown_text = input_file.read_text(encoding="utf-8")
    
    print("Creating PDF document...")
    doc = SimpleDocTemplate(
        str(output_file),
        pagesize=letter,
        rightMargin=0.75*inch,
        leftMargin=0.75*inch,
        topMargin=0.75*inch,
        bottomMargin=0.75*inch,
    )
    
    # Build elements
    styles = getSampleStyleSheet()
    elements = []
    
    # Title page
    elements.append(Spacer(1, 1.5*inch))
    elements.append(Paragraph("Decision Note", ParagraphStyle('Title', parent=styles['Title'], fontSize=28, textColor=HexColor('#003366'), alignment=TA_CENTER, spaceAfter=12)))
    elements.append(Spacer(1, 0.3*inch))
    elements.append(Paragraph("Least-Privilege Access Design for AWS Batch Job Role", ParagraphStyle('Subtitle', parent=styles['Title'], fontSize=18, textColor=HexColor('#003366'), alignment=TA_CENTER, spaceAfter=24)))
    elements.append(Spacer(1, 0.5*inch))
    elements.append(Paragraph("Assignment: SWE-AWZ-02-03", ParagraphStyle('Meta', parent=styles['Normal'], fontSize=12, textColor=HexColor('#666666'), alignment=TA_CENTER, spaceAfter=6)))
    elements.append(Paragraph("BioLab.run Software Engineering Internship", ParagraphStyle('Meta2', parent=styles['Normal'], fontSize=12, textColor=HexColor('#666666'), alignment=TA_CENTER, spaceAfter=6)))
    elements.append(Spacer(1, 1*inch))
    elements.append(Paragraph("Generated: 2027-01-01", ParagraphStyle('Date', parent=styles['Normal'], fontSize=10, textColor=HexColor('#888888'), alignment=TA_CENTER, spaceAfter=4)))
    elements.append(Paragraph("Classification: Design Documentation", ParagraphStyle('Class', parent=styles['Normal'], fontSize=10, textColor=HexColor('#888888'), alignment=TA_CENTER)))
    
    elements.append(PageBreak())
    
    # Content
    print("Converting markdown to PDF elements...")
    content_elements = markdown_to_pdf_elements(markdown_text)
    elements.extend(content_elements)
    
    print(f"Building PDF to {output_file}...")
    doc.build(elements)
    print("Done!")


if __name__ == "__main__":
    main()