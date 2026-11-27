#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 report.md 转成排版规整的 .docx。

只实现报告里实际用到的 Markdown 子集：
  标题 (#/##/###)、段落、**加粗**、`行内代码`、围栏代码块、引用块、
  无序/有序列表、管道表格、图片。
排版约定：正文宋体小四、1.5 倍行距；标题黑体；代码 Consolas + 浅灰底纹。
"""
import os
import re
import sys

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))

BODY_CN = "宋体"
HEAD_CN = "黑体"
MONO = "Consolas"


def set_font(run, name=BODY_CN, size=12, bold=False, color=None, mono=False):
    run.font.name = MONO if mono else name
    run.font.size = Pt(size)
    run.font.bold = bold
    if color:
        run.font.color.rgb = color
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    latin = MONO if mono else name
    rfonts.set(qn("w:ascii"), latin)
    rfonts.set(qn("w:hAnsi"), latin)
    rfonts.set(qn("w:eastAsia"), name)


def shade(paragraph_or_cell, hex_color="F5F5F5"):
    el = paragraph_or_cell._element
    pr = el.get_or_add_pPr() if hasattr(el, "get_or_add_pPr") else el
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    pr.append(shd)


INLINE = re.compile(r"(\*\*.+?\*\*|`[^`]+`)")


def add_inline(paragraph, text, size=12):
    for piece in INLINE.split(text):
        if not piece:
            continue
        if piece.startswith("**") and piece.endswith("**"):
            set_font(paragraph.add_run(piece[2:-2]), size=size, bold=True)
        elif piece.startswith("`") and piece.endswith("`"):
            set_font(paragraph.add_run(piece[1:-1]), size=size - 1, mono=True)
        else:
            set_font(paragraph.add_run(piece), size=size)


def add_code_block(doc, lines):
    for line in lines:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(0)
        pf.space_after = Pt(0)
        pf.line_spacing = 1.0
        pf.left_indent = Cm(0.6)
        set_font(p.add_run(line if line else " "), size=8.5, mono=True)
        shade(p)


def add_table(doc, rows):
    header, body = rows[0], rows[1:]
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, cell_text in enumerate(header):
        cell = t.rows[0].cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        add_inline(p, cell_text, size=9.5)
        for r in p.runs:
            r.font.bold = True
    for row in body:
        cells = t.add_row().cells
        for i, cell_text in enumerate(row[:len(header)]):
            cells[i].text = ""
            p = cells[i].paragraphs[0]
            add_inline(p, cell_text, size=9.5)
    doc.add_paragraph()


def split_table_row(line):
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    return [c.strip() for c in line.split("|")]


def main(md_path, out_path):
    with open(md_path, encoding="utf-8") as f:
        lines = f.read().split("\n")

    doc = Document()
    # 页面与默认样式
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2.6)
    sec.top_margin = sec.bottom_margin = Cm(2.4)
    normal = doc.styles["Normal"]
    normal.font.name = BODY_CN
    normal.font.size = Pt(12)
    normal.element.rPr.rFonts.set(qn("w:eastAsia"), BODY_CN)

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        # 代码块
        if stripped.startswith("```"):
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            add_code_block(doc, buf)
            continue

        # 表格
        if stripped.startswith("|") and i + 1 < n and re.match(
                r"^\|[\s:|-]+\|$", lines[i + 1].strip()):
            rows = [split_table_row(lines[i])]
            i += 2
            while i < n and lines[i].strip().startswith("|"):
                rows.append(split_table_row(lines[i]))
                i += 1
            add_table(doc, rows)
            continue

        # 标题
        m = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if m:
            level = len(m.group(1))
            text = m.group(2)
            p = doc.add_paragraph()
            pf = p.paragraph_format
            pf.space_before = Pt(14 if level <= 2 else 10)
            pf.space_after = Pt(6)
            pf.keep_with_next = True
            size = {1: 18, 2: 15, 3: 13, 4: 12}[level]
            if level == 1 and "实验报告" in text:
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_inline_heading(p, text, size)
            i += 1
            continue

        # 分隔线
        if stripped == "---":
            i += 1
            continue

        # 引用
        if stripped.startswith(">"):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.8)
            p.paragraph_format.space_before = Pt(4)
            add_inline(p, stripped.lstrip("> ").strip(), size=11)
            for r in p.runs:
                r.font.italic = True
                r.font.color.rgb = RGBColor(0x44, 0x44, 0x44)
            i += 1
            continue

        # 列表
        m = re.match(r"^(\s*)[-*]\s+(.*)$", line)
        if m:
            p = doc.add_paragraph(style="List Bullet")
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, m.group(2))
            i += 1
            continue
        m = re.match(r"^(\s*)\d+\.\s+(.*)$", line)
        if m:
            p = doc.add_paragraph(style="List Number")
            p.paragraph_format.space_after = Pt(2)
            add_inline(p, m.group(2))
            i += 1
            continue

        # 图片
        m = re.match(r"^!\[(.*?)\]\((.+?)\)\s*$", stripped)
        if m:
            alt, path = m.group(1), m.group(2)
            if not os.path.isabs(path):
                path = os.path.join(HERE, path)
            if os.path.exists(path):
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                p.paragraph_format.space_before = Pt(6)
                p.paragraph_format.space_after = Pt(2)
                p.add_run().add_picture(path, width=Cm(15.4))
                if alt:
                    cap = doc.add_paragraph()
                    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
                    cap.paragraph_format.space_after = Pt(10)
                    set_font(cap.add_run(alt), size=9.5, color=RGBColor(0x50, 0x58, 0x64))
            i += 1
            continue

        # 空行
        if not stripped:
            i += 1
            continue

        # 普通段落
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.line_spacing_rule = WD_LINE_SPACING.ONE_POINT_FIVE
        pf.space_after = Pt(4)
        pf.first_line_indent = Cm(0.85)
        add_inline(p, stripped)
        i += 1

    doc.save(out_path)
    print(f"[+] 写出 {out_path}  ({os.path.getsize(out_path)} 字节)")


def add_inline_heading(p, text, size):
    for piece in INLINE.split(text):
        if not piece:
            continue
        if piece.startswith("**") and piece.endswith("**"):
            set_font(p.add_run(piece[2:-2]), name=HEAD_CN, size=size, bold=True)
        elif piece.startswith("`") and piece.endswith("`"):
            set_font(p.add_run(piece[1:-1]), name=HEAD_CN, size=size - 1,
                     bold=True, mono=True)
        else:
            set_font(p.add_run(piece), name=HEAD_CN, size=size, bold=True)


if __name__ == "__main__":
    md = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "report.md")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "report.docx")
    main(md, out)
