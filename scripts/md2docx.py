"""把 Markdown 章节组装成课程设计报告 Word 文档。

按任务书的格式硬要求生成：
  封面（附录 3 模板）
  页眉：小五 宋体 居中「2025-26-I 信息安全综合实践」
  页脚：左下 学号+姓名，右下 页码，小五 宋体
  标题层级、表格、图注、正文

用法：python scripts/md2docx.py [--out 报告.docx]
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt

ROOT = Path(__file__).resolve().parent.parent
CHAPTERS = [
    ("ch01.md", "第 1 章 绪论"),
    ("ch02.md", "第 2 章 工控协议安全现状与报文结构分析"),
    ("ch03.md", "第 3 章 测评指标体系与测评规程"),
    ("ch04.md", "第 4 章 评分模型与证据分级"),
    ("ch05.md", "第 5 章 系统设计与实现"),
    ("ch06.md", "第 6 章 实验与结果"),
    ("ch07.md", "第 7 章 协议选型与补偿措施建议"),
    ("ch08.md", "第 8 章 现场测试与验证"),
    ("ch09.md", "第 9 章 局限与展望"),
]

STUDENT = "（学号）赵钱孙"
HEADER_TEXT = "2025-26-I 信息安全综合实践"


# --------------------------------------------------------------------- 样式工具


def _set_cn_font(run, name: str = "宋体", size: float | None = None, bold: bool = False):
    run.font.name = name
    run.font.bold = bold
    if size:
        run.font.size = Pt(size)
    rpr = run._element.get_or_add_rPr()
    rfonts = rpr.find(qn("w:rFonts"))
    if rfonts is None:
        rfonts = OxmlElement("w:rFonts")
        rpr.append(rfonts)
    rfonts.set(qn("w:eastAsia"), name)


def _add_page_number(paragraph):
    run = paragraph.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)
    _set_cn_font(run, "宋体", 9)


def _setup_section(section):
    section.page_width = Cm(21)
    section.page_height = Cm(29.7)
    section.top_margin = Cm(2.5)
    section.bottom_margin = Cm(2.5)
    section.left_margin = Cm(3.0)
    section.right_margin = Cm(2.5)

    # 页眉
    hp = section.header.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = hp.add_run(HEADER_TEXT)
    _set_cn_font(r, "宋体", 9)

    # 页脚：左学号姓名，右页码
    fp = section.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    fp.paragraph_format.tab_stops.add_tab_stop(Cm(15.0), WD_TAB_ALIGNMENT.RIGHT)
    r = fp.add_run(STUDENT)
    _set_cn_font(r, "宋体", 9)
    fp.add_run("\t")
    r2 = fp.add_run("第 ")
    _set_cn_font(r2, "宋体", 9)
    _add_page_number(fp)
    r3 = fp.add_run(" 页")
    _set_cn_font(r3, "宋体", 9)


def _cover(doc: Document):
    for _ in range(4):
        doc.add_paragraph()
    for text, size, bold in (
        ("上 海 电 力 大 学", 22, True),
        ("信息安全综合实践", 26, True),
        ("课程设计报告", 26, True),
    ):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set_cn_font(p.add_run(text), "黑体", size, bold)

    for _ in range(5):
        doc.add_paragraph()

    info = [
        ("题　　目", "工控协议安全性测评指标体系与多协议对比"),
        ("姓　　名", "（待填）"),
        ("学　　号", "（待填）"),
        ("院　　系", "人工智能学部"),
        ("专业年级", "信息安全　2023 级"),
    ]
    for label, value in info:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set_cn_font(p.add_run(f"{label}：{value}"), "宋体", 14)

    for _ in range(3):
        doc.add_paragraph()
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(p.add_run("2026 年 12 月"), "宋体", 14)

    doc.add_page_break()


# --------------------------------------------------------------- Markdown 渲染


def _add_table(doc: Document, rows: list[list[str]]):
    if not rows:
        return
    ncol = max(len(r) for r in rows)
    table = doc.add_table(rows=len(rows), cols=ncol)
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, row in enumerate(rows):
        for j in range(ncol):
            cell = table.cell(i, j)
            cell.text = ""
            p = cell.paragraphs[0]
            txt = row[j] if j < len(row) else ""
            run = p.add_run(txt.replace("**", ""))
            _set_cn_font(run, "宋体", 10.5, bold=(i == 0))
    doc.add_paragraph()


def _render_markdown(doc: Document, md: str):
    lines = md.splitlines()
    i = 0
    buf: list[str] = []
    table_buf: list[list[str]] = []

    def flush_para():
        nonlocal buf
        if buf:
            text = " ".join(x.strip() for x in buf).strip()
            if text:
                p = doc.add_paragraph()
                p.paragraph_format.first_line_indent = Cm(0.74)
                p.paragraph_format.line_spacing = 1.5
                _set_cn_font(p.add_run(text.replace("**", "")), "宋体", 12)
            buf = []

    def flush_table():
        nonlocal table_buf
        if table_buf:
            _add_table(doc, table_buf)
            table_buf = []

    while i < len(lines):
        line = lines[i].rstrip()

        if line.startswith("|") and line.endswith("|"):
            flush_para()
            cells = [c.strip() for c in line.strip("|").split("|")]
            if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                table_buf.append(cells)
            i += 1
            continue
        flush_table()

        if not line:
            flush_para()
            i += 1
            continue

        m_img = re.match(r"^!\[(.*?)\]\((.+?)\)\s*$", line)
        if m_img:
            flush_para()
            caption, rel = m_img.group(1), m_img.group(2).strip("<>")
            img = Path(rel)
            if not img.is_absolute():
                img = ROOT / rel
            holder = doc.add_paragraph()
            holder.alignment = WD_ALIGN_PARAGRAPH.CENTER
            if img.exists():
                holder.add_run().add_picture(str(img), width=Cm(15.0))
            else:
                _set_cn_font(holder.add_run(f"[缺图 {rel}]"), "宋体", 10)
            cap = doc.add_paragraph()
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            _set_cn_font(cap.add_run(caption), "宋体", 9)
            i += 1
            continue

        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            flush_para()
            level = len(m.group(1))
            text = m.group(2).strip()
            if level == 1:
                # 章标题：另起一页
                doc.add_page_break()
                p = doc.add_paragraph()
                p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                _set_cn_font(p.add_run(text), "黑体", 18, True)
            elif level == 2:
                p = doc.add_paragraph()
                _set_cn_font(p.add_run(text), "黑体", 15, True)
            else:
                p = doc.add_paragraph()
                _set_cn_font(p.add_run(text), "黑体", 13, True)
            i += 1
            continue

        if line.startswith("```"):
            flush_para()
            i += 1
            code = []
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i])
                i += 1
            i += 1
            for cl in code:
                p = doc.add_paragraph()
                p.paragraph_format.left_indent = Cm(0.5)
                p.paragraph_format.line_spacing = 1.0
                _set_cn_font(p.add_run(cl), "Consolas", 9)
            continue

        if re.match(r"^\s*[-*]\s+", line):
            flush_para()
            p = doc.add_paragraph(style="List Bullet")
            _set_cn_font(p.add_run(re.sub(r"^\s*[-*]\s+", "", line).replace("**", "")), "宋体", 12)
            i += 1
            continue

        if re.match(r"^\s*\d+\.\s+", line):
            flush_para()
            p = doc.add_paragraph(style="List Number")
            _set_cn_font(p.add_run(re.sub(r"^\s*\d+\.\s+", "", line).replace("**", "")), "宋体", 12)
            i += 1
            continue

        if line.startswith(">"):
            flush_para()
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.8)
            _set_cn_font(p.add_run(line.lstrip("> ").replace("**", "")), "楷体", 10.5)
            i += 1
            continue

        buf.append(line)
        i += 1

    flush_para()
    flush_table()


# ------------------------------------------------------------------------- 主流程


def build(out: Path) -> Path:
    doc = Document()

    style = doc.styles["Normal"]
    style.font.name = "宋体"
    style.font.size = Pt(12)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")

    section = doc.sections[0]
    _setup_section(section)

    _cover(doc)

    # 目录占位
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _set_cn_font(p.add_run("目　录"), "黑体", 18, True)
    tip = doc.add_paragraph()
    _set_cn_font(
        tip.add_run("（在 Word 中插入 → 引用 → 目录，选择「自动目录」即可生成）"),
        "楷体", 10.5,
    )
    doc.add_page_break()

    included, missing = [], []
    for fname, title in CHAPTERS:
        path = ROOT / "docs" / "report" / fname
        if not path.exists():
            missing.append(fname)
            continue
        _render_markdown(doc, path.read_text(encoding="utf-8"))
        included.append(title)

    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)

    print(f"已生成：{out}")
    print(f"包含章节：{len(included)} 章")
    for t in included:
        print(f"  ✓ {t}")
    if missing:
        print(f"缺失章节：{'、'.join(missing)}")
    return out


def build_single(src: Path, out: Path, title: str = "") -> Path:
    """把单份 Markdown（如用户手册）转成 Word，保留页眉页脚与图片。"""
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "宋体"
    style.font.size = Pt(12)
    style._element.rPr.rFonts.set(qn("w:eastAsia"), "宋体")
    _setup_section(doc.sections[0])

    if title:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        _set_cn_font(p.add_run(title), "黑体", 20, True)
        doc.add_paragraph()

    _render_markdown(doc, src.read_text(encoding="utf-8"))
    out.parent.mkdir(parents=True, exist_ok=True)
    doc.save(out)
    print(f"已生成：{out}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "docs" / "课程设计报告.docx"))
    ap.add_argument("--single", help="只转换一份 Markdown（如 docs/user-manual.md）")
    ap.add_argument("--title", default="", help="与 --single 搭配的文档标题")
    args = ap.parse_args()
    if args.single:
        src = Path(args.single)
        if not src.is_absolute():
            src = ROOT / args.single
        build_single(src, Path(args.out), args.title)
    else:
        build(Path(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
