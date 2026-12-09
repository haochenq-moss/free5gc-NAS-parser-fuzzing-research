from __future__ import annotations

import tempfile
from pathlib import Path

import qrcode
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "FYP_conference_intro.pptx"
QR_URL = "https://haochenq-moss.github.io/free5gc-NAS-parser-fuzzing-research/"

WIDTH = 13.333
HEIGHT = 7.5
INK = "303FA1"
INK_2 = "4051B5"
TEAL = "4051B5"
TEAL_LIGHT = "E8EAFF"
AMBER = "D49A37"
AMBER_LIGHT = "F7EEDB"
CORAL = "C85E50"
CORAL_LIGHT = "F8E8E4"
PAPER = "F5F6FB"
WHITE = "FFFFFF"
MIST = "E8EEF0"
SLATE = "586079"
GREY = "7C8B94"
FONT_HEAD = "Aptos Display"
FONT_BODY = "Aptos"


def rgb(value: str) -> RGBColor:
    return RGBColor.from_string(value)


def rect(slide, x, y, w, h, fill, line=None, radius=False):
    shape_type = MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(shape_type, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = rgb(fill)
    shape.line.fill.background() if line is None else None
    if line is not None:
        shape.line.color.rgb = rgb(line)
        shape.line.width = Pt(1)
    return shape


def line(slide, x1, y1, x2, y2, color=MIST, width=1.2):
    shape = slide.shapes.add_connector(
        MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2)
    )
    shape.line.color.rgb = rgb(color)
    shape.line.width = Pt(width)
    return shape


def text(
    slide,
    x,
    y,
    w,
    h,
    value,
    size=16,
    color=INK,
    bold=False,
    font=FONT_BODY,
    align=PP_ALIGN.LEFT,
    valign=MSO_ANCHOR.TOP,
    margin=0,
    italic=False,
):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.clear()
    frame.word_wrap = True
    frame.margin_left = Inches(margin)
    frame.margin_right = Inches(margin)
    frame.margin_top = Inches(margin)
    frame.margin_bottom = Inches(margin)
    frame.vertical_anchor = valign
    for index, value_line in enumerate(str(value).split("\n")):
        paragraph = frame.paragraphs[0] if index == 0 else frame.add_paragraph()
        paragraph.alignment = align
        paragraph.space_after = Pt(0)
        paragraph.space_before = Pt(0)
        run = paragraph.add_run()
        run.text = value_line
        run.font.name = font
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.italic = italic
        run.font.color.rgb = rgb(color)
    return box


def pill(slide, x, y, w, label, fill=TEAL_LIGHT, color=TEAL):
    rect(slide, x, y, w, 0.3, fill, radius=True)
    text(slide, x + 0.08, y + 0.025, w - 0.16, 0.23, label, size=11, color=color, bold=True)


def new_slide(prs, background=PAPER):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    slide.background.fill.solid()
    slide.background.fill.fore_color.rgb = rgb(background)
    return slide


def chrome(slide, index, section, title_value, subtitle=None, source=None):
    text(slide, 0.62, 0.32, 4.2, 0.22, section.upper(), size=11, color=TEAL, bold=True)
    text(slide, 0.62, 0.68, 12.0, 0.52, title_value, size=27, color=INK, bold=True, font=FONT_HEAD)
    if subtitle:
        text(slide, 0.64, 1.24, 11.9, 0.4, subtitle, size=12, color=SLATE)
    line(slide, 0.62, 7.05, 12.72, 7.05, color=MIST, width=0.8)
    text(slide, 0.62, 7.12, 9.8, 0.18, source or "free5GC NAS study  |  Conference briefing", size=10, color=GREY)
    text(slide, 12.1, 7.1, 0.6, 0.2, f"{index:02d}", size=10, color=GREY, align=PP_ALIGN.RIGHT)


def node(slide, x, y, w, h, title_value, detail, fill=WHITE, accent=TEAL):
    rect(slide, x, y, w, h, fill, line=MIST, radius=True)
    rect(slide, x, y, 0.07, h, accent)
    text(slide, x + 0.2, y + 0.14, w - 0.36, 0.28, title_value, size=13, color=INK, bold=True)
    text(slide, x + 0.2, y + 0.5, w - 0.36, h - 0.56, detail, size=12, color=SLATE)


def add_title_slide(prs):
    slide = new_slide(prs, INK)
    rect(slide, 0, 0, 0.16, HEIGHT, TEAL)
    text(slide, 0.78, 0.62, 5.2, 0.25, "FREE5GC '26  |  RESEARCH BRIEFING", size=12, color="C4CBFF", bold=True)
    text(
        slide,
        0.78,
        1.38,
        7.0,
        1.68,
        "LLM-assisted fuzzing\nand network anomaly analysis\nfor 5G core",
        size=31,
        color=WHITE,
        bold=True,
        font=FONT_HEAD,
    )
    text(slide, 0.82, 3.42, 6.7, 0.52, "A free5GC case study", size=18, color="B8C7D0")
    line(slide, 0.82, 4.32, 6.95, 4.32, color="3D5A6D", width=1)
    text(
        slide,
        0.82,
        4.55,
        6.8,
        0.63,
        "Haochen Qin  ·  Jun Wei Tan  ·  Chee Wei Tan\nNanyang Technological University",
        size=12,
        color="D5DEE3",
    )
    text(slide, 0.82, 6.75, 7.2, 0.25, "Seed coverage is evidence about a parser, not proof of live network impact.", size=12, color="AFC2CB")

    text(slide, 8.55, 0.78, 3.7, 0.25, "OFFLINE DISCOVERY", size=11, color="C4CBFF", bold=True)
    nodes = [
        (8.55, 1.38, 3.8, 0.83, "Seed corpora", "Conventional  |  Llama  |  Qwen", TEAL),
        (8.55, 2.67, 3.8, 0.83, "NAS parsers", "ParseGMM  |  ParseGSM", AMBER),
        (8.55, 3.96, 3.8, 0.83, "Coverage evidence", "AFL++ QEMU  |  matched budget", "78A6B8"),
    ]
    for x, y, w, h, heading, detail, accent in nodes:
        rect(slide, x, y, w, h, INK_2, line="3D5A6D", radius=True)
        rect(slide, x, y, 0.07, h, accent)
        text(slide, x + 0.24, y + 0.14, w - 0.45, 0.25, heading, size=13, color=WHITE, bold=True)
        text(slide, x + 0.24, y + 0.48, w - 0.45, 0.22, detail, size=12, color="B8C7D0")
    line(slide, 10.45, 2.21, 10.45, 2.62, color="C4CBFF", width=2)
    line(slide, 10.45, 3.5, 10.45, 3.91, color="C4CBFF", width=2)
    text(slide, 8.55, 5.27, 3.7, 0.9, "Separate question\nWhat can same-trial telemetry support?", size=15, color=WHITE, bold=True)
    text(slide, 8.55, 6.28, 3.7, 0.3, "Observation  ≠  authorization", size=12, color="C4CBFF")
    return slide


def add_toy_seed_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 2, "01  |  Motivation", "Toy example 1: a seed is a starting position", "Same parser, same time budget; the initial structure can change how quickly useful code is reached.", "Illustrative toy example only; not a measured result or a specific paper input.")
    pill(slide, 0.68, 1.87, 1.55, "ILLUSTRATIVE ONLY", AMBER_LIGHT, "8E6418")
    text(slide, 0.68, 2.35, 5.45, 0.34, "A  |  Minimal / truncated seed", size=18, color=INK, bold=True)
    text(slide, 6.88, 2.35, 5.45, 0.34, "B  |  Structured message seed", size=18, color=INK, bold=True)

    # Left path
    rect(slide, 0.68, 2.95, 5.45, 0.72, WHITE, line=MIST, radius=True)
    text(slide, 0.9, 3.11, 5.0, 0.31, "[header bytes]  +  missing payload", size=14, color=SLATE, font="Aptos Mono")
    node(slide, 0.68, 4.04, 1.43, 0.86, "Header", "recognized", fill=TEAL_LIGHT)
    node(slide, 2.58, 4.04, 1.43, 0.86, "Length", "truncated", fill=CORAL_LIGHT, accent=CORAL)
    node(slide, 4.48, 4.04, 1.65, 0.86, "Parser", "rejects early", fill=CORAL_LIGHT, accent=CORAL)
    line(slide, 2.14, 4.47, 2.5, 4.47, GREY)
    line(slide, 4.04, 4.47, 4.4, 4.47, GREY)
    text(slide, 0.68, 5.25, 5.42, 0.56, "Toy outcome: little payload logic is exercised before rejection.", size=12, color=SLATE)

    # Right path
    rect(slide, 6.88, 2.95, 5.45, 0.72, WHITE, line=MIST, radius=True)
    text(slide, 7.1, 3.11, 5.0, 0.31, "[header]  +  [message fields]  +  [IEs]", size=13, color=SLATE, font="Aptos Mono")
    node(slide, 6.88, 4.04, 1.43, 0.86, "Header", "recognized", fill=TEAL_LIGHT)
    node(slide, 8.58, 4.04, 1.43, 0.86, "Message", "dispatched", fill=TEAL_LIGHT)
    node(slide, 10.28, 4.04, 2.05, 0.86, "IE parser", "deeper checks", fill=TEAL_LIGHT)
    line(slide, 8.34, 4.47, 8.5, 4.47, TEAL)
    line(slide, 10.04, 4.47, 10.2, 4.47, TEAL)
    text(slide, 6.88, 5.25, 5.42, 0.56, "Toy outcome: a useful seed may begin closer to deeper decoding.", size=12, color=SLATE)
    rect(slide, 0.68, 6.12, 11.65, 0.56, INK, radius=True)
    text(slide, 0.9, 6.25, 11.2, 0.28, "Research question: does that structural head start persist across matched AFL++ runs?", size=13, color=WHITE, bold=True)
    return slide


def add_toy_attribution_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 3, "01  |  Motivation", "Toy example 2: parser coverage is not service impact", "A local decoder outcome and a live-core outcome are different evidence layers.", "Illustrative toy example only; it does not describe a confirmed fault in this study.")
    pill(slide, 0.68, 1.88, 1.55, "ILLUSTRATIVE ONLY", AMBER_LIGHT, "8E6418")
    # Offline lane
    text(slide, 0.68, 2.45, 2.5, 0.28, "OFFLINE PARSER TEST", size=12, color=TEAL, bold=True)
    node(slide, 0.68, 2.9, 2.25, 1.02, "Candidate bytes", "one saved input", WHITE, TEAL)
    node(slide, 3.72, 2.9, 2.25, 1.02, "ParseGMM", "accept / reject / panic", WHITE, AMBER)
    node(slide, 6.76, 2.9, 2.25, 1.02, "Observed", "edges + parser result", WHITE, TEAL)
    line(slide, 2.98, 3.41, 3.63, 3.41, SLATE)
    line(slide, 6.02, 3.41, 6.67, 3.41, SLATE)
    text(slide, 9.36, 3.02, 2.85, 0.72, "Supports a claim about this parser invocation.", size=13, color=INK, bold=True)

    line(slide, 0.68, 4.34, 12.33, 4.34, MIST)
    text(slide, 0.68, 4.62, 3.4, 0.28, "LIVE-CORE ATTRIBUTION GATES", size=12, color=CORAL, bold=True)
    node(slide, 0.68, 5.05, 3.2, 1.02, "Verified baseline", "normal registration succeeds", WHITE, TEAL)
    node(slide, 5.05, 5.05, 3.2, 1.02, "Same-trial telemetry", "Linux + SBI; PFCP if relevant", WHITE, AMBER)
    node(slide, 9.42, 5.05, 2.9, 1.02, "Analyst review", "evidence before conclusion", WHITE, CORAL)
    line(slide, 3.94, 5.56, 4.96, 5.56, SLATE)
    line(slide, 8.31, 5.56, 9.33, 5.56, SLATE)
    text(slide, 0.68, 6.4, 11.8, 0.29, "Without these gates, the correct conclusion is inconclusive, not “the seed caused an outage.”", size=13, color=INK, bold=True)
    return slide


def add_design_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 4, "02  |  Study design", "A paired experiment isolates the starting corpus", "Within each pair, the initial corpus changes; the parser, AFL++ seed, and 600-second budget stay matched.")
    # Study grid
    labels = [
        (0.68, 2.02, "2", "LLMs", "Llama 3.2 3B\nQwen 2.5 Coder 7B", TEAL),
        (3.77, 2.02, "2", "parsers", "ParseGMM\nParseGSM", AMBER),
        (6.86, 2.02, "5", "paired reps", "per model-parser cell", "78A6B8"),
        (9.95, 2.02, "2", "seed arms", "conventional\nLLM-generated", CORAL),
    ]
    for x, y, number, label, detail, accent in labels:
        rect(slide, x, y, 2.7, 1.58, WHITE, line=MIST, radius=True)
        text(slide, x + 0.18, y + 0.1, 0.9, 0.58, number, size=34, color=accent, bold=True, font=FONT_HEAD)
        text(slide, x + 1.1, y + 0.22, 1.4, 0.32, label, size=15, color=INK, bold=True)
        text(slide, x + 0.18, y + 0.86, 2.3, 0.58, detail, size=12, color=SLATE)
    text(slide, 0.68, 3.91, 11.75, 0.48, "2 x 2 x 5 x 2 = 40 AFL++ runs  |  20 matched pairs  |  600 seconds per run", size=18, color=INK, bold=True)
    line(slide, 0.68, 4.58, 12.32, 4.58, MIST)
    # Evidence strip
    facts = [
        (0.68, "257,824", "total executions"),
        (4.72, "4,201", "time-series samples"),
        (8.76, "2 parsers", "reported separately"),
    ]
    for x, value, label in facts:
        text(slide, x, 4.93, 3.1, 0.56, value, size=25, color=TEAL, bold=True, font=FONT_HEAD)
        text(slide, x, 5.55, 3.2, 0.3, label, size=12, color=SLATE)
    rect(slide, 0.68, 6.12, 11.64, 0.54, AMBER_LIGHT, radius=True)
    text(slide, 0.9, 6.25, 11.2, 0.27, "Interpretation unit: the matched pair, not individual executions or plot samples.", size=12, color="765317", bold=True)
    return slide


def add_pipeline_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 5, "02  |  Method", "The model proposes; a deterministic builder creates bytes", "The comparison evaluates the accepted starting corpora after construction and filtering.")
    # parallel arms
    text(slide, 0.68, 2.0, 2.0, 0.25, "CONVENTIONAL ARM", size=12, color=SLATE, bold=True)
    text(slide, 0.68, 3.43, 2.0, 0.25, "LLM ARM", size=12, color=TEAL, bold=True)
    node(slide, 0.68, 2.35, 2.4, 0.78, "Curated seeds", "synthetic NAS inputs", WHITE, SLATE)
    node(slide, 0.68, 3.78, 2.4, 0.78, "Model output", "structured JSON specs", WHITE, TEAL)
    node(slide, 3.85, 3.78, 2.4, 0.78, "Go builder", "free5GC NAS types", WHITE, AMBER)
    node(slide, 7.02, 3.05, 2.4, 0.95, "Preflight checks", "schema, size, EPD,\ndeduplication", WHITE, "78A6B8")
    node(slide, 10.18, 3.05, 2.15, 0.95, "AFL++ QEMU", "ParseGMM / ParseGSM", WHITE, CORAL)
    line(slide, 3.16, 2.74, 4.02, 2.74, SLATE)
    line(slide, 3.16, 4.17, 3.76, 4.17, TEAL)
    line(slide, 6.34, 4.17, 6.72, 4.17, TEAL)
    line(slide, 9.48, 3.52, 10.08, 3.52, SLATE)
    # converge both corpora into the same check stage
    line(slide, 4.02, 2.74, 6.55, 2.74, SLATE)
    line(slide, 6.55, 2.74, 6.55, 3.3, SLATE)
    line(slide, 6.55, 3.3, 6.9, 3.3, SLATE)
    line(slide, 6.72, 4.17, 6.72, 3.78, TEAL)
    text(slide, 0.68, 5.2, 11.6, 0.4, "Only the seed corpus differs within a matched pair; binary, harness, timeout, memory cap, and AFL RNG seed are held constant.", size=12, color=INK, bold=True)
    rect(slide, 0.68, 5.88, 11.64, 0.76, INK, radius=True)
    text(slide, 0.92, 6.06, 11.1, 0.4, "LLMs: llama3.2:3b and qwen2.5-coder:7b, served locally with Ollama.", size=13, color=WHITE, bold=True)
    return slide


def add_results_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 6, "03  |  Results", "Before / after: replacing the starting corpus was not a universal win", "Same parser and matched AFL++ setup. “Before” is conventional seeds; “after” is LLM-generated seeds.", "Source: paper Table 5. Arm medians and median of paired differences are distinct statistics.")
    x0 = 0.68
    y0 = 2.03
    widths = [1.65, 1.65, 2.1, 2.1, 2.4]
    headers = ["Model", "Parser", "BEFORE\nConventional", "AFTER\nLLM corpus", "Paired median\ndelta (edges)"]
    xs = [x0]
    for width in widths[:-1]:
        xs.append(xs[-1] + width)
    rect(slide, x0, y0, sum(widths), 0.74, INK, radius=True)
    for x, w, label in zip(xs, widths, headers):
        text(slide, x + 0.12, y0 + 0.12, w - 0.2, 0.51, label, size=12, color=WHITE, bold=True, valign=MSO_ANCHOR.MIDDLE)
    rows = [
        ("Llama", "GMM", "2,093", "2,185", "+76", TEAL, TEAL_LIGHT),
        ("Llama", "GSM", "1,522", "1,410", "-137", CORAL, CORAL_LIGHT),
        ("Qwen", "GMM", "2,338", "2,280", "-76", CORAL, CORAL_LIGHT),
        ("Qwen", "GSM", "1,653", "1,444", "-170", CORAL, CORAL_LIGHT),
    ]
    for row_index, row in enumerate(rows):
        y = y0 + 0.85 + row_index * 0.76
        model, parser_name, before, after, delta, accent, tint = row
        rect(slide, x0, y, sum(widths), 0.66, WHITE if row_index % 2 == 0 else "F0F4F5", radius=True)
        values = [model, parser_name, before, after, delta]
        for col, (x, w, value) in enumerate(zip(xs, widths, values)):
            color = accent if col == 4 else INK
            weight = col in (0, 4)
            text(slide, x + 0.13, y + 0.12, w - 0.24, 0.39, value, size=15 if col != 1 else 13, color=color, bold=weight, valign=MSO_ANCHOR.MIDDLE)
        rect(slide, xs[4] + 0.04, y + 0.08, widths[4] - 0.14, 0.48, tint, radius=True)
        text(slide, xs[4] + 0.16, y + 0.15, widths[4] - 0.38, 0.3, delta, size=16, color=accent, bold=True, align=PP_ALIGN.CENTER, valign=MSO_ANCHOR.MIDDLE)
    rect(slide, 0.68, 6.18, 11.65, 0.56, AMBER_LIGHT, radius=True)
    text(slide, 0.9, 6.3, 11.2, 0.28, "Only Llama–GMM improved; the other three model–parser comparisons favored conventional seeds.", size=12, color="765317", bold=True)
    return slide


def add_toy_median_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 7, "03  |  How to read the metric", "Toy calculation: compare within each matched pair", "This is why the paper reports paired differences rather than subtracting two unrelated averages.", "Illustrative arithmetic only; values below are invented and are not study results.")
    pill(slide, 0.68, 1.87, 1.55, "ILLUSTRATIVE ONLY", AMBER_LIGHT, "8E6418")
    x0, y0 = 0.8, 2.5
    colx = [0.8, 2.55, 4.4, 6.45, 8.6]
    labels = ["Pair", "Before\nconventional", "After\nLLM corpus", "After - before", "Interpretation"]
    widths = [1.3, 1.5, 1.5, 1.6, 3.6]
    for x, w, label in zip(colx, widths, labels):
        text(slide, x, y0, w, 0.48, label, size=12, color=SLATE, bold=True)
    toy_rows = [
        ("1", "100", "92", "-8", "LLM lower"),
        ("2", "110", "115", "+5", "LLM higher"),
        ("3", "125", "128", "+3", "LLM higher"),
        ("4", "115", "113", "-2", "LLM lower"),
        ("5", "130", "141", "+11", "LLM higher"),
    ]
    for index, row in enumerate(toy_rows):
        y = 3.15 + index * 0.48
        if index % 2 == 0:
            rect(slide, 0.72, y - 0.03, 11.35, 0.43, WHITE, radius=True)
        for x, w, value in zip(colx, widths, row):
            text(slide, x, y + 0.02, w, 0.3, value, size=12, color=INK, bold=(x == 0.8 or x == 6.45))
    rect(slide, 0.72, 5.78, 11.35, 0.72, TEAL_LIGHT, radius=True)
    text(slide, 0.98, 5.92, 10.8, 0.42, "Sort pair deltas: -8, -2, +3, +5, +11   ->   median paired change = +3 edges", size=15, color=TEAL, bold=True)
    text(slide, 0.8, 6.62, 11.1, 0.22, "Toy data are for metric intuition only; paper results are on the preceding slide.", size=11, color=GREY, italic=True)
    return slide


def add_trajectory_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 8, "03  |  Results", "A positive endpoint median did not mean a consistent trajectory win", "For Llama–GMM, coverage accumulated over time varied substantially between the five matched repetitions.", "Source: paper Section 5.1; range is across five paired AUC contrasts.")
    # Range chart from -200k to +100k
    plot_x, plot_y, plot_w = 1.25, 3.15, 10.5
    zero_x = plot_x + plot_w * (200 / 300)
    left = -174661
    right = 72161.5
    median = 14124.5
    sx = lambda value: plot_x + plot_w * ((value + 200000) / 300000)
    line(slide, plot_x, plot_y, plot_x + plot_w, plot_y, MIST, 5)
    line(slide, zero_x, plot_y - 0.54, zero_x, plot_y + 0.7, INK, 1.5)
    line(slide, sx(left), plot_y, sx(right), plot_y, TEAL, 5)
    dot = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(sx(median) - 0.11), Inches(plot_y - 0.11), Inches(0.22), Inches(0.22))
    dot.fill.solid()
    dot.fill.fore_color.rgb = rgb(AMBER)
    dot.line.fill.background()
    text(slide, sx(left) - 0.62, 2.4, 1.6, 0.38, "-174,661", size=13, color=CORAL, bold=True, align=PP_ALIGN.CENTER)
    text(slide, sx(right) - 0.58, 2.4, 1.55, 0.38, "+72,161.5", size=13, color=TEAL, bold=True, align=PP_ALIGN.CENTER)
    text(slide, sx(median) - 0.62, 3.55, 1.65, 0.34, "median +14,124.5", size=12, color="8E6418", bold=True, align=PP_ALIGN.CENTER)
    text(slide, plot_x - 0.1, 4.1, 1.0, 0.25, "-200k", size=11, color=GREY)
    text(slide, zero_x - 0.18, 4.1, 0.7, 0.25, "0", size=11, color=GREY, align=PP_ALIGN.CENTER)
    text(slide, plot_x + plot_w - 0.55, 4.1, 0.9, 0.25, "+100k", size=11, color=GREY, align=PP_ALIGN.RIGHT)
    text(slide, 0.68, 4.7, 5.35, 0.72, "+14,124.5 edge-seconds\nabout +23.5 mean edges over 600 seconds", size=16, color=INK, bold=True)
    text(slide, 6.62, 4.7, 5.7, 0.72, "The range crosses zero. Some conventional-seed runs gained coverage earlier.", size=14, color=SLATE, bold=True)
    rect(slide, 0.68, 5.85, 11.64, 0.72, AMBER_LIGHT, radius=True)
    text(slide, 0.92, 6.0, 11.1, 0.4, "QEMU stability warnings and Go runtime edges further limit what a small edge-count difference can establish.", size=12, color="765317", bold=True)
    return slide


def add_evidence_boundary_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 9, "04  |  Evidence boundary", "What the study supports - and what it does not", "Keep parser-level findings separate from operational network claims.")
    rect(slide, 0.68, 2.02, 5.55, 3.95, WHITE, line=MIST, radius=True)
    pill(slide, 0.96, 2.28, 1.72, "OBSERVED OFFLINE", TEAL_LIGHT, TEAL)
    text(slide, 0.96, 2.83, 4.95, 0.45, "Parser-level evidence", size=21, color=INK, bold=True, font=FONT_HEAD)
    facts = [
        "40 AFL++ runs; 257,824 executions",
        "0 recorded crashes, hangs, or timeouts",
        "4 malformed-length acceptances retained for review",
        "QEMU/core-dump behavior leaves crash capture uncertain",
    ]
    for index, fact in enumerate(facts):
        text(slide, 1.0, 3.48 + index * 0.52, 4.9, 0.4, f"{index + 1:02d}   {fact}", size=12, color=SLATE)

    rect(slide, 6.62, 2.02, 5.7, 3.95, WHITE, line=MIST, radius=True)
    pill(slide, 6.9, 2.28, 1.72, "NOT ESTABLISHED", CORAL_LIGHT, CORAL)
    text(slide, 6.9, 2.83, 5.0, 0.45, "Live-network attribution", size=21, color=INK, bold=True, font=FONT_HEAD)
    text(slide, 6.94, 3.5, 4.95, 1.3, "The replay reached NG Setup, then the subscription request returned HTTP 404 and registration ended with cause 22.", size=13, color=SLATE)
    line(slide, 6.94, 4.9, 11.92, 4.9, MIST)
    text(slide, 6.94, 5.12, 4.95, 0.63, "No verified normal-registration baseline or synchronized same-trial telemetry: the candidate input cannot be blamed.", size=12, color=CORAL, bold=True)
    text(slide, 0.7, 6.35, 11.5, 0.36, "Component tests (telemetry, pilot classification, setting restoration) were separate studies, not end-to-end NAS detection.", size=12, color=INK, bold=True)
    return slide


def add_recommendations_slide(prs):
    slide = new_slide(prs)
    chrome(slide, 10, "05  |  Maintainer takeaways", "Treat LLM seeds as candidates, not replacements", "A prudent workflow keeps a conventional anchor and evaluates each parser separately.")
    recommendations = [
        ("01", "Keep the conventional suite", "Retain parser-specific curated seeds as a stable regression baseline.", TEAL),
        ("02", "Augment before replacing", "Test whether model-generated inputs add value alongside known-good seeds.", AMBER),
        ("03", "Verify outside QEMU", "Replay suspicious queue inputs through a native Go harness; inspect panic and assertion behavior.", CORAL),
        ("04", "Preserve byte lineage", "Archive raw model specs, accepted bytes, hashes, builder revision, and run configuration.", "78A6B8"),
    ]
    for index, (number, heading, detail, accent) in enumerate(recommendations):
        y = 2.02 + index * 1.03
        text(slide, 0.72, y + 0.1, 0.72, 0.44, number, size=22, color=accent, bold=True, font=FONT_HEAD)
        text(slide, 1.7, y + 0.06, 3.0, 0.34, heading, size=15, color=INK, bold=True)
        text(slide, 4.72, y + 0.07, 7.35, 0.55, detail, size=12, color=SLATE)
        if index < len(recommendations) - 1:
            line(slide, 1.7, y + 0.82, 12.1, y + 0.82, MIST)
    rect(slide, 0.72, 6.32, 11.55, 0.46, INK, radius=True)
    text(slide, 0.94, 6.42, 11.1, 0.24, "Coverage is a test signal. Operational claims require a verified fixture and linked evidence.", size=12, color=WHITE, bold=True)
    return slide


def add_qr_slide(prs):
    slide = new_slide(prs, INK)
    text(slide, 0.78, 0.58, 5.1, 0.25, "FREE5GC CASE STUDY  |  QUESTIONS", size=12, color="C4CBFF", bold=True)
    text(slide, 0.78, 1.22, 6.5, 1.0, "Explore the study\nand its evidence", size=29, color=WHITE, bold=True, font=FONT_HEAD)
    text(slide, 0.82, 2.68, 6.0, 0.9, "Open the companion research microsite for the paired seed comparison, illustrative examples, numerical results, and limits on network-level attribution.", size=15, color="C6D3DA")
    line(slide, 0.82, 3.92, 6.35, 3.92, color="3D5A6D", width=1)
    text(slide, 0.82, 4.22, 6.0, 0.54, "Scan to view the study page. The QR becomes publicly reachable after the GitHub Pages workflow is enabled and deployed.", size=12, color="AFC2CB")
    text(slide, 0.82, 6.67, 6.3, 0.28, "haochenq-moss.github.io/free5gc-NAS-parser-fuzzing-research", size=10, color="C4CBFF", bold=True)

    qr_path = _qr_temp_file(QR_URL)
    rect(slide, 7.77, 1.12, 3.96, 3.96, WHITE, radius=True)
    try:
        picture = slide.shapes.add_picture(str(qr_path), Inches(8.0), Inches(1.35), width=Inches(3.5), height=Inches(3.5))
        picture.click_action.hyperlink.address = QR_URL
    finally:
        qr_path.unlink(missing_ok=True)
    text(slide, 7.72, 5.28, 4.05, 0.34, "SCAN TO OPEN THE PROJECT", size=12, color="C4CBFF", bold=True, align=PP_ALIGN.CENTER)
    text(slide, 7.72, 5.78, 4.05, 0.52, "GitHub Pages - companion study site", size=11, color=WHITE, align=PP_ALIGN.CENTER)
    return slide


def _qr_temp_file(url):
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_H, box_size=12, border=4)
    qr.add_data(url)
    qr.make(fit=True)
    image = qr.make_image(fill_color=f"#{INK}", back_color=f"#{WHITE}")
    handle = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
    path = Path(handle.name)
    handle.close()
    image.save(path)
    return path


def build_deck():
    prs = Presentation()
    prs.slide_width = Inches(WIDTH)
    prs.slide_height = Inches(HEIGHT)
    prs.core_properties.title = "LLM-Assisted Fuzzing and Network Anomaly Analysis for 5G Core"
    prs.core_properties.subject = "Conference introduction to the free5GC case study"
    prs.core_properties.author = "Haochen Qin; Jun Wei Tan; Chee Wei Tan"

    add_title_slide(prs)
    add_toy_seed_slide(prs)
    add_toy_attribution_slide(prs)
    add_design_slide(prs)
    add_pipeline_slide(prs)
    add_results_slide(prs)
    add_toy_median_slide(prs)
    add_trajectory_slide(prs)
    add_evidence_boundary_slide(prs)
    add_recommendations_slide(prs)
    add_qr_slide(prs)

    prs.save(OUTPUT)
    print(f"Created {len(prs.slides)} slides: {OUTPUT}")


if __name__ == "__main__":
    build_deck()