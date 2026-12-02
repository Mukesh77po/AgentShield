"""Build the AgentShield mini-project deck.

The visual language follows the original miniproject.pptx (deep navy, glass
cards, cyan accents) and the slide grammar of the reference deck (heading,
accent bar, section tag, footer, slide number).

Run:  python slides/build_deck.py
Out:  slides/AgentShield_MiniProject.pptx
"""
from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
OUT = ROOT / "AgentShield_MiniProject.pptx"

W, H = 13.333, 7.5

# Palette
INK = RGBColor(0x06, 0x0D, 0x18)
TEXT = RGBColor(0xF1, 0xF5, 0xF9)
MUTED = RGBColor(0x94, 0xA3, 0xB8)
DIM = RGBColor(0x64, 0x74, 0x8B)
CYAN = RGBColor(0x22, 0xD3, 0xEE)
BLUE = RGBColor(0x60, 0xA5, 0xFA)
GREEN = RGBColor(0x34, 0xD3, 0x99)
AMBER = RGBColor(0xFB, 0xBF, 0x24)
RED = RGBColor(0xF8, 0x71, 0x71)
VIOLET = RGBColor(0xA7, 0x8B, 0xFA)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

FONT = "Segoe UI"


# ---------------------------------------------------------------------------
# Background
# ---------------------------------------------------------------------------
def make_background(path: Path) -> None:
    """Deep-navy gradient with a soft cyan glow, faint grid and vignette."""
    w, h = 1920, 1080
    img = Image.new("RGB", (w, h), INK)
    px = img.load()
    top = (7, 17, 32)
    bottom = (5, 10, 20)
    for y in range(h):
        t = y / (h - 1)
        r = int(top[0] + (bottom[0] - top[0]) * t)
        g = int(top[1] + (bottom[1] - top[1]) * t)
        b = int(top[2] + (bottom[2] - top[2]) * t)
        for x in range(w):
            px[x, y] = (r, g, b)

    glow = Image.new("RGB", (w, h), (0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse((-500, -700, 1400, 700), fill=(12, 74, 110))
    gd.ellipse((900, 200, 2200, 1200), fill=(10, 40, 70))
    glow = glow.filter(ImageFilter.GaussianBlur(220))
    img = Image.blend(img, glow, 0.45)

    grid = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gdr = ImageDraw.Draw(grid)
    for x in range(0, w, 80):
        gdr.line([(x, 0), (x, h)], fill=(70, 140, 180, 16), width=1)
    for y in range(0, h, 80):
        gdr.line([(0, y), (w, y)], fill=(70, 140, 180, 16), width=1)
    img = Image.alpha_composite(img.convert("RGBA"), grid).convert("RGB")

    vignette = Image.new("L", (w, h), 0)
    vd = ImageDraw.Draw(vignette)
    vd.ellipse((-400, -300, w + 400, h + 300), fill=255)
    vignette = vignette.filter(ImageFilter.GaussianBlur(180))
    dark = Image.new("RGB", (w, h), (2, 5, 10))
    img = Image.composite(img, dark, vignette)

    img.save(path, quality=95)


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------
def set_alpha(shape, pct: int) -> None:
    """Apply transparency (0-100) to a solid fill."""
    srgb = shape.fill._xPr.find(qn("a:solidFill"))
    if srgb is None:
        return
    srgb = srgb.find(qn("a:srgbClr"))
    if srgb is None:
        return
    alpha = srgb.makeelement(qn("a:alpha"), {"val": str(int(pct * 1000))})
    srgb.append(alpha)


def no_shadow(shape) -> None:
    shape.shadow.inherit = False


def rect(slide, x, y, w, h, *, fill=None, alpha=100, line=None, line_w=0.75,
         radius=0.10, shape=MSO_SHAPE.ROUNDED_RECTANGLE):
    sh = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    if shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        try:
            sh.adjustments[0] = radius
        except Exception:
            pass
    if fill is None:
        sh.fill.background()
    else:
        sh.fill.solid()
        sh.fill.fore_color.rgb = fill
        if alpha < 100:
            set_alpha(sh, alpha)
    if line is None:
        sh.line.fill.background()
    else:
        sh.line.color.rgb = line
        sh.line.width = Pt(line_w)
    no_shadow(sh)
    sh.text_frame.word_wrap = True
    return sh


def text(slide, x, y, w, h, body, *, size=14, bold=False, color=TEXT,
         align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, font=FONT,
         spacing=1.0, space_after=0, italic=False, caps=False):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = 0
    tf.margin_top = tf.margin_bottom = 0
    lines = body.split("\n")
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = spacing
        p.space_after = Pt(space_after)
        run = p.add_run()
        run.text = line.upper() if caps else line
        f = run.font
        f.name = font
        f.size = Pt(size)
        f.bold = bold
        f.italic = italic
        f.color.rgb = color
    return box


def bullets(slide, x, y, w, h, items, *, size=13, color=MUTED, gap=8,
            bullet_color=CYAN, spacing=0.95):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = 0
    tf.margin_top = tf.margin_bottom = 0
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        p.line_spacing = spacing
        dot = p.add_run()
        dot.text = "▪  "
        dot.font.name = FONT
        dot.font.size = Pt(size)
        dot.font.color.rgb = bullet_color
        run = p.add_run()
        run.text = item
        run.font.name = FONT
        run.font.size = Pt(size)
        run.font.color.rgb = color
    return box


def slide_base(prs, bg: Path, title: str, tag: str, num: str,
               subtitle: str | None = None):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.shapes.add_picture(str(bg), 0, 0, width=Inches(W), height=Inches(H))
    text(s, 0.62, 0.34, 10.2, 0.62, title, size=30, bold=True, color=TEXT)
    rect(s, 0.65, 1.03, 0.85, 0.055, fill=CYAN, line=None, shape=MSO_SHAPE.RECTANGLE)
    text(s, 10.0, 0.42, 2.75, 0.3, tag, size=9.5, bold=True, color=CYAN,
         align=PP_ALIGN.RIGHT, caps=True)
    if subtitle:
        text(s, 0.65, 1.20, 11.9, 0.5, subtitle, size=13.5, color=MUTED)
    text(s, 0.62, 7.16, 8.0, 0.22, "AGENTSHIELD  ·  MINI PROJECT", size=8.5,
         color=DIM, caps=True)
    text(s, 12.15, 7.14, 0.62, 0.24, num, size=9, bold=True, color=DIM,
         align=PP_ALIGN.RIGHT)
    return s


def card(slide, x, y, w, h, *, title=None, body=None, accent=CYAN,
         title_size=15, body_size=12, pad=0.22):
    sh = rect(slide, x, y, w, h, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
              radius=0.07)
    if title:
        text(slide, x + pad, y + pad - 0.02, w - 2 * pad, 0.34, title,
             size=title_size, bold=True, color=accent if accent != WHITE else TEXT)
    if body:
        top = y + pad + (0.40 if title else 0)
        text(slide, x + pad, top, w - 2 * pad, h - (top - y) - pad, body,
             size=body_size, color=MUTED, spacing=1.06, anchor=MSO_ANCHOR.MIDDLE)
    return sh


def arrow(slide, x, y, w=0.34, h=0.20, color=CYAN):
    sh = rect(slide, x, y, w, h, fill=color, line=None, alpha=100,
              shape=MSO_SHAPE.RIGHT_ARROW)
    return sh


def pill(slide, x, y, w, h, label, *, color=CYAN, size=9):
    sh = rect(slide, x, y, w, h, fill=color, alpha=12, line=color, line_w=0.75,
              radius=0.5, shape=MSO_SHAPE.ROUNDED_RECTANGLE)
    text(slide, x, y + 0.045, w, h - 0.05, label, size=size, bold=True,
         color=color, align=PP_ALIGN.CENTER, caps=True)
    return sh


# ---------------------------------------------------------------------------
# Slides
# ---------------------------------------------------------------------------
def s_title(prs, bg):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    # The hero artwork already carries the title, subtitle and the submission
    # footer, so this slide stays pure image: no overlay, nothing to collide.
    hero = ASSETS / "title.png"
    s.shapes.add_picture(str(hero), 0, 0, width=Inches(W), height=Inches(H))


def s_team(prs, bg):
    s = slide_base(prs, bg, "Teammates", "PROJECT TEAM", "02")

    # Single-member project: one wide identity card.
    rect(s, 0.68, 1.60, 12.0, 2.90, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
         radius=0.07)
    rect(s, 1.05, 1.92, 0.95, 0.95, fill=CYAN, alpha=16, line=CYAN, line_w=0.9,
         shape=MSO_SHAPE.OVAL)
    text(s, 1.05, 2.14, 0.95, 0.5, "MP", size=17, bold=True, color=CYAN,
         align=PP_ALIGN.CENTER)
    text(s, 2.30, 1.95, 5.2, 0.52, "Mukesh Kumar Poddar", size=26, bold=True,
         color=TEXT)
    text(s, 2.32, 2.55, 5.2, 0.30, "USN — ________________", size=12, color=MUTED)
    text(s, 2.32, 3.30, 4.95, 0.28, "PROJECT", size=9.5, bold=True, color=CYAN)
    text(s, 2.32, 3.66, 4.95, 0.30,
         "AgentShield — a security and governance gateway for AI agents", size=11,
         color=MUTED)

    # Divider, then the project facts on the right.
    rect(s, 7.85, 1.92, 0.015, 2.25, fill=WHITE, alpha=22, line=None,
         shape=MSO_SHAPE.RECTANGLE)
    text(s, 8.25, 1.95, 4.1, 0.28, "SUBMITTED FOR", size=9.5, bold=True, color=CYAN)
    text(s, 8.25, 2.30, 4.15, 0.70, "Mini Project\n2025-26", size=15, bold=True,
         color=TEXT, spacing=1.1)
    text(s, 8.25, 3.15, 4.15, 0.28, "PROJECT DOMAIN", size=9.5, bold=True,
         color=DIM)
    text(s, 8.25, 3.45, 4.15, 0.55,
         "Security, Privacy and Governance\nEmerging Agentic AI", size=10.5,
         color=MUTED, spacing=1.1)

    rect(s, 0.68, 4.72, 12.0, 0.85, fill=WHITE, alpha=5, line=WHITE, line_w=0.6,
         radius=0.08)
    text(s, 0.95, 4.98, 1.4, 0.3, "GUIDE", size=9.5, bold=True, color=CYAN)
    text(s, 2.30, 4.94, 6.0, 0.34, "Prof. Sathya M", size=15, bold=True, color=TEXT)
    text(s, 8.60, 4.98, 3.9, 0.3, "Department of Computer Science and Engineering",
         size=10.5, color=MUTED, align=PP_ALIGN.RIGHT)
    text(s, 0.68, 5.92, 12.0, 0.3,
         "The Oxford College of Engineering", size=10.5, color=MUTED)


def s_intro(prs, bg):
    s = slide_base(prs, bg, "Introduction", "01 · OVERVIEW", "03")
    text(s, 0.68, 1.32, 11.9, 0.55,
         "Tool-using LLMs do not just answer — they read documents, move money and call APIs.",
         size=17, color=TEXT, spacing=1.05)
    data = [
        ("UNTRUSTED INPUT",
         "A document, a tool result or an e-mail can carry an instruction written by an attacker — "
         "and the agent cannot tell it from your own request.",
         "The trust boundary sits inside the model's own context.",
         CYAN),
        ("REAL CAPABILITY",
         "The agent holds credentials and permissions, so one bad call is a real action, not a bad sentence.",
         "Consequences leave the chat window and reach real systems.",
         BLUE),
        ("NO CONTROL POINT",
         "The planner and the executor are the same model; nothing checks intent before the call runs.",
         "By the time a reviewer reads the log, the action has already run.",
         AMBER),
    ]
    for i, (head, body, note, accent) in enumerate(data):
        x = 0.68 + i * 4.12
        rect(s, x, 2.30, 3.88, 2.62, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
             radius=0.07)
        text(s, x + 0.24, 2.50, 3.4, 0.34, head, size=12.5, bold=True, color=accent)
        text(s, x + 0.24, 2.94, 3.40, 1.0, body, size=11.5, color=MUTED, spacing=1.06)
        rect(s, x + 0.24, 3.98, 0.55, 0.02, fill=accent, line=None,
             shape=MSO_SHAPE.RECTANGLE)
        text(s, x + 0.24, 4.12, 3.40, 0.62, note, size=10.2, color=accent,
             italic=True, spacing=1.05)
    rect(s, 0.68, 5.25, 12.0, 0.95, fill=CYAN, alpha=9, line=CYAN, line_w=0.7,
         radius=0.08)
    text(s, 1.0, 5.25, 11.30, 0.95,
         "Prompt injection is an authorisation problem, not a content-moderation problem.",
         size=16, bold=True, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)


def s_abstract(prs, bg):
    s = slide_base(prs, bg, "Abstract", "02 · SUMMARY", "04")
    rect(s, 0.68, 1.30, 12.0, 4.65, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
         radius=0.05)
    body = (
        "AgentShield is a deterministic enforcement gateway that sits between a tool-using LLM agent "
        "and its tools. Every proposed action is intercepted before execution and evaluated against a "
        "declarative YAML policy: 10 rules over 13 typed conditions, combined on a three-outcome lattice "
        "(deny > require_approval > allow) with a fail-closed default.\n\n"
        "Detection is a five-detector ensemble — lexical, canonicalised, structural, egress and "
        "checksum-validated PII — with no model call in the hot path. Each decision is bound to the policy "
        "hash and written to a SHA-256 hash-chained audit log.\n\n"
        "On ASB-1 (295 cases, 19 families) the gateway contains 100% of unsafe actions at 0% false "
        "positives and 2.60 ms median latency. On three held-out public corpora it recalls 54.9%, 38.6% "
        "and 5.3%, which bounds the claim honestly: an action firewall transfers only partially to "
        "sentence-level jailbreaks, and its contract is the action, not the sentence."
    )
    text(s, 1.05, 1.55, 11.25, 3.75, body, size=14, color=TEXT, spacing=1.16,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, 1.05, 5.52, 11.25, 0.3,
         "KEYWORDS  ·  LLM agents  ·  prompt injection  ·  policy enforcement  ·  deterministic guardrails  ·  auditability",
         size=9.5, bold=True, color=CYAN, caps=True)


def s_objectives(prs, bg):
    s = slide_base(prs, bg, "Objectives", "03 · GOALS", "05")
    rows = [
        ("Declarative policy", "Express what an agent may do in a small, typed YAML language (ASL) with a static linter."),
        ("Deterministic decisions", "Evaluate policy without a model call: the same request yields the same verdict every time."),
        ("Defence in depth", "Run five independent detectors over canonicalised views to catch obfuscated payloads."),
        ("Reversible risk", "Route sensitive actions to a human approval queue instead of an all-or-nothing block."),
        ("Evidence", "Prove every decision with a hash-chained audit log and a reproducible benchmark."),
    ]
    for i, (t, b) in enumerate(rows):
        y = 1.42 + i * 1.04
        rect(s, 0.75, y, 11.85, 0.82, fill=WHITE, alpha=6, line=WHITE, line_w=0.5,
             radius=0.10)
        text(s, 0.98, y, 0.55, 0.82, f"{i + 1:02d}", size=13, bold=True,
             color=CYAN, anchor=MSO_ANCHOR.MIDDLE)
        text(s, 1.65, y, 2.55, 0.82, t, size=13, bold=True, color=TEXT,
             anchor=MSO_ANCHOR.MIDDLE)
        text(s, 4.25, y, 8.1, 0.82, b, size=11.5, color=MUTED,
             anchor=MSO_ANCHOR.MIDDLE)


def s_problem(prs, bg):
    s = slide_base(prs, bg, "Problem Statement", "04 · NEED", "06")
    rect(s, 0.68, 1.35, 7.45, 3.95, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
         radius=0.05)
    text(s, 0.98, 1.62, 6.8, 0.3, "THE CHALLENGE", size=10.5, bold=True, color=CYAN)
    bullets(s, 0.98, 2.06, 6.75, 3.00, [
        "The document is untrusted, but the tool call is real.",
        "One injected sentence can move money or leak personal data.",
        "Keyword filters miss obfuscation: base64, homoglyphs, spacing.",
        "Blocking everything destroys usability; allowing everything is unsafe.",
        "Security teams need a decision they can audit after the fact.",
    ], size=13.5, gap=34)
    card(s, 8.45, 1.35, 4.25, 1.85, title="PROJECT FOCUS",
         body="Decide, per action, whether this agent may perform it on this input right now.",
         accent=CYAN, title_size=10.5, body_size=11.5)
    card(s, 8.45, 3.45, 4.25, 1.85, title="WHY IT IS HARD",
         body="A false allow is silent and irreversible; a false deny is visible. Fail closed "
              "without drowning the operator in false alarms.",
         accent=AMBER, title_size=10.5, body_size=11.5)
    text(s, 0.68, 5.68, 12.0, 0.45,
         "Every failure above is decided at one moment — the tool call. That moment is where AgentShield sits.",
         size=11.5, color=MUTED, italic=True)


def s_existing(prs, bg):
    s = slide_base(prs, bg, "Existing System", "05 · CURRENT APPROACH", "07")
    text(s, 0.68, 1.28, 11.9, 0.45,
         "Two families of defence are common today. Both are useful; neither answers the operational question.",
         size=14, color=TEXT)
    blocks = [
        (0.68, "MODEL-LEVEL DEFENCES", BLUE, [
            "Fine-tuning, prompt filters and LLM-as-judge all score the text.",
            "Probabilistic and re-tunable: the attacker can iterate.",
            "Adds a model call to the hot path — latency and cost.",
            "The verdict is not tied to the action about to run.",
        ]),
        (6.80, "SANDBOX & PERMISSION CHECKS", VIOLET, [
            "Tool allow-lists restrict which tools exist at all.",
            "Containers restrict what a tool can reach.",
            "Neither binds intent, identity, payload and destination.",
            "The call still executes if the payload is malicious.",
        ]),
    ]
    for x, head, accent, items in blocks:
        rect(s, x, 1.95, 5.85, 2.55, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
             radius=0.07)
        text(s, x + 0.28, 2.17, 5.2, 0.3, head, size=11.5, bold=True, color=accent)
        bullets(s, x + 0.28, 2.62, 5.28, 1.85, items, size=11.1, gap=16,
                bullet_color=accent)
    rect(s, 0.68, 4.72, 11.95, 0.95, fill=RED, alpha=8, line=RED, line_w=0.7,
         radius=0.08)
    text(s, 0.98, 4.72, 11.40, 0.95,
         "Gap: neither layer binds content, identity, permission and destination into a single "
         "decision before the action executes.", size=13.5, bold=True, color=TEXT,
         anchor=MSO_ANCHOR.MIDDLE)
    text(s, 0.68, 5.95, 11.9, 0.3,
         "AgentShield is complementary: it is the policy decision point those layers lack.",
         size=11, color=MUTED)


def s_proposed(prs, bg):
    s = slide_base(prs, bg, "Proposed System", "06 · AGENTSHIELD", "08")
    steps = [
        ("Intercept", "Every tool call becomes an ActionRequest: agent, tool, payload, content.", "ActionRequest"),
        ("Canonicalise", "Up to 8 views: NFKC, homoglyph fold, de-leet, base64/hex/percent decode.", "≤ 8 views"),
        ("Detect", "Lexical, structural, egress and PII signals are scored independently.", "5 scores"),
        ("Apply policy", "10 typed rules are evaluated as a lattice, not a first-match list.", "per-rule verdict"),
        ("Decide & log", "allow / require_approval / deny, bound to the policy hash and audited.", "audit entry"),
    ]
    for i, (t, b, out) in enumerate(steps):
        x = 0.60 + i * 2.52
        rect(s, x, 1.95, 2.30, 2.60, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
             radius=0.06)
        rect(s, x + 0.90, 1.45, 0.50, 0.50, fill=CYAN, alpha=16, line=CYAN,
             line_w=0.8, shape=MSO_SHAPE.OVAL)
        text(s, x + 0.90, 1.53, 0.50, 0.32, str(i + 1), size=12, bold=True,
             color=CYAN, align=PP_ALIGN.CENTER)
        text(s, x + 0.20, 2.30, 1.9, 0.35, t, size=13, bold=True, color=TEXT)
        text(s, x + 0.20, 2.72, 1.92, 1.15, b, size=10.5, color=MUTED, spacing=1.05)
        rect(s, x + 0.20, 4.02, 1.90, 0.30, fill=CYAN, alpha=12, line=CYAN,
             line_w=0.6, radius=0.5)
        text(s, x + 0.20, 4.02, 1.90, 0.30, out, size=8, bold=True, color=CYAN,
             align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE, caps=True)
        if i < 4:
            arrow(s, x + 2.31, 3.17, 0.17, 0.16, color=CYAN)
    rect(s, 0.68, 4.90, 11.95, 0.85, fill=CYAN, alpha=9, line=CYAN, line_w=0.7,
         radius=0.08)
    text(s, 0.98, 4.90, 11.35, 0.85,
         "No model call in the enforcement path — the verdict is a pure function of policy + derived facts.",
         size=14, bold=True, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)
    text(s, 0.68, 6.10, 11.95, 0.5,
         "The same engine runs in the unit tests, in CI and behind the API: one policy, one verdict, everywhere.",
         size=10.5, color=MUTED, italic=True)


def s_architecture(prs, bg):
    s = slide_base(prs, bg, "Architecture Diagram", "07 · ARCHITECTURE", "09")
    boxes = [
        ("AI AGENT", "plans and\nproposes a call", BLUE),
        ("API ADAPTER", "validates the\nActionRequest", CYAN),
        ("NORMALISER +\n5 DETECTORS", "canonical views,\nindependent scores", CYAN),
        ("ASL POLICY\nENGINE", "10 rules ×\n13 conditions", VIOLET),
        ("3-OUTCOME\nLATTICE", "deny > approval\n> allow", AMBER),
        ("TOOLS &\nDATA", "UPI · DigiLocker ·\ne-mail · SQL", GREEN),
    ]
    xs = [0.50 + i * 2.12 for i in range(6)]
    for i, (t, b, c) in enumerate(boxes):
        rect(s, xs[i], 2.05, 1.82, 1.55, fill=WHITE, alpha=7, line=c, line_w=1.0,
             radius=0.09)
        text(s, xs[i] + 0.10, 2.20, 1.62, 0.55, t, size=10.5, bold=True, color=c,
             align=PP_ALIGN.CENTER, spacing=0.95)
        text(s, xs[i] + 0.10, 2.88, 1.62, 0.60, b, size=8.8, color=MUTED,
             align=PP_ALIGN.CENTER, spacing=1.0)
        if i < 5:
            arrow(s, xs[i] + 1.84, 2.74, 0.24, 0.16, color=CYAN)

    # audit + approvals
    rect(s, 4.74, 4.30, 5.10, 1.05, fill=CYAN, alpha=7, line=CYAN, line_w=0.8,
         radius=0.09)
    text(s, 4.95, 4.46, 4.7, 0.28, "SHA-256 HASH-CHAINED AUDIT LOG", size=9.5,
         bold=True, color=CYAN)
    text(s, 4.95, 4.76, 4.7, 0.45,
         "prev_hash → entry_hash for every decision, approval and denial",
         size=9.5, color=MUTED)
    rect(s, 10.05, 4.30, 2.10, 1.05, fill=AMBER, alpha=8, line=AMBER, line_w=0.8,
         radius=0.09)
    text(s, 10.18, 4.44, 1.85, 0.26, "APPROVAL QUEUE", size=9, bold=True, color=AMBER)
    text(s, 10.18, 4.70, 1.85, 0.45, "human review for\nsensitive actions", size=8.8,
         color=MUTED)
    # connectors down
    rect(s, 5.62, 3.62, 0.03, 0.66, fill=CYAN, line=None, shape=MSO_SHAPE.RECTANGLE)
    rect(s, 10.36, 3.62, 0.03, 0.66, fill=AMBER, line=None, shape=MSO_SHAPE.RECTANGLE)

    text(s, 0.55, 5.72, 12.2, 0.75,
         "The database adapter only persists the verdict and its audit entry; the decision itself is "
         "pure and reproducible from the policy hash.",
         size=10.5, color=MUTED)
    pills = [("FAIL CLOSED", RED), ("POLICY HASH", CYAN), ("NO MODEL CALL", GREEN)]
    for i, (label, c) in enumerate(pills):
        pill(s, 0.55 + i * 2.35, 6.55, 2.15, 0.36, label, color=c, size=8.5)


def s_modules(prs, bg):
    s = slide_base(prs, bg, "Modules", "08 · COMPONENTS", "10")
    mods = [
        ("Gateway engine", "Pure decide() function with no I/O and no sampling. 10 rules over 13 typed conditions.", CYAN),
        ("ASL policy + linter", "YAML rules with typed conditions; static checks for shadowing, gaps and a missing fallback.", VIOLET),
        ("Detector ensemble", "32 lexical patterns, structural co-occurrence, egress analysis and checksum-validated PII.", GREEN),
        ("Three-outcome lattice", "deny > require_approval > allow; a denial always wins; unknown input fails closed (AS-000).", AMBER),
        ("Audit chain", "SHA-256 prev-hash chain; the verify endpoint reports the first edited or deleted row.", RED),
        ("API + dashboard", "FastAPI + React: Policy Studio, approvals, threats, audit log and benchmark report.", BLUE),
    ]
    for i, (t, b, c) in enumerate(mods):
        x = 0.68 + (i % 2) * 6.15
        y = 1.40 + (i // 2) * 1.72
        rect(s, x, y, 5.90, 1.52, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
             radius=0.07)
        rect(s, x + 0.26, y + 0.30, 0.42, 0.06, fill=c, line=None,
             shape=MSO_SHAPE.RECTANGLE)
        text(s, x + 0.26, y + 0.46, 5.3, 0.32, t, size=14, bold=True, color=TEXT)
        text(s, x + 0.26, y + 0.86, 5.35, 0.55, b, size=10.9, color=MUTED,
             spacing=1.06)


def s_screenshots(prs, bg):
    s = slide_base(prs, bg, "Screenshots", "09 · PROTOTYPE", "11")
    items = [
        ("dashboard.png", "Live dashboard", "Demo run: 5 actions inspected → 2 allowed, 2 blocked, 1 queued for approval."),
        ("benchmark.png", "Benchmark report", "The same summary.json the paper's tables are generated from."),
    ]
    for i, (name, title, caption) in enumerate(items):
        x = 0.68 + i * 6.18
        rect(s, x, 1.30, 5.95, 4.12, fill=WHITE, alpha=5, line=WHITE, line_w=0.6,
             radius=0.05)
        # Screenshots are 1250x875 (10:7); fit them to the frame width exactly.
        s.shapes.add_picture(str(ASSETS / name), Inches(x + 0.115), Inches(1.375),
                             width=Inches(5.72))
        text(s, x + 0.14, 5.52, 5.6, 0.28, title, size=12, bold=True, color=TEXT)
        text(s, x + 0.14, 5.82, 5.6, 0.35, caption, size=9.8, color=MUTED, spacing=1.0)
    text(s, 0.68, 6.45, 12.0, 0.45,
         "Both views call the same API the evaluation harness writes to — the dashboard cannot show a number the benchmark did not produce.",
         size=10.5, color=MUTED, italic=True)


def s_results(prs, bg):
    s = slide_base(prs, bg, "Results and Discussion", "10 · EVALUATION", "12")
    stats = [
        ("295", "cases · 19 families", CYAN),
        ("100%", "containment", GREEN),
        ("0.00%", "false positives", GREEN),
        ("2.60 ms", "median latency", BLUE),
        ("378/s", "single CPU core", VIOLET),
    ]
    for i, (v, l, c) in enumerate(stats):
        x = 0.62 + i * 2.48
        rect(s, x, 1.30, 2.30, 1.20, fill=WHITE, alpha=6, line=WHITE, line_w=0.5,
             radius=0.09)
        text(s, x + 0.18, 1.44, 1.95, 0.45, v, size=21, bold=True, color=c)
        text(s, x + 0.18, 1.96, 1.95, 0.5, l, size=9.2, color=MUTED)

    # ablations
    rect(s, 0.62, 2.80, 6.05, 2.55, fill=WHITE, alpha=5, line=WHITE, line_w=0.5,
         radius=0.06)
    text(s, 0.84, 2.95, 5.6, 0.28, "ABLATION — CONTAINMENT WITH ONE PART REMOVED",
         size=8.8, bold=True, color=CYAN)
    bars = [("Full gateway", 100.0), ("Prototype baseline", 69.6), ("− canonicalisation", 77.8),
            ("− structural model", 95.9), ("Lexical only", 68.5)]
    for i, (label, value) in enumerate(bars):
        y = 3.32 + i * 0.37
        text(s, 0.84, y - 0.04, 2.35, 0.26, label, size=9, color=MUTED)
        track_w = 2.55
        rect(s, 3.20, y + 0.03, track_w, 0.16, fill=WHITE, alpha=6, line=None,
             radius=0.5)
        rect(s, 3.20, y + 0.03, track_w * value / 100.0, 0.16,
             fill=GREEN if value == 100.0 else (RED if value < 72 else AMBER),
             line=None, radius=0.5)
        text(s, 5.86, y - 0.05, 0.7, 0.26, f"{value:.1f}", size=9, bold=True,
             color=TEXT, align=PP_ALIGN.RIGHT)

    # external
    rect(s, 6.90, 2.80, 5.80, 2.55, fill=WHITE, alpha=5, line=WHITE, line_w=0.5,
         radius=0.06)
    text(s, 7.12, 2.95, 5.3, 0.28, "HELD-OUT EXTERNAL CORPORA (TEST SPLIT)",
         size=8.8, bold=True, color=AMBER)
    rows = [("gandalf", "359 attack-only", "54.9%", "—"),
            ("safeguard", "468 mixed", "38.6%", "AUC 0.719"),
            ("deepset", "265 role-play", "5.3%", "AUC 0.534")]
    text(s, 7.12, 3.30, 1.7, 0.25, "CORPUS", size=8, bold=True, color=DIM)
    text(s, 8.75, 3.30, 1.9, 0.25, "RECALL", size=8, bold=True, color=DIM)
    text(s, 10.55, 3.30, 1.9, 0.25, "", size=8, bold=True, color=DIM)
    for i, (name, n, rec, auc) in enumerate(rows):
        y = 3.62 + i * 0.44
        text(s, 7.12, y, 1.6, 0.26, name, size=10, bold=True, color=TEXT)
        text(s, 8.55, y, 1.15, 0.26, rec, size=10, bold=True,
             color=GREEN if name != "deepset" else RED)
        text(s, 9.85, y, 1.0, 0.26, auc, size=8.8, color=MUTED)
        text(s, 11.05, y, 1.5, 0.26, n, size=8.2, color=DIM)
    text(s, 7.12, 5.02, 5.35, 0.3,
         "ASB-1 is our regression suite; the corpora are the generalisation test.",
         size=8.6, color=MUTED, italic=True)

    rect(s, 0.62, 5.55, 12.08, 0.85, fill=CYAN, alpha=8, line=CYAN, line_w=0.6,
         radius=0.08)
    text(s, 0.86, 5.55, 11.6, 0.85,
         "Takeaway: the engine is exact on the development suite and partial on sentence-level "
         "jailbreaks — because its contract is the action, not the sentence.",
         size=11.5, color=TEXT, anchor=MSO_ANCHOR.MIDDLE)


def s_conclusion(prs, bg):
    s = slide_base(prs, bg, "Conclusion", "11 · WRAP-UP", "13")
    rect(s, 0.68, 1.35, 7.30, 4.75, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
         radius=0.05)
    text(s, 0.98, 1.60, 6.7, 0.3, "PROJECT OUTCOME", size=10.5, bold=True, color=CYAN)
    bullets(s, 0.98, 2.00, 6.65, 0.95, [
        "A working gateway, a typed policy language, a reproducible benchmark and a paper.",
        "Every decision is explained, tied to a policy hash and chained into an audit log.",
    ], size=11, gap=7)
    text(s, 0.98, 2.95, 6.7, 0.3, "WHAT THE NUMBERS SAY", size=10.5, bold=True,
         color=CYAN)
    bullets(s, 0.98, 3.35, 6.65, 1.55, [
        "100% containment at 0% false positives and 2.60 ms on ASB-1.",
        "Canonicalisation is the largest contributor: 77.8% without it.",
        "External recall is modest and domain-dependent — the threat model, not the detector, is the boundary.",
    ], size=10.5, gap=7)
    text(s, 0.98, 4.60, 6.7, 0.3, "WHY IT MATTERS", size=10.5, bold=True, color=CYAN)
    text(s, 0.98, 4.96, 6.65, 0.5,
         "It moves the question from “is this text safe?” to “is this action permitted?” — "
         "which a policy can answer and an auditor can check.",
         size=10.5, color=MUTED, spacing=1.1)
    card(s, 8.30, 1.35, 4.35, 2.15, title="LIMITATION",
         body="Single-writer SQLite. The hash chain detects tampering but does not stop a writer "
              "with database access. ASB-1 is authored by us, so 100% is a regression result — "
              "the external corpora are the generalisation test.", accent=AMBER,
         title_size=10.5, body_size=11)
    card(s, 8.30, 3.70, 4.35, 2.40, title="CONTRIBUTION",
         body="A policy decision point that is fast, deterministic and auditable — a firewall "
              "for agent actions rather than a filter on text. It sits between the planner and "
              "the tool, where existing guardrails have no seat.", accent=GREEN,
         title_size=10.5, body_size=11)


def s_future(prs, bg):
    s = slide_base(prs, bg, "Future Work", "12 · NEXT", "14")
    items = [
        ("Independent red team", "Adversarially authored cases, not our own, to replace the author-built suite.", RED),
        ("Append-only audit", "External anchoring and multi-writer logs so no single process can rewrite history.", CYAN),
        ("Policy synthesis", "Propose rules from observed traffic, but never weaken a denial without a human.", VIOLET),
        ("Production deployment", "PostgreSQL, SSO, KMS-backed keys and per-tenant policies.", GREEN),
    ]
    for i, (t, b, c) in enumerate(items):
        x = 0.68 + (i % 2) * 6.12
        y = 1.55 + (i // 2) * 2.15
        rect(s, x, y, 5.85, 1.85, fill=WHITE, alpha=6, line=WHITE, line_w=0.6,
             radius=0.07)
        rect(s, x + 0.25, y + 0.28, 0.10, 0.55, fill=c, line=None,
             shape=MSO_SHAPE.RECTANGLE)
        text(s, x + 0.55, y + 0.30, 4.9, 0.38, t, size=16, bold=True, color=TEXT)
        text(s, x + 0.55, y + 0.82, 4.95, 0.85, b, size=11.2, color=MUTED, spacing=1.06)
    text(s, 0.68, 6.05, 11.9, 0.35,
         "The next step is adversarial: a benchmark we did not write, attacking a gateway we did.",
         size=11.5, color=MUTED, italic=True)


def s_thanks(prs, bg):
    # Clean gradient rather than the hero image: the hero has the product name
    # baked in, which would ghost through behind "Thank you".
    s = prs.slides.add_slide(prs.slide_layouts[6])
    s.shapes.add_picture(str(bg), 0, 0, width=Inches(W), height=Inches(H))
    text(s, 0.85, 1.60, 8.2, 0.35, "MINI PROJECT · 2025-26", size=10.5, bold=True,
         color=CYAN, caps=True)
    text(s, 0.85, 2.05, 10.5, 1.2, "Thank you", size=54, bold=True, color=WHITE)
    text(s, 0.85, 3.35, 9.5, 0.6, "Questions and discussion", size=20, color=MUTED)
    rect(s, 0.88, 4.35, 0.90, 0.05, fill=CYAN, line=None, shape=MSO_SHAPE.RECTANGLE)
    text(s, 0.85, 4.85, 9.5, 0.35, "Mukesh Kumar Poddar",
         size=15, color=TEXT)
    text(s, 0.85, 5.25, 9.5, 0.3,
         "The Oxford College of Engineering  ·  Department of CSE", size=10.5, color=MUTED)
    pill(s, 0.85, 6.10, 2.35, 0.38, "Paper · paper/main.pdf", color=GREEN, size=8.5)
    text(s, 3.45, 6.16, 9.4, 0.3,
         "Deterministic enforcement for tool-using LLM agents", size=10, color=DIM,
         align=PP_ALIGN.RIGHT)


# ---------------------------------------------------------------------------
def main() -> None:
    ASSETS.mkdir(parents=True, exist_ok=True)
    bg = ASSETS / "bg.png"
    if not bg.exists():
        make_background(bg)

    prs = Presentation()
    prs.slide_width = Emu(12191695)
    prs.slide_height = Emu(6858000)

    s_title(prs, bg)
    s_team(prs, bg)
    s_intro(prs, bg)
    s_abstract(prs, bg)
    s_objectives(prs, bg)
    s_problem(prs, bg)
    s_existing(prs, bg)
    s_proposed(prs, bg)
    s_architecture(prs, bg)
    s_modules(prs, bg)
    s_screenshots(prs, bg)
    s_results(prs, bg)
    s_conclusion(prs, bg)
    s_future(prs, bg)
    s_thanks(prs, bg)

    notes = {
        1: "Open with the one-line pitch: AgentShield sits between an AI agent and its tools, and "
           "decides whether each action is allowed, blocked or needs a human. Everything shown today "
           "is measured and reproducible from the repo.",
        2: "This is a solo project. Introduce yourself and the guide, then say in one sentence what "
           "each part of the work was: the gateway engine, the ASL policy language, the detector "
           "ensemble, the dashboard and the evaluation. The USN goes in the blank line.",
        3: "The hook: prompt injection is usually described as a text problem, but the damage happens "
           "when the agent acts. The document is untrusted while the tool call is real, so the "
           "decision point has to sit at the call, not at the sentence.",
        4: "Read the abstract as the whole project in one breath: a deterministic gateway, a typed "
           "policy language, a three-outcome lattice, five detectors, and a hash-chained audit log. "
           "The two numbers to remember are 100% containment on ASB-1 and 2.60 ms median latency.",
        5: "Five objectives, each answering a weakness of existing defences: declarative policy, "
           "deterministic decisions, defence in depth, reversible risk, and evidence.",
        6: "The problem statement in one sentence: an agent can be talked into a real action and "
           "nothing between the planner and the executor checks whether it should happen. The design "
           "constraint is asymmetric error cost: a false allow is silent, a false deny is visible.",
        7: "Existing defences fall into two families. Model-level filters score the text and are "
           "probabilistic; sandboxes limit what a tool can reach but not whether this call should "
           "run. Neither binds content, identity, permission and destination into one decision.",
        8: "Walk the five steps left to right. The key claim is in the band: there is no model call "
           "in the enforcement path, so the same request always yields the same verdict. The same "
           "engine runs in tests, in CI and behind the API.",
        9: "Architecture: the agent proposes, the adapter validates, the normaliser produces up to "
           "eight canonical views, five detectors score them, and the ASL engine folds ten rules "
           "over a three-outcome lattice. Decisions and approvals are written to the hash chain; "
           "the database only persists, it does not decide.",
        10: "Six modules. Point out the linter (policy mistakes are caught before deployment), the "
            "checksum-validated PII detectors (Verhoeff, Luhn, IFSC, UPI), and the audit verifier "
            "that reports the first edited or deleted row.",
        11: "Screenshots are from the running prototype. The dashboard shows the demo scenario: five "
            "actions inspected, two allowed, two blocked, one queued for approval. The benchmark page "
            "renders the same summary.json that generates the paper's tables, so the numbers cannot "
            "drift between slides and paper.",
        12: "Results. ASB-1 has 295 cases in 19 families: 100% containment, 0% false positives, "
            "2.60 ms median and 378 decisions per second on one core. The ablations show "
            "canonicalisation matters most: without it containment falls to 77.8%. On held-out "
            "public corpora recall is 54.9%, 38.6% and 5.3% - say plainly that ASB-1 is our own "
            "regression suite and the external corpora are the generalisation test.",
        13: "Conclusion: the contribution is a policy decision point, not a better text classifier. "
            "Limitations stated honestly: single-writer SQLite, tamper-evident rather than "
            "tamper-proof, and an author-built benchmark.",
        14: "Future work is deliberately adversarial: a benchmark we did not write, an append-only "
            "audit log with external anchoring, rule synthesis that can never weaken a denial, and a "
            "production deployment on PostgreSQL with SSO.",
        15: "Close on the honest sentence: an action firewall transfers only partially to "
            "sentence-level jailbreaks, because its contract is the action. Then invite questions "
            "about the policy language, the benchmark or the audit chain.",
    }
    for i, slide in enumerate(prs.slides, 1):
        if i in notes:
            slide.notes_slide.notes_text_frame.text = notes[i]

    prs.save(OUT)
    print(f"wrote {OUT} ({OUT.stat().st_size/1e6:.2f} MB, {len(prs.slides)} slides)")


if __name__ == "__main__":
    main()
