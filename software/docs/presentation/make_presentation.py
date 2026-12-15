"""Build the thesis-presentation deck.

    docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/presentation/run-presentation.sh

Every figure is the one the dissertation prints, every screenshot is captured from
the running client by capture-screenshots.ps1, and every number is the one the
harness exported. Nothing here is redrawn for the slide, because a presentation that
shows different numbers from the document it defends is worse than no presentation.

Speaker notes carry what to say and, where it matters, what to say when asked. They
are part of the deliverable, not decoration.
"""

import os
import sys

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Emu, Inches, Pt

NAVY = RGBColor(0x1F, 0x3B, 0x4D)
TEAL = RGBColor(0x2E, 0x7D, 0x6F)
RED = RGBColor(0xB0, 0x30, 0x30)
AMBER = RGBColor(0xC1, 0x7A, 0x1F)
INK = RGBColor(0x1A, 0x1A, 0x1A)
GREY = RGBColor(0x5A, 0x6A, 0x75)
PAPER = RGBColor(0xF4, 0xF6, 0xF8)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

W, H = Inches(13.333), Inches(7.5)
FIGURES = os.path.join("docs", "figures")
SHOTS = os.path.join("docs", "presentation", "screenshots")

deck = Presentation()
deck.slide_width, deck.slide_height = W, H
BLANK = deck.slide_layouts[6]


def blank():
    return deck.slides.add_slide(BLANK)


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text.strip()


def box(slide, left, top, width, height, fill=None, line=None):
    from pptx.enum.shapes import MSO_SHAPE
    shape = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    if fill is None:
        shape.fill.background()
    else:
        shape.fill.solid()
        shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = Pt(1)
    shape.shadow.inherit = False
    return shape


def text(slide, left, top, width, height, content, size=18, colour=INK,
         bold=False, align=PP_ALIGN.LEFT, font="Segoe UI", spacing=1.15, anchor=MSO_ANCHOR.TOP):
    tb = slide.shapes.add_textbox(left, top, width, height)
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    lines = content.split("\n") if isinstance(content, str) else content
    for index, line in enumerate(lines):
        p = tf.paragraphs[0] if index == 0 else tf.add_paragraph()
        p.text = line
        p.alignment = align
        p.line_spacing = spacing
        for run in p.runs:
            run.font.size = Pt(size)
            run.font.color.rgb = colour
            run.font.bold = bold
            run.font.name = font
    return tb


def header(slide, title, kicker=None):
    """Every content slide carries the same band, so the eye knows where to land."""
    box(slide, 0, 0, W, Inches(1.05), fill=NAVY)
    text(slide, Inches(0.55), Inches(0.16), Inches(11.5), Inches(0.75),
         title, size=27, colour=WHITE, bold=True, anchor=MSO_ANCHOR.MIDDLE)
    if kicker:
        text(slide, Inches(0.58), Inches(1.15), Inches(12.2), Inches(0.45),
             kicker, size=14, colour=GREY)


def bullets(slide, items, top=Inches(1.75), size=17, left=Inches(0.7), width=Inches(11.9)):
    tb = slide.shapes.add_textbox(left, top, width, H - top - Inches(0.5))
    tf = tb.text_frame
    tf.word_wrap = True
    for index, item in enumerate(items):
        if isinstance(item, tuple):
            level, body = item
        else:
            level, body = 0, item
        p = tf.paragraphs[0] if index == 0 else tf.add_paragraph()
        p.text = ("•  " if level == 0 else "–  ") + body
        p.level = level
        p.space_after = Pt(11 if level == 0 else 6)
        p.line_spacing = 1.1
        for run in p.runs:
            run.font.size = Pt(size if level == 0 else size - 2)
            run.font.color.rgb = INK if level == 0 else GREY
            run.font.name = "Segoe UI"
    return tb


def mono(slide, content, top=Inches(1.8), size=14, height=None, left=Inches(0.7),
         width=Inches(11.9)):
    """Calculations are shown in a monospace block, aligned exactly as the derivation
    prints them. Re-setting arithmetic in prose is how transcription errors get in."""
    height = height or (H - top - Inches(0.55))
    box(slide, left, top, width, height, fill=PAPER)
    box(slide, left, top, Inches(0.06), height, fill=TEAL)
    tb = slide.shapes.add_textbox(left + Inches(0.28), top + Inches(0.16),
                                  width - Inches(0.5), height - Inches(0.3))
    tf = tb.text_frame
    tf.word_wrap = False
    for index, line in enumerate(content.split("\n")):
        p = tf.paragraphs[0] if index == 0 else tf.add_paragraph()
        p.text = line
        p.line_spacing = 1.05
        for run in p.runs:
            run.font.size = Pt(size)
            run.font.name = "Consolas"
            run.font.color.rgb = INK
    return tb


def table(slide, columns, rows, top=Inches(1.85), left=Inches(0.7),
          width=Inches(11.9), size=13, col_widths=None):
    height = Inches(0.42) * (len(rows) + 1)
    shape = slide.shapes.add_table(len(rows) + 1, len(columns), left, top, width, height)
    tbl = shape.table
    if col_widths:
        total = sum(col_widths)
        for index, share in enumerate(col_widths):
            tbl.columns[index].width = Emu(int(width * share / total))
    for index, name in enumerate(columns):
        cell = tbl.cell(0, index)
        cell.text = name
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        for p in cell.text_frame.paragraphs:
            for run in p.runs:
                run.font.size = Pt(size)
                run.font.bold = True
                run.font.color.rgb = WHITE
                run.font.name = "Segoe UI"
    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = tbl.cell(r, c)
            cell.text = str(value)
            cell.fill.solid()
            cell.fill.fore_color.rgb = WHITE if r % 2 else PAPER
            for p in cell.text_frame.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(size)
                    run.font.color.rgb = INK
                    run.font.name = "Segoe UI"
    return tbl


def picture(slide, path, top=Inches(1.55), max_h=Inches(5.3), caption=None):
    if not os.path.exists(path):
        text(slide, Inches(0.7), top, Inches(11.9), Inches(0.6),
             f"[missing image: {path}]", size=14, colour=RED)
        return
    from PIL import Image  # noqa
    pic = slide.shapes.add_picture(path, Inches(0.7), top, height=max_h)
    if pic.width > W - Inches(1.4):
        pic.height = int(pic.height * (W - Inches(1.4)) / pic.width)
        pic.width = int(W - Inches(1.4))
    pic.left = int((W - pic.width) / 2)
    if caption:
        text(slide, Inches(0.7), top + pic.height + Inches(0.1), Inches(11.9),
             Inches(0.5), caption, size=12, colour=GREY, align=PP_ALIGN.CENTER)


def shot(slide, name, top=Inches(1.5), max_h=Inches(5.4), caption=None):
    picture(slide, os.path.join(SHOTS, name), top=top, max_h=max_h, caption=caption)


def fig(slide, name, top=Inches(1.5), max_h=Inches(5.2), caption=None):
    picture(slide, os.path.join(FIGURES, name), top=top, max_h=max_h, caption=caption)


def statline(slide, entries, top=Inches(5.95)):
    """A row of big numbers. Used sparingly, where one figure is the whole point."""
    span = (W - Inches(1.4)) / len(entries)
    for index, (value, label) in enumerate(entries):
        left = Inches(0.7) + span * index
        text(slide, left, top, span, Inches(0.6), value, size=30, colour=TEAL,
             bold=True, align=PP_ALIGN.CENTER)
        text(slide, left, top + Inches(0.62), span, Inches(0.4), label, size=12,
             colour=GREY, align=PP_ALIGN.CENTER)


def section(number, title, subtitle):
    s = blank()
    box(s, 0, 0, W, H, fill=NAVY)
    text(s, Inches(0.9), Inches(2.5), Inches(11.5), Inches(0.7),
         number, size=16, colour=TEAL, bold=True)
    text(s, Inches(0.9), Inches(3.0), Inches(11.5), Inches(1.1),
         title, size=42, colour=WHITE, bold=True)
    text(s, Inches(0.9), Inches(4.2), Inches(10.5), Inches(0.8),
         subtitle, size=17, colour=RGBColor(0xB8, 0xC8, 0xD2))
    return s


# ======================================================================
# 1  Title
# ======================================================================
s = blank()
box(s, 0, 0, W, H, fill=NAVY)
box(s, 0, Inches(2.62), W, Inches(0.05), fill=TEAL)
text(s, Inches(0.9), Inches(1.35), Inches(11.6), Inches(1.2),
     "RiskGate", size=54, colour=WHITE, bold=True)
text(s, Inches(0.9), Inches(2.85), Inches(11.6), Inches(1.5),
     "Design and Evaluation of a PKI-Backed Risk-Adaptive Identity and Access\n"
     "Management Model for Zero-Trust Cloud Environments",
     size=22, colour=RGBColor(0xD8, 0xE4, 0xEA))
text(s, Inches(0.9), Inches(5.1), Inches(11.6), Inches(1.4),
     "Sourabh Narayan Ingale   ·   Student ID 19349152\n"
     "MSc Cybersecurity, Oxford Brookes University\n"
     "Supervisor: Dr Muhammad Younas",
     size=15, colour=RGBColor(0xA8, 0xBC, 0xC8))
notes(s, """
Good morning. I'm presenting RiskGate: a model and working prototype that treats an
X.509 certificate's lifecycle state as graded evidence inside an access decision,
rather than as a pass/fail check at the handshake.

The single most important thing I'll show you is not that the model works. It's that
the obvious version of the model DOESN'T -- and that the fix was forced by arithmetic,
not chosen for safety.
""")

# ======================================================================
# 2  The argument in one slide
# ======================================================================
s = blank()
header(s, "The argument, in one slide")
bullets(s, [
    "A certificate is checked once, at the TLS handshake, and reduced to valid or invalid.",
    "Everything else it knows — how close to expiry, who issued it, whether it has been "
    "revoked since — is discarded before the authorisation decision is made.",
    "NIST SP 800-207 names the enterprise PKI as a trust-algorithm input, but does not "
    "say what to draw from it or how to weigh it.",
], top=Inches(1.6))
box(s, Inches(0.7), Inches(4.05), Inches(11.9), Inches(1.5), fill=PAPER)
box(s, Inches(0.7), Inches(4.05), Inches(0.07), Inches(1.5), fill=TEAL)
text(s, Inches(1.0), Inches(4.28), Inches(11.3), Inches(1.1),
     "This work quantifies that discarded state as ten weighted features, proves the\n"
     "aggregation function rather than choosing it, and then proves that the\n"
     "aggregation function alone cannot do the job.",
     size=18, colour=NAVY, bold=True)
notes(s, """
Three sentences and one claim.

The claim at the bottom is the thesis. Note the second half of it -- I prove my own
model insufficient. That's Theorem 3, and it's what makes the two-stage architecture
a finding rather than a design preference.
""")

# ======================================================================
section("01", "The problem", "What is thrown away, and why it matters")

s = blank()
header(s, "PKI and IAM are operated as separate silos")
table(s, ["What the certificate knows", "Used at handshake?", "Reaches the decision?"], [
    ["Signature and chain validity", "Yes", "As one bit"],
    ["Time to expiry", "Only as valid / expired", "No"],
    ["Revocation status after issue", "Once, if at all", "No"],
    ["Issuing authority class", "Trust store membership", "No"],
    ["Key strength", "No", "No"],
    ["Key-usage compliance", "Rarely", "No"],
    ["Certificate age against its own lifetime", "No", "No"],
], top=Inches(1.75), col_widths=[5, 3, 3])
text(s, Inches(0.7), Inches(5.3), Inches(11.9), Inches(1.3),
     "A certificate revoked mid-session keeps underpinning access until the session ends of "
     "its own accord. Soft-fail makes it worse: when the responder cannot be reached, most "
     "clients proceed.", size=16, colour=GREY)
notes(s, """
This table is the problem statement. The right-hand column is almost entirely "No".

The revocation point is the one to dwell on: OCSP soft-fail means that when the
responder is unreachable, the client proceeds. So revocation -- the single most
dispositive fact about a credential -- is advisory in practice.
""")

s = blank()
header(s, "The gap, stated by the standards themselves")
bullets(s, [
    "NIST SP 800-207 lists enterprise PKI among the trust algorithm's data sources — "
    "then stops. No guidance on what to extract or how to weight it.",
    "Syed et al. (2022) confirm from the other direction: the mechanics of risk "
    "computation remain underspecified across the Zero-Trust literature.",
    "Bradatsch et al. (2023) show scored access control works at network level — "
    "twenty-nine attributes — but certificate lifecycle is not among them.",
    "Wang et al. (2025) achieve adaptivity with a Deep Q-Network, and forfeit the "
    "ability to state the decision boundary in advance.",
], top=Inches(1.6), size=16)
box(s, Inches(0.7), Inches(5.35), Inches(11.9), Inches(1.35), fill=PAPER)
text(s, Inches(1.0), Inches(5.55), Inches(11.3), Inches(1.0),
     "Nobody combines certificate lifecycle as a first-class weighted input with a "
     "transparent model, a NIST-aligned architecture, and a reproducible evaluation.",
     size=17, colour=NAVY, bold=True)
notes(s, """
This is the differentiation matrix from Table 1, compressed.

If asked "isn't this just Bradatsch with different features?" -- three answers.
Theirs returns a binary outcome, mine resolves against two thresholds and admits
step-up. Their weights are motivated then assigned, mine are derived from axioms.
And a single-stage score, however weighted, is subject to Theorem 3.
""")

# ======================================================================
section("02", "The model", "Derived, not chosen")

s = blank()
header(s, "Stage 1 — the linear core", "Eleven features, ten coefficients, one score")
mono(s, """  S_lin(x) = SUM over i=1..10 of  w_i · f_i(x_i)

  subject to     SUM w_i = 1        and       w_i >= 0

  Each f_i maps a raw signal to [0,1], oriented so higher = riskier.

  The eleventh signal, token replay, carries no weight of its own. It is folded
  into behavioural deviation before the sum:

      f_behav(x) = max( f_behav_raw(x),  f_replay(x) )

  so one coefficient governs behavioural risk, and a confirmed replay still
  drives the score up.""", top=Inches(1.9), size=15)
text(s, Inches(0.7), Inches(5.75), Inches(11.9), Inches(1.0),
     "Non-negative weights summing to one make S_lin a convex combination: bounded in "
     "[0,1], and readable as a weighted average of feature risks.", size=15, colour=GREY)
notes(s, """
Why the fold rather than an eleventh weight: a replayed token is a behavioural anomaly
of the most certain kind. Giving it its own weight would double-count the behavioural
channel.

Why max rather than sum, probabilistic-OR, or anything else: it is the only t-conorm
that is idempotent, stays in [0,1], and is inert at zero. I tested all three
candidates against four requirements -- max is the only one that passes all four,
and it is provably the pointwise smallest t-conorm, so it manufactures the least risk.
""")

s = blank()
header(s, "Theorem 1 — the axioms force the weighted sum", "It is not chosen for convenience")
table(s, ["Axiom", "Statement", "Who demands it"], [
    ["A1  Unanimity", "A(c,…,c) = c", "Internal coherence"],
    ["A2  Monotonicity", "f ≤ g ⟹ A(f) ≤ A(g)", "Zero Trust: evidence never loosens"],
    ["A3  Continuity", "A continuous", "Engineering: no decision cliffs"],
    ["A4  Additive attribution", "A(f) = Σ φ_i(f_i)", "ISO 27001, SP 800-53, GDPR Art. 22"],
    ["A5  Increment additivity", "φ(a+b) = φ(a) + φ(b)", "Audit: order of arrival is irrelevant"],
], top=Inches(1.7), size=13, col_widths=[3, 3.5, 5])
box(s, Inches(0.7), Inches(4.75), Inches(11.9), Inches(1.9), fill=PAPER)
box(s, Inches(0.7), Inches(4.75), Inches(0.07), Inches(1.9), fill=TEAL)
text(s, Inches(1.0), Inches(4.95), Inches(11.3), Inches(1.6),
     "A4 with A5 is Cauchy's additive functional equation on [0,1]. A5 gives the integers "
     "and the rationals; A3 is spent exactly once, crossing from the rationals to the reals; "
     "A1 fixes the budget at 1 and A2 the sign.\n"
     "The weighted sum is the only aggregator that survives — interpretability is a "
     "consequence of requirements a regulator already imposes, not a design preference.",
     size=15, colour=NAVY)
notes(s, """
This is the load-bearing slide of the whole design chapter.

If asked why continuity is needed: without A3 the Hamel-basis pathology satisfies
everything else -- a function additive on the rationals but wildly discontinuous.
A3 is used once and only once.

If asked what the alternatives give up: product breaks A5, one zero annihilates
everything. Maximum makes three amber signals read as one. A deep model breaks A4
outright, which is direct GDPR Article 22 exposure.
""")

s = blank()
header(s, "The constants are solved, not tuned", "Worked example: the expiry horizon")
mono(s, """  Requirement (policy):  "under 24 hours of validity left, the request must be challenged"
  The step-up trigger for expiry is  f >= 0.4
  So the map must send  q = 24  to exactly  f = 0.4

      1 - 24/q_ref = 0.4
        - 24/q_ref = 0.4 - 1          <- subtract 1 from both sides
        - 24/q_ref = -0.6
          24/q_ref = 0.6              <- multiply by -1
                24 = 0.6 · q_ref
             q_ref = 24 / 0.6
                   = 240 / 6
             q_ref = 40 hours         <- ANSWER, not a round number chosen for tidiness

  CHECK, all four corners of  f(q) = clip(1 - q/40):
      q = 0    ->  1.00     maximal risk, requirement (a)
      q = 24   ->  0.40     lands exactly on the trigger
      q = 40   ->  0.00     no elevated risk, requirement (c)
      q = 672  ->  0.00     clip works""", top=Inches(1.75), size=13)
notes(s, """
This is the pattern for every constant in the model. A policy sentence in, an
equation, a number out -- and then a check at every corner.

q_ref = 40 hours looks arbitrary until you see it is 24 divided by 0.6. The loader
re-derives it at start-up and asserts it, so it cannot drift.
""")

s = blank()
header(s, "The weight vector: seven constraints, then solve")
mono(s, """  C1  the scale means what Theorem 1 says        SUM w_i = 1
  C2  only revocation escapes Allow alone        w_rev > theta_low ; every other w_i <= theta_low
  C3  no single signal may Deny through the core max_j w_j < theta_high
  C4  two lesser signals can't escape Allow      w2 + w3 <= theta_low < w2 + w3 + w4
  C5  a core Deny needs four maxed signals       w1+w2+w3 <= theta_high < w1+w2+w3+w4
  C6  PKI carries the majority of the decision   SUM over PKI of w_i > 0.50
  C7  proxies stay proxies                       age and time << the band widths

  C2 and C3 trap w1:   0.30 < w1 < 0.65        C5 closes it:   0.30 < w1 <= 0.36
  C4 pins the pair:    0.17 + 0.12 = 0.29 <= 0.30 OK ;  0.29 + 0.08 = 0.37 > 0.30 OK
  C6:  0.33+0.17+0.07+0.06+0.06+0.02 = 0.71  >  0.50   <- the thesis, quantified

  w = (0.33, 0.17, 0.12, 0.08, 0.07, 0.07, 0.06, 0.06, 0.02, 0.02)      SUM = 1.00""",
     top=Inches(1.7), size=12.5)
notes(s, """
Be honest here if pressed: C1 to C7 do NOT have a unique solution. What the six steps
establish is that the vector is not free -- w1 is confined to six two-decimal values,
the pair is confined to a two-hundredth-wide window, the PKI group is bounded below,
the proxies bounded above. Within those bounds I took the simplest vector.

The 0.71 is worth pausing on. That is the quantitative statement of the entire thesis:
certificate lifecycle carries the majority of the decision weight.
""")

# ======================================================================
section("03", "Theorem 3", "Why one stage is not enough")

s = blank()
header(s, "A lone maxed feature scores exactly its own weight")
mono(s, """  Set  f_j = 1  and  f_i = 0  for all i != j        "one signal maxed, all else clean"

      S_lin = SUM w_i f_i
            = w_j · 1  +  SUM over i!=j of  w_i · 0
            = w_j                                <- that one line is the whole theorem""",
     top=Inches(1.75), size=15, height=Inches(1.75))
table(s, ["Bad signal alone", "S_lin = w_j", "vs θ_high 0.65", "vs θ_low 0.30", "Core verdict"], [
    ["RSA-1024 key", "0.06", "<", "≤", "ALLOW  ✗  policy violation waved through"],
    ["Certificate expired", "0.17", "<", "≤", "ALLOW  ✗"],
    ["Device fails every check", "0.12", "<", "≤", "ALLOW  ✗"],
    ["Revoked certificate", "0.33", "<", ">", "STEP-UP — challenged, not refused"],
], top=Inches(3.75), size=13, col_widths=[3.4, 1.6, 1.6, 1.6, 5.2])
notes(s, """
Read the fourth column. The convex core -- my own model, the one Theorem 1 proves is
the only admissible aggregator -- admits an expired certificate outright and merely
challenges a revoked one.

This is not a bug in the weights. The next slide shows no weights can fix it.
""")

s = blank()
header(s, "No weight vector can fix it", "A counting argument, not a judgement")
mono(s, """  Could re-weighting fix it? Two objections first:

    (a) to Deny a weak key alone needs  w_key > theta_high = 0.65
        that asserts a weak key is MORE serious than a revoked certificate (0.33)
    (b) SUM w_i = 1 forces the other nine weights to shrink to fit

  But both are judgements. A counting argument settles it without appeal to either:

    the floor table carries THREE Deny rules: revocation, key-usage, full expiry
    for the core alone to Deny on each, all three weights must exceed theta_high:

        w_rev + w_keyuse + w_expiry  >  3 × 0.65
                                     =  1.95

    but A1 forces  SUM (all ten) w_i = 1  exactly, with every w_i >= 0
    so no three of them can sum past 1

        1  <  1.95      ==>   IMPOSSIBLE

  Not "a badly chosen vector" -- NO convex vector exists at all.""",
     top=Inches(1.7), size=13.5)
notes(s, """
This is the strongest single result in the dissertation, and it is four lines of
arithmetic.

The general form: for any threshold theta, the number of features that
can be decisive is at most floor(1/theta). At Deny, floor(1/0.65) = 1, and the policy
needs 3. At Step-up, floor(1/0.30) = 3, and the policy names 6. The bound is tight but
only reachable by putting w=1 on one feature -- which is not aggregation at all.

So: the second stage is FORCED. Not bolted on for safety.
""")

s = blank()
header(s, "Stage 2 — override floors", "A minimum score guaranteed by a high-confidence condition")
mono(s, """  S(x) = clip[0,1]( max( S_lin(x),  PHI(x) ) )        PHI = max of the floors that fire

  max, not plus: it can RAISE a score to the floor when a dangerous condition
  is present, but can never lower one the weighted model legitimately produced.
  Adding evidence of risk never reduces assessed risk.""", top=Inches(1.65), size=14,
     height=Inches(1.55))
table(s, ["Condition on the normalised feature", "Floor Φ", "Effect"], [
    ["f_revocation ≥ 1.0", "θ_high + ε = 0.66", "Deny"],
    ["f_key_usage ≥ 1.0", "θ_high + ε = 0.66", "Deny"],
    ["f_cert_expiry ≥ 1.0", "θ_high + ε = 0.66", "Deny"],
    ["f_behav ≥ 0.95   ·   f_device ≥ 0.7   ·   f_cert_expiry ≥ 0.4", "θ_low + ε = 0.31", "Step-up"],
    ["f_network ≥ 0.6   ·   f_key_strength ≥ 0.5", "θ_low + ε = 0.31", "Step-up"],
    ["f_issuer ≥ 0.5  ∧  ∃ j ≠ issuer : f_j ≥ τ = 0.40", "θ_low + ε = 0.31", "Step-up"],
], top=Inches(3.5), size=13, col_widths=[7, 2.5, 2])
text(s, Inches(0.7), Inches(6.35), Inches(11.9), Inches(0.5),
     "Nine floors: three Deny, six Step-up. Where none fires, Φ = 0 and S = S_lin — "
     "nominal traffic is scored purely by the transparent model.", size=14, colour=GREY)
notes(s, """
The issuer rule is a conjunction, and that is deliberate. An unknown issuer with
everything else pristine is an operational condition, not an attack. It needs a
companion signal at or above tau to become one.

Tau = 0.40 is the one constant I mark policy-anchored rather than derived: the upper
bracket is a real derivation, the lower is a policy placement, and they happen to meet.
I say so in the document rather than smoothing over it.
""")

s = blank()
header(s, "ε is derived too — from four ways the stages can fail to mesh")
mono(s, """  R1  a Deny floor must deny even when the core is silent
        worst case S_lin = 0  ==>  S = max(0, phi_D) = phi_D
        need phi_D > theta_high, with phi_D = theta_high + eps  <==>  eps > 0

  R2  a Step-up floor must leave the Allow band          <==>  eps > 0

  R3  a Step-up floor must NOT, by itself, manufacture a Deny
        theta_low + eps <= theta_high                    <==>  eps <= theta_high - theta_low

  R4  every score stays in [0,1]
        theta_high + eps <= 1                            <==>  eps <= 1 - theta_high

  Intersect all four:   0 < eps <= min( 0.65-0.30 , 1-0.65 ) = min(0.35, 0.35) = 0.35

  choose eps = 0.01   ->   phi_D = 0.66  (0.66 > 0.65, lands in Deny)
                           phi_S = 0.31  (0.30 < 0.31 <= 0.65, lands in Step-up)
                           margin = 0.35 / 0.01 = 35x inside the admissible window""",
     top=Inches(1.7), size=13)
notes(s, """
If asked "why 0.01 and not 0.02" -- the honest answer is that any value in the window
works, and 0.01 sits 35 times inside it. What matters is that the window is derived
and the choice is declared as a choice.

Theta_high itself is the only constant obtained by optimising rather than solving:
it maximises the room between the two floor levels, at (1 + theta_low)/2 = 0.65.
""")

# ======================================================================
section("04", "The artefact", "Eight layers, two engines, one configuration")

s = blank()
header(s, "Eight-layer reference architecture", "Mapped onto the NIST SP 800-207 components")
fig(s, "figure-4-1-architecture.png", top=Inches(1.4), max_h=Inches(5.5))
notes(s, """
Layers 1 to 4 are data sources for the trust algorithm -- among them the enterprise
PKI, which the standard names and leaves unspecified. That omission is the gap.

Layers 5 and 6 discharge Policy Engine and Policy Administrator, layer 7 is the
Policy Enforcement Point -- NGINX auth_request, consulted on EVERY request, which is
what lets a decision change during a token's lifetime. Layer 8 is the audit stream.
""")

s = blank()
header(s, "One configuration file, two engines, no drift")
bullets(s, [
    "The .NET side carries the scoring model, the PKI layer, the evaluation harness, "
    "both comparators and the desktop client.",
    "The Python side is the FastAPI Policy Engine inside the Docker stack.",
    "Both read config/risk_config.yaml. Neither holds a constant privately.",
    "236 invariants drawn from the derivation are asserted at runtime against that file, "
    "reporting expected and actual side by side.",
], top=Inches(1.6), size=17)
box(s, Inches(0.7), Inches(4.3), Inches(11.9), Inches(1.15), fill=PAPER)
text(s, Inches(1.0), Inches(4.5), Inches(11.3), Inches(0.85),
     "Change a weight in the YAML and the derivation's own printed vector fails its "
     "assertion. The mathematics and the software cannot disagree silently.",
     size=17, colour=NAVY, bold=True)
statline(s, [("8", "services defined"), ("7", "run by default"),
             ("236", "runtime invariants"), ("0.71", "PKI share of weight")], top=Inches(5.8))
notes(s, """
This is the reproducibility claim, and it is a property of the artefact rather than a
promise about it.

The eighth service is Kibana, defined but not started by default -- Elasticsearch
carries the audit stream without it.
""")

s = blank()
header(s, "The laboratory, running", "Stack tab: seven services, health-checked")
shot(s, "client-01-stack.png", top=Inches(1.45), max_h=Inches(5.5))
notes(s, """
step-ca as the private certificate authority, Keycloak as the OIDC provider,
PostgreSQL, Redis for the decision cache, Elasticsearch for the audit stream, the
FastAPI risk engine, and NGINX as the enforcement point.

The client drives the stack lifecycle itself -- start, stop, health -- so the
demonstration needs no terminal.
""")

# ======================================================================
section("05", "The demonstration", "Theorem 3, on screen")

s = blank()
header(s, "The scenario explorer — Theorem 3 in the flesh",
       "Preset: revoked. The core says STEP-UP; the floor says DENY.")
shot(s, "client-03-scenarios.png", top=Inches(1.5), max_h=Inches(5.5))
notes(s, """
STOP HERE. This is the slide the whole presentation is built around.

Read the right-hand panel out loud: S_lin = 0.33000, Phi = 0.66, S = 0.66000, DENY.
And the client's own line: "The core alone would have returned STEP-UP. The floor was
decisive."

Every contribution is itemised. That listing IS the audit envelope's answer to "why".
Nothing is hidden, nothing is learned, nothing is opaque.
""")

s = blank()
header(s, "The same request, computed by hand", "The revoked scenario, worked by hand in exact arithmetic")
mono(s, """  Change from the clean baseline:  OCSP answers revoked,  f_rev = 1.0000

      S_lin = 0.33 × 1.0000   +   0.02 × 0.0667
            = 0.3300          +   0.0013
            = 0.3313

      floor test:  f_rev = 1.0000 >= 1.0  ->  FIRES,  phi = 0.66
      PHI   = 0.66
      S     = max(0.3313, 0.66)  =  0.6600
      0.6600 > 0.65             ==>   DENY

  COUNTERFACTUAL — the most important line in the document:

      without the floor, 0.3313 lands in the STEP-UP band.
      The core alone would merely CHALLENGE a revoked credential.
      The Deny floor is what refuses it.""", top=Inches(1.75), size=14)
notes(s, """
The screenshot and this slide are the same computation -- one by the software, one by
hand on paper. They agree to five decimals.

That is the point of the derivation notebook: every equation is worked by hand in
exact arithmetic, then checked against the harness. The harness is verified against
the mathematics, not trusted.
""")

s = blank()
header(s, "Against certificates nobody constructed", "Nine hosts fetched over real TLS")
fig(s, "figure-6-3-real-certificates.png", top=Inches(1.45), max_h=Inches(4.6))
statline(s, [("0.3854", "revoked — core score, Step-up band"),
             ("0.2110", "expired — core score, ALLOW band"),
             ("0.6600", "both, after the floor")], top=Inches(6.15))
notes(s, """
This is evidence I did not manufacture. revoked.badssl.com is genuinely revoked and
still served.

Its convex core score is 0.3854 -- inside Step-up. The expired certificate scores
0.2110, which is inside ALLOW. My own model, unaided, would have admitted an expired
certificate outright.

Theorem 3 was argued on paper in Chapter 4. Here it is observed on the public
internet.
""")

s = blank()
header(s, "A limitation my own tool found", "Reported, not patched")
table(s, ["Host", "Platform verdict", "S_lin", "Floor", "S", "RiskGate"], [
    ["expired.badssl.com", "invalid — NotTimeValid", "0.2110", "0.6600", "0.6600", "deny"],
    ["revoked.badssl.com", "invalid — Revoked", "0.3854", "0.6600", "0.6600", "deny"],
    ["www.bbc.co.uk", "valid", "0.0231", "—", "0.0231", "allow"],
    ["github.com", "valid", "0.0580", "—", "0.0580", "allow"],
    ["self-signed.badssl.com", "invalid — UntrustedRoot", "0.0702", "—", "0.0702", "allow  ⚠"],
    ["untrusted-root.badssl.com", "invalid — PartialChain", "0.1862", "—", "0.1862", "allow  ⚠"],
], top=Inches(1.75), size=13, col_widths=[4, 3.4, 1.4, 1.4, 1.4, 1.6])
box(s, Inches(0.7), Inches(4.95), Inches(11.9), Inches(1.7), fill=PAPER)
box(s, Inches(0.7), Inches(4.95), Inches(0.07), Inches(1.7), fill=AMBER)
text(s, Inches(1.0), Inches(5.15), Inches(11.3), Inches(1.4),
     "The last two diverge the other way: the platform refuses a chain it cannot build, and "
     "the graded model admits it. Issuer trust is classified from the issuer's distinguished "
     "name, not from a verified chain, so the taxonomy cannot tell \"an issuer I don't "
     "recognise\" from \"no issuer at all\".\n"
     "Stated as a limitation rather than patched — patching after the evaluation would "
     "invalidate Chapter 6.", size=15, colour=NAVY)
notes(s, """
Show this before the examiner finds it.

I built the probe to validate the model and it exposed a gap in the model. The fix is
a fourth issuer state carried by a Deny floor -- confined to feature extraction and
the floor table -- but it changes the composite score of every request with an
unverifiable chain, so it needs the corpus re-run rather than adjusted.

That is why it is future work and not a patch.
""")

# ======================================================================
section("06", "Evaluation", "Seven scenarios, 28,000 decisions, seed 17")

s = blank()
header(s, "Protocol")
mono(s, """  7 scenario families  ×  50 independent repeats  ×  80 samples  =  28,000 decisions

  Corpus size is a PRECISION argument, not a round number:

      accuracy is a binomial proportion:   SE = sqrt( p(1-p) / n )
      worst case:  d/dp [ p - p^2 ] = 1 - 2p = 0  ->  p = 0.5,  p(1-p) = 0.25

      per family, n = 4,000:    sqrt(0.25/4000)  = 0.0079  =  +/- 0.79 pp
      whole corpus, n = 28,000: sqrt(0.25/28000) = 0.0030  =  +/- 0.30 pp

  Headline accuracies are separated by DOZENS of these standard errors.

  seed = 17 throughout · Naive Bayes trained on a disjoint corpus, seed 8191
  intervals by non-parametric bootstrap, B = 1000 resamples""", top=Inches(1.8), size=13.5)
notes(s, """
Two baselines: static RBAC, which is incumbent practice rather than a straw man, and
Gaussian Naive Bayes, which is the natural probabilistic counterpart to a weighted
linear score.

Both are implemented inside the .NET harness rather than deployed as services, so all
three models are driven from one seeded corpus under identical conditions. That makes
the comparison exact rather than merely contemporaneous.
""")

s = blank()
header(s, "Headline accuracy")
table(s, ["Model", "Accuracy", "95% interval", "TPR", "FPR", "Macro-F1", "ROC AUC"], [
    ["Weighted (proposed)", "100.00%", "[100.00, 100.00]", "1.00", "0.0000", "1.000", "1.0000"],
    ["Naïve Bayes", "85.75%", "[85.73, 85.77]", "1.00", "0.9975", "0.638", "0.9994"],
    ["RBAC (static)", "14.29%", "[14.29, 14.29]", "0.00", "0.0000", "0.083", "n/a"],
], top=Inches(1.8), size=14, col_widths=[3, 1.8, 2.4, 1.2, 1.4, 1.6, 1.6])
mono(s, """  Why the intervals collapse to a point: where a model classifies every sample
  correctly in EVERY repeat, the distribution of the 50 per-repeat estimates is
  degenerate. Both the 2.5th and 97.5th percentiles of a spike are the spike.

  [100.00, 100.00] is the statement "zero variation across fifty repeats" -- a
  provable consequence, not a suspiciously precise measurement.""",
     top=Inches(3.6), size=13, height=Inches(1.6))
statline(s, [("7/7", "families decided correctly"), ("6.0025/7", "Naive Bayes"),
             ("1/7", "RBAC ceiling by construction")], top=Inches(5.5))
notes(s, """
Do not oversell the 100%. It is conformance to specification on a synthetic corpus,
and I say so in section 6.9.

RBAC's 14.29% is 1/7 exactly -- it answers allow on all seven families and exactly one
expects allow. That measures insensitivity, not error, and it is the arithmetic
ceiling of a model that cannot see risk.
""")

s = blank()
header(s, "The evaluation, run from the client",
       "Evaluation tab: 28,000 decisions at seed 17, all three comparators")
shot(s, "client-02-evaluation.png", top=Inches(1.5), max_h=Inches(5.4))
notes(s, """
Every figure in Chapter 6 is produced here, in this window, at the press of a button.
The client routes every scoring call to the Policy Engine -- an architectural rule
asserted by the UI checks, so it can never become a second, divergent implementation
of the model.

The same run exports the CSVs the dissertation's tables are built from, which is why
the tables are generated rather than transcribed.
""")

s = blank()
header(s, "Why Naïve Bayes loses — and what that really shows")
mono(s, """  On a corpus of 1 Allow family, 5 Step-up, 1 Deny, every NB score begins with
  the class prior:

      lambda_0 = log( P(Step-up) / P(Allow) )
               = log( (5/7) / (1/7) )
               = log( 5/7 × 7/1 )
               = log 5
               = 1.6094 nats        <- BEFORE a single feature is read

  On the clean family the likelihood favours Allow, but overcomes 1.61 nats in
  only 0.25% of samples:

      accuracy = ( 6 families correct + 0.0025 of S1 ) / 7
               = 6.0025 / 7
               = 85.75%

  Refit with a UNIFORM prior and the comparator resolves 90-100% per family.""",
     top=Inches(1.7), size=13.5)
box(s, Inches(0.7), Inches(5.75), Inches(11.9), Inches(1.0), fill=PAPER)
text(s, Inches(1.0), Inches(5.92), Inches(11.3), Inches(0.8),
     "So what domain knowledge bought was not accuracy — it was GOVERNABILITY.",
     size=19, colour=NAVY, bold=True)
notes(s, """
This is the most intellectually honest slide in the deck, and examiners reward it.

Theorem 4 shows Naive Bayes IS the same convex-linear family under a different
provenance -- it fits per-class means with a pooled variance, and the f-squared terms
cancel, leaving an affine function. The two models differ only in WHERE THEY CUT,
never in what they compute.

So this is not "my model beats theirs". It is: the same family, fitted from data,
inherits its training mix as a bias you cannot see or state in advance. Mine has a
boundary I can write down before deployment and certify.
""")

s = blank()
header(s, "Where each comparator loses", "The headline figure conceals the shape of the failure")
fig(s, "figure-6-4-per-family.png", top=Inches(1.45), max_h=Inches(5.3))
notes(s, """
The proposed model has no bar on any family -- exactly correct on all 28,000 samples.

Naive Bayes's 85.75% conceals a near-total failure on the ONE family carrying no
elevated feature: 99.75 percentage points short on the healthy baseline. It escalates
honest traffic almost every time.

In an access-control system that is the worst possible place to fail, because it is
the common case.
""")

s = blank()
header(s, "Discriminative performance", "AUC 1.00 weighted, 0.9994 Naïve Bayes")
fig(s, "figure-6-1-roc.png", top=Inches(1.4), max_h=Inches(5.4))
notes(s, """
Read this carefully and do not overclaim. The AUC of 1.00 follows from a strongly
separable synthetic corpus and the dominance of revocation. It is evidence the scorer
is well behaved across the threshold range, not a claim of perfect performance on
real traffic.

It measures discrimination, not calibration -- the model emits a bounded risk score,
not a probability.
""")

s = blank()
header(s, "Ablation — in exact fractions, not decimals")
mono(s, """  Remove each input, re-normalise the survivors, re-run. Because every adversarial
  family is decided by a floor and each contributes exactly 4,000 of 28,000
  decisions, the table is computable in CLOSED FORM -- the harness confirms it.

    Remove revocation:  S2 loses its weight AND its Deny floor, collapsing to Allow
        Allow   F1 = 2/3      Step-up  F1 = 1      Deny  F1 = 0
        MacroF1 = (1/3)(2/3 + 1 + 0) = 5/9        delta = 1 - 5/9 = 4/9 = 0.4444

    Remove any single step-up driver: one family collapses, Deny survives
        Allow   F1 = 2/3      Step-up  F1 = 8/9    Deny  F1 = 1
        MacroF1 = (1/3)(23/9) = 23/27             delta = 1 - 23/27 = 4/27 = 0.1481

    ratio = (4/9) ÷ (4/27) = (4/9) × (27/4) = 27/9 = 3   EXACTLY""",
     top=Inches(1.7), size=13.5)
notes(s, """
Say the qualification out loud before you are asked.

The six-way tie at 4/27 is a CORPUS ARTEFACT, not a finding of equal importance: by
the symmetry of the one-versus-rest count, every single-family collapse costs the same
4/27 whichever family it is.

And the null set of four -- issuer trust, cert age, time of day, key usage -- is
exactly zero by construction, because none of them is varied adversarially anywhere in
the scenario set. That reflects scenario design, not unimportance.

The ablation ranks revocation against the rest, and nothing finer. I say exactly that
in the thesis.
""")

s = blank()
header(s, "Ablation, drawn")
fig(s, "figure-6-2-ablation.png", top=Inches(1.45), max_h=Inches(5.3))
notes(s, """
Note the visual encoding carries the qualification: solid is the dominant signal,
light is the six-way tie by corpus symmetry, hatched is token replay which carries no
weight of its own and is not comparable, and no bar is the null set.

The figure refuses to imply a ranking the data cannot support.
""")

s = blank()
header(s, "The ablation, run from the client",
       "Ablation tab: each feature removed, weights re-normalised, corpus re-scored")
shot(s, "client-05-ablation.png", top=Inches(1.5), max_h=Inches(5.4))
notes(s, """
The client reports the exact fractions, not only the decimals -- 4/9 against 4/27,
and the ratio of exactly 3.

It also offers "Compare readings (a) and (b)": drop the feature AND its floor
predicate, or keep the floor table and read the missing feature as 0. They coincide
on this corpus because every floor threshold is strictly greater than 0, so a feature
read as 0 never fires its own floor. The client demonstrates that rather than
asserting it.
""")

s = blank()
header(s, "Adversarial replay, and decision latency")
table(s, ["Replay study", "Value"], [
    ["Trials", "600  (200 per vector × 3 vectors)"],
    ["Detection rate", "1.00"],
    ["False-allow rate", "0.00"],
    ["Behavioural floor firings", "600 / 600"],
], top=Inches(1.7), size=13, col_widths=[4, 8])
table(s, ["Boundary measured", "Median", "p95"], [
    ["Bare Score() arithmetic — .NET", "0.0011 ms", "0.0018 ms"],
    ["Bare score() arithmetic — Python", "0.0057 ms", "0.0061 ms"],
    ["score() + CAEP audit envelope", "0.0958 ms", "0.1532 ms"],
    ["FastAPI in-process path", "0.8209 ms", "1.1056 ms"],
    ["End-to-end through the enforcement point", "10.4 ms", "21.1 ms"],
], top=Inches(3.95), size=13, col_widths=[7, 2.5, 2.5])
text(s, Inches(0.7), Inches(6.5), Inches(11.9), Inches(0.5),
     "The engine is three orders of magnitude below the end-to-end cost, and the "
     "architecture sits inside the sub-50 ms p95 budget set at proposal.",
     size=14, colour=GREY)
notes(s, """
Escalation rather than denial on replay is deliberate: replay can arise benignly from
client retry behaviour, whereas an attacker holding a stolen token is unlikely to
satisfy a second-factor challenge.

On latency, be precise about what is claimed: the cost of making a decision
ACCOUNTABLE -- the audit envelope -- is roughly seventeen times the cost of making it,
and both are microseconds. The claim is the order of magnitude, not the decimals.
These are measured figures on an unloaded machine and should be read as a lower bound.
""")

# ======================================================================
section("07", "Verification", "1,070 checks, seven layers")

s = blank()
header(s, "Seven layers, because a count is not evidence")
table(s, ["Layer", "Checks", "Passed", "What it proves"], [
    ["1  Model, theorems, feature maps (xUnit)", "365", "365", "the mathematics, in code"],
    ["2  Policy Engine (pytest)", "348", "348", "the engine, its floors and audit chain"],
    ["3  Deployment (UAT)", "82", "82", "the composed stack, end to end"],
    ["4  Interface — buttons", "27", "27", "every Click handler produces output"],
    ["5  Interface — presets and sliders", "9", "8 (1 skip)", "the out-of-order reply guard"],
    ["6  Interface — engine recovery", "3", "3", "the lamp recovers unaided"],
    ["7  Derivation invariants", "236", "236", "every printed constant, at runtime"],
], top=Inches(1.7), size=13, col_widths=[5.2, 1.3, 1.5, 4])
statline(s, [("1,070", "checks"), ("1,069", "passed"), ("0", "failed"), ("1", "skipped, never counted as a pass")],
         top=Inches(5.3))
text(s, Inches(0.7), Inches(6.6), Inches(11.9), Inches(0.5),
     "A skipped check is reported as skipped. A green run that quietly tested nothing is "
     "worse than a red one, because it is a red one nobody can see.", size=14, colour=GREY)
notes(s, """
Layers 4 to 6 are listed separately because they are the only ones that press anything.

Five real defects lived in the client's wiring and survived all 795 executions of the
first three layers: a startup crash for anyone launching the executable directly, a
blank window, a cross-thread read that failed three studies, two buttons reporting an
authorisation refusal as an unreachable service, and a status lamp that sampled the
engine once and then lied about it.

None was reachable from a unit, integration or acceptance test, because a graphical
event handler is executed only by something that presses it. A count of passing tests
measures the code exercised, not the artefact delivered.
""")

s = blank()
header(s, "236 derivation invariants, asserted at runtime",
       "Verification tab: expected against actual, side by side")
shot(s, "client-06-verification.png", top=Inches(1.5), max_h=Inches(5.4))
notes(s, """
Each invariant names the derivation section it comes from, states what it expects,
shows what the running configuration actually holds, and passes or fails.

This is what makes the document and the software one artefact rather than two. The
comparison can be audited rather than trusted.
""")

s = blank()
header(s, "The audit envelope", "Hash-chained, CAEP-aligned, per-feature contributions")
shot(s, "client-07-audit.png", top=Inches(1.5), max_h=Inches(5.4))
notes(s, """
Every decision emits a JSON Lines record carrying the subject, the resource, the
decision, the score, the per-feature contribution dictionary, the NAME of any floor
that fired, a sequence number and a timestamp.

Each record carries the SHA-256 hash of its predecessor, so the file is a chain that
cannot be edited, reordered or truncated in the middle without detection --
/audit/verify recomputes it on demand.

That per-feature dictionary is the GDPR Article 22 obligation discharged mechanically,
not asserted in prose.
""")

s = blank()
header(s, "The signals, exercised individually", "PKI signals tab: a weak key trips its floor")
shot(s, "client-04-pki-signals.png", top=Inches(1.5), max_h=Inches(5.4))
notes(s, """
A weak RSA-1024 key carries w = 0.06, so at maximum severity it contributes 0.06 to
the core -- nowhere near leaving the Allow band. The step-up floor at f_key >= 0.5 is
what escalates it.

Worked by hand: S_lin = 0.06 x 1.0000 + 0.02 x 0.0667 = 0.0613. Without the floor,
0.0613 <= 0.30, so ALLOWED -- a policy violation waved straight through. With it,
S = max(0.0613, 0.31) = 0.3100, step-up.
""")

# ======================================================================
section("08", "Governance", "The frameworks the system would live inside")

s = blank()
header(s, "Compliance mapping")
table(s, ["Framework / control", "Where addressed", "Evidence"], [
    ["SP 800-53 AC-3  Access Enforcement", "NGINX PEP + risk engine", "auth_request on every request"],
    ["SP 800-53 AC-6  Least Privilege", "Decision rule", "allow / step-up / deny by computed risk"],
    ["SP 800-53 AU-9  Protection of Audit", "Hash-chained log", "/audit/verify recomputes the chain"],
    ["SP 800-53 SC-17  PKI Certificates", "step-ca", "private CA, hierarchy enforced"],
    ["ISO/IEC 27001 A.9  Access Control", "Whole architecture", "risk-adaptive enforcement"],
    ["GDPR Art. 22  Automated decisions", "Linear model + audit envelope", "per-feature contributions recorded"],
    ["GDPR Art. 35  DPIA", "Design stage", "DPIA conducted; STRIDE model documented"],
    ["PCI DSS Req. 10  Logging", "CAEP-aligned log", "per-decision audit trail"],
], top=Inches(1.7), size=12.5, col_widths=[4.5, 3.5, 4])
notes(s, """
The mapping is in Chapter 7 in full, across NIST SP 800-53 Rev 5, ISO/IEC 27001 and
27005, ISO 31000, GDPR, PCI DSS 4.0.1 and the BCS Code of Conduct.

The Article 22 row is the one that connects back to the mathematics: A4, additive
attribution, is in the axiom set BECAUSE a regulator requires the record to say why.
Interpretability is a functional requirement here, not an incidental property.
""")

# ======================================================================
section("09", "Contribution and limits", "What this establishes, and what it does not")

s = blank()
header(s, "Contribution")
bullets(s, [
    "The axiomatisation — pairing A4 with A5 so a SECURITY requirement set forces an "
    "aggregator shape. The functional-equation step is Cauchy's; placing those five "
    "requirements in front of it is not.",
    "The two-stage necessity argument — Theorem 3 and its general form prove a convex core cannot "
    "express \"this one condition is decisive alone\", and that no re-weighting escapes it, "
    "because the weights share a unit budget. The override layer is forced.",
    "Solving for constants rather than choosing them — q_ref, θ_low, θ_high, the ε bound "
    "and both floor values all obtained from constraints. Where a value could not be "
    "derived, the document says so and marks it policy.",
    "The comparator identification — Theorem 4 shows Naïve Bayes is the same convex-linear "
    "family under a different provenance, converting Chapter 6 from \"our number beat "
    "theirs\" into a claim about governability.",
    "Closed-form evaluation — the weighted column, the replay study and the whole ablation "
    "table reproduced by hand in exact rationals, with no code in the loop.",
], top=Inches(1.55), size=15)
notes(s, """
Five contributions, and the sixth I would add out loud: three claims are printed as
WITHDRAWN in the derivation, including one where my own earlier version said "roughly
four times" and the exact fractions say exactly three.

Keeping the withdrawals visible is itself a contribution to the artefact's
credibility. It shows the document is a record of what happened, not a
reconstruction.
""")

s = blank()
header(s, "What this does NOT establish", "Stated before you ask")
bullets(s, [
    "Conformance, not correspondence. Scenarios are constructed, so expected decisions "
    "derive from the same policy specification the model implements. 100% means the "
    "software does what the specification says — not that the specification matches "
    "real-world risk.",
    "Four features are never varied adversarially. Their ablation delta is exactly zero "
    "by construction; that is scenario design, not unimportance.",
    "The six-way tie at 4/27 is corpus symmetry. The ablation ranks revocation against "
    "the rest and nothing finer.",
    "No chain path validation. Issuer class comes from the distinguished name, not a "
    "verified chain — the gap the real-certificate probe exposed.",
    "Latency is measured, not derived. It is the one quantity that will not reproduce "
    "exactly; every exported row carries its host and interpreter for that reason.",
    "Continuous integration has never executed. The workflow file is present and correct; "
    "git is not installed on the development machine. Every figure comes from local runs.",
], top=Inches(1.5), size=14.5)
notes(s, """
Volunteering this list is a strength, not a weakness. Every item here is already in
the thesis -- sections 6.9, 7.6, 6.6 and 10.11.

If an examiner raises any of them, they are quoting my own document back to me. That
is exactly the position I want to be in.
""")

s = blank()
header(s, "Future work")
bullets(s, [
    "Replace the synthetic corpus with anonymised production telemetry — establish "
    "whether the results survive realistic noise and missingness.",
    "A fourth issuer state distinguishing an unvalidatable chain from an unrecognised "
    "issuer, carried by a Deny floor. Confined to feature extraction and the floor table, "
    "but it changes every unverifiable request's score, so the corpus must be re-run.",
    "Federate the engine across cloud providers — the multi-cloud problem left conceptual.",
    "Hybrid classical and post-quantum chains, and re-run the ablation.",
    "A learned behavioural component, tested against the transparency constraint.",
    "Formal verification of the decision rule, for regulated deployment.",
], top=Inches(1.6), size=15.5)
notes(s, """
The second item is the one directly produced by this work: my own probe found the gap,
and the fix is specified precisely enough to hand to someone else.

Note why it is future work rather than a patch -- it alters the composite score of
every request whose chain is unverifiable, so it requires the corpus re-run rather
than adjusted. Patching after the evaluation would invalidate Chapter 6.
""")

# ======================================================================
s = blank()
box(s, 0, 0, W, H, fill=NAVY)
box(s, Inches(0.9), Inches(2.35), Inches(2.2), Inches(0.05), fill=TEAL)
text(s, Inches(0.9), Inches(2.7), Inches(11.5), Inches(1.0),
     "Zero Trust calls for continuous verification.", size=30, colour=WHITE, bold=True)
text(s, Inches(0.9), Inches(3.75), Inches(11.2), Inches(2.0),
     "Certificate lifecycle state — long treated as PKI operational detail — can be "
     "operationalised as a first-class IAM risk signal, inside a transparent architecture "
     "aligned to NIST SP 800-207.\n\n"
     "And the transparent model alone cannot carry it. The second stage is forced by "
     "arithmetic, not added for safety.",
     size=18, colour=RGBColor(0xC8, 0xD8, 0xE2))
text(s, Inches(0.9), Inches(6.15), Inches(11.5), Inches(0.6),
     "Thank you  ·  Questions", size=22, colour=TEAL, bold=True)
notes(s, """
Close on the second paragraph. It is the sentence that separates this work from a
competent implementation of someone else's idea.

Then offer the live demonstration: the real-certificate window needs no Docker and no
laboratory. Type revoked.badssl.com, press Examine host, and the whole argument is on
screen in thirty seconds.
""")

# ======================================================================
s = blank()
header(s, "Backup — numbers you may be asked for")
table(s, ["Quantity", "Value", "Where it comes from"], [
    ["Weight vector", "0.33, 0.17, 0.12, 0.08, 0.07, 0.07, 0.06, 0.06, 0.02, 0.02", "C1–C7, solved under constraint"],
    ["θ_low / θ_high / ε", "0.30 / 0.65 / 0.01", "C2+C4 / max-headroom / R1–R4"],
    ["Floors", "3 Deny @ 0.66, 6 Step-up @ 0.31", "θ + ε, no independent freedom"],
    ["q_ref, σ_min, σ_fail, τ", "40 h, 112, 80 bits, 0.40", "solved / NIST SP 800-63B-4 / policy"],
    ["Σ over PKI features", "0.71  > 0.50", "C6 — the thesis, quantified"],
    ["Corpus", "7 × 4,000 = 28,000, seed 17", "±0.30 pp worst-case SE"],
    ["Ops per decision", "≈ 33 primitive operations", "19 core + 1 fold + 9 floors + 2 + 2"],
    ["Codebase", "12,331 C#, 347 XAML, 5,441 Python", "Table 5"],
    ["Verification", "1,070 checks across seven layers", "Testing SOP"],
], top=Inches(1.7), size=12.5, col_widths=[3, 5, 4])
notes(s, """
Keep this slide hidden unless needed.

If asked about the code size: the delivered client is slightly larger than Table 5
because five operator features were added after the write-up froze. Python is 5,441 to
the line, and Core, Pki, Tests and Uat are exact.
""")


def main(output):
    deck.save(output)
    print(f"  wrote {output}")
    print(f"  {len(deck.slides.__iter__.__self__._sldIdLst)} slides")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "RiskGate-Thesis-Presentation.pptx")
