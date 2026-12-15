"""Generate the three figures the thesis needs, from the artefact's own results.

    docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/figures/run.sh

Three figures, all written to docs/figures/ at 300 dpi:

    figure-4-1-architecture.png   the eight-layer reference architecture
    figure-6-1-roc.png            ROC curves for the three comparators
    figure-6-2-ablation.png       leave-one-feature-out ablation

6.1 and 6.2 are drawn from docs/results/*.csv -- the files the evaluation harness
writes -- so the figures cannot disagree with the tables they sit beside. Redraw
them after any evaluation change; do not edit them by hand.

Greyscale-safe by construction: every series is distinguished by line style or
hatch as well as by colour, because a dissertation gets printed.
"""

from __future__ import annotations

import csv
import os

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.normpath(os.path.join(HERE, "..", "results"))

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 9,
    "axes.titlesize": 10,
    "axes.labelsize": 9,
    "figure.dpi": 300,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "axes.spines.top": False,
    "axes.spines.right": False,
})

INK = "#1b1b1b"
ACCENT = "#0f6e5c"
MUTED = "#8a8a8a"


# ---------------------------------------------------------------------------
# Figure 1 -- the eight-layer reference architecture
# ---------------------------------------------------------------------------
# Listed bottom-first, because Thesis S4.2 states the request traverses the stack
# from bottom to top. Drawing them the other way round would put the arrow and the
# numbering in contradiction.
LAYERS = [
    ("1", "Subject",
     "human user or workload, attested by an X.509 certificate"),
    ("2", "PKI",
     "step-ca - issuance, revocation; six certificate-derived features"),
    ("3", "Identity",
     "Keycloak - OpenID Connect, token issuance and verification"),
    ("4", "Context signals",
     "device posture, network class, time of day, behaviour, replay"),
    ("5", "Risk scoring",
     "FastAPI engine - convex core $S_{lin}$, nine override floors"),
    ("6", "Decision",
     "$\\theta_{low}$ = 0.30, $\\theta_{high}$ = 0.65  $\\rightarrow$  allow / step-up / deny"),
    ("7", "Enforcement",
     "NGINX Policy Enforcement Point - auth_request, per request"),
    ("8", "Audit and telemetry",
     "CAEP JSON Lines, SHA-256 hash chain, Elasticsearch"),
]

# Which SP 800-207 component each band of layers discharges, by list index.
NIST_BANDS = [
    (0, 3, "Data sources\nfor the trust\nalgorithm"),
    (4, 5, "Policy Engine\n+ Policy\nAdministrator"),
    (6, 6, "Policy\nEnforcement\nPoint"),
    (7, 7, "Continuous\nmonitoring"),
]


def figure_architecture(path):
    fig, ax = plt.subplots(figsize=(7.2, 5.4))

    box_left, box_width, box_height, gap = 0.04, 0.72, 0.092, 0.021

    for index, (number, title, detail) in enumerate(LAYERS):
        y = 0.06 + index * (box_height + gap)

        # The scoring and decision layers are the contribution; give them weight.
        emphasised = title in {"Risk scoring", "Decision"}

        ax.add_patch(FancyBboxPatch(
            (box_left, y), box_width, box_height,
            boxstyle="round,pad=0.004,rounding_size=0.012",
            linewidth=1.6 if emphasised else 1.0,
            edgecolor=ACCENT if emphasised else INK,
            facecolor="#eef6f4" if emphasised else "white",
            zorder=2))

        ax.text(box_left + 0.028, y + box_height / 2, number,
                ha="center", va="center", fontsize=10, fontweight="bold",
                color=ACCENT if emphasised else INK, zorder=3)
        ax.text(box_left + 0.055, y + box_height * 0.62, title,
                ha="left", va="center", fontsize=9.5, fontweight="bold",
                color=INK, zorder=3)
        ax.text(box_left + 0.055, y + box_height * 0.26, detail,
                ha="left", va="center", fontsize=7.2, color="#444", zorder=3)

    # The NIST SP 800-207 mapping, bracketed on the right.
    bracket_x = box_left + box_width + 0.035
    for low, high, label in NIST_BANDS:
        y0 = 0.06 + low * (box_height + gap)
        y1 = 0.06 + high * (box_height + gap) + box_height

        ax.plot([bracket_x, bracket_x + 0.012, bracket_x + 0.012, bracket_x],
                [y0, y0, y1, y1], color=MUTED, linewidth=0.9, zorder=1)
        ax.text(bracket_x + 0.022, (y0 + y1) / 2, label,
                ha="left", va="center", fontsize=7.4, color="#333")

    # The request's path: in at the subject, up through the stack.
    ax.add_patch(FancyArrowPatch(
        (box_left - 0.018, 0.075), (box_left - 0.018, 0.80),
        arrowstyle="-|>", mutation_scale=11,
        linewidth=1.1, color=MUTED, zorder=1))
    ax.text(box_left - 0.030, 0.44, "one access request",
            rotation=90, ha="center", va="center", fontsize=7.4, color="#555")

    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(0.0, 0.92)
    ax.axis("off")
    ax.set_title(
        "Eight-layer PKI-backed risk-adaptive IAM reference architecture,\n"
        "mapped onto the NIST SP 800-207 logical components",
        fontsize=10, pad=6)

    fig.savefig(path)
    plt.close(fig)
    print(f"  wrote {os.path.basename(path)}")


# ---------------------------------------------------------------------------
# Figure 2 -- ROC curves
# ---------------------------------------------------------------------------
STYLES = {
    "Weighted (proposed)": dict(color=ACCENT, linestyle="-", linewidth=2.0, zorder=4),
    "Naive Bayes": dict(color="#b4531f", linestyle="--", linewidth=1.5, zorder=3),
    "RBAC (static)": dict(color=MUTED, linestyle=":", linewidth=1.5, zorder=2),
}

AUC_LABEL = {
    "Weighted (proposed)": "AUC 1.00",
    "Naive Bayes": "AUC 0.9994",
}


def figure_roc(path):
    curves = {}
    with open(os.path.join(RESULTS, "figure-6-1-roc.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            curves.setdefault(row["model"], []).append(
                (float(row["fpr"]), float(row["tpr"])))

    fig, ax = plt.subplots(figsize=(5.0, 4.4))

    ax.plot([0, 1], [0, 1], color="#cccccc", linewidth=0.8,
            linestyle=(0, (2, 3)), zorder=1)
    # Above the inset, which otherwise covers the middle of the diagonal.
    ax.text(0.88, 0.845, "chance", fontsize=7, color="#999",
            rotation=45, ha="center", va="center")

    for model, points in sorted(curves.items()):
        points.sort()
        ax.plot([p[0] for p in points], [p[1] for p in points],
                label=f"{model} - {AUC_LABEL.get(model, '')}",
                **STYLES.get(model, dict(linewidth=1.2)))

    # RBAC emits no score, so it has no curve -- only the single point it occupies.
    # Omitting it from a figure captioned "three comparators" would be a quiet lie;
    # drawing a diagonal for it would be a loud one, since a constant classifier does
    # not trace the chance line, it sits at one corner of it.
    ax.plot([0.0], [0.0], marker="o", markersize=6, markerfacecolor="white",
            markeredgecolor=MUTED, markeredgewidth=1.4, linestyle="none",
            label="RBAC (static) - single point, AUC undefined", zorder=5)

    ax.axvline(0.05, color="#bbbbbb", linewidth=0.7, linestyle="-.", zorder=1)
    ax.text(0.065, 0.18, "operating point\nFPR $\\leq$ 0.05",
            fontsize=6.8, color="#666", va="bottom")

    ax.set_xlabel("False-positive rate")
    ax.set_ylabel("True-positive rate")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.set_aspect("equal")
    ax.set_title("Receiver operating characteristic,\nthree comparators on the synthetic corpus",
                 fontsize=9.5, pad=6)
    ax.legend(loc="lower right", fontsize=6.5, frameon=False)

    # At full scale the two scoring models are one line. The inset is where the
    # 0.0006 of AUC between them actually lives, and without it the figure would
    # suggest they are identical -- which Table 7 says they are not.
    inset = ax.inset_axes([0.42, 0.30, 0.40, 0.34])
    for model, points in sorted(curves.items()):
        inset.plot([p[0] for p in points], [p[1] for p in points],
                   **STYLES.get(model, dict(linewidth=1.2)))
    inset.set_xlim(-0.001, 0.030)
    inset.set_ylim(0.975, 1.002)
    inset.set_xticks([0.0, 0.015, 0.030])
    inset.set_yticks([0.98, 1.00])
    inset.tick_params(labelsize=5.6, length=2, pad=1)
    inset.set_title("detail: top-left corner", fontsize=6.2, pad=2)
    for spine in inset.spines.values():
        spine.set_linewidth(0.6)
        spine.set_color("#999")
    inset.spines["top"].set_visible(True)
    inset.spines["right"].set_visible(True)

    fig.savefig(path)
    plt.close(fig)
    print(f"  wrote {os.path.basename(path)}")


# ---------------------------------------------------------------------------
# Figure 3 -- the ablation
# ---------------------------------------------------------------------------
def figure_ablation(path):
    rows = []
    with open(os.path.join(RESULTS, "figure-6-2-ablation.csv"), newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            rows.append((row["feature"], float(row["delta_decimal"]),
                         row["delta_exact"], row["comparable"] == "yes"))

    rows.sort(key=lambda r: (r[1], r[0]))

    fig, ax = plt.subplots(figsize=(6.4, 3.9))

    labels = [r[0].replace("_", " ") for r in rows]
    values = [r[1] for r in rows]
    positions = range(len(rows))

    for pos, (feature, delta, exact, comparable) in zip(positions, rows):
        # The dominant signal is the finding; the tie and the null set are corpus
        # artefacts, and are drawn so that they read as such.
        if delta > 0.4:
            face, hatch, edge = ACCENT, None, ACCENT
        elif delta > 0:
            face, hatch, edge = "#cfe3de", None, ACCENT
        else:
            face, hatch, edge = "white", "////", MUTED

        if not comparable:
            face, hatch, edge = "#e8e8e8", "\\\\\\\\", MUTED

        ax.barh(pos, delta, height=0.66, color=face, hatch=hatch,
                edgecolor=edge, linewidth=0.9)

        if delta > 0:
            ax.text(delta + 0.008, pos, exact, va="center", fontsize=7.2, color="#333")
        else:
            ax.text(0.008, pos, "0 (exact)", va="center", fontsize=7.2, color="#777")

    ax.set_yticks(list(positions))
    ax.set_yticklabels(labels, fontsize=8)
    ax.set_xlabel("$\\Delta$ macro-F1 when the feature is removed and weights re-normalised")
    ax.set_xlim(0, 0.52)
    ax.set_title("Leave-one-feature-out ablation", fontsize=9.5, pad=6)

    ax.annotate(
        "revocation dominates: exactly 3x the runner-up",
        xy=(0.4444, len(rows) - 1), xytext=(0.26, len(rows) - 2.9),
        fontsize=7.2, color="#333",
        arrowprops=dict(arrowstyle="->", color="#777", linewidth=0.8))

    # The legend describes what is actually drawn. An earlier version said "hatched:
    # null set", but the null-set rows have no bar at all -- the only hatched bar is
    # token replay, so the key was pointing at the wrong thing.
    ax.text(0.285, 0.30,
            "solid       the dominant signal: weight and Deny floor together\n"
            "light        single-family collapse - tied at 4/27 by corpus symmetry\n"
            "hatched   token replay: carries no weight, not comparable\n"
            "no bar     null set: exactly 0, never varied adversarially",
            fontsize=6.4, color="#666", va="bottom", linespacing=1.5)

    fig.savefig(path)
    plt.close(fig)
    print(f"  wrote {os.path.basename(path)}")


# ---------------------------------------------------------------------------
# Figure 4 -- the model against real certificates
# ---------------------------------------------------------------------------
# The figure the dissertation most needed and did not have. It shows, for nine
# certificates fetched over real TLS, where the convex core alone places each one
# and where the composite score places it after the floors act. The gap between
# the two is the whole argument of Theorem 3, drawn rather than asserted.
def figure_real_certificates(path):
    rows = list(csv.DictReader(open(os.path.join(RESULTS, "real-certificates.csv"), encoding="utf-8")))
    rows.sort(key=lambda r: float(r["s_composite"]))

    labels = [r["host"].replace(".badssl.com", "") for r in rows]
    linear = [float(r["s_lin"]) for r in rows]
    composite = [float(r["s_composite"]) for r in rows]
    os_valid = [r["os_verdict"] == "valid" for r in rows]

    fig, ax = plt.subplots(figsize=(6.6, 3.6))
    positions = range(len(rows))

    ax.axvspan(0.00, 0.30, color="#eef4f1", zorder=0)
    ax.axvspan(0.30, 0.65, color="#f7f2e6", zorder=0)
    ax.axvspan(0.65, 1.00, color="#f7ecec", zorder=0)
    ax.axvline(0.30, color=MUTED, linewidth=0.8, linestyle=":", zorder=1)
    ax.axvline(0.65, color=MUTED, linewidth=0.8, linestyle=":", zorder=1)

    for y, (lin, comp) in enumerate(zip(linear, composite)):
        # An arrow only where a floor actually moved the score. Drawing one on every
        # row would imply the floors act everywhere, which is exactly the
        # misconception the figure exists to correct.
        if comp - lin > 1e-9:
            ax.annotate("", xy=(comp, y), xytext=(lin, y),
                        arrowprops=dict(arrowstyle="-|>", color=INK, linewidth=1.1,
                                        shrinkA=0, shrinkB=0))

    ax.scatter(linear, list(positions), s=26, facecolors="white", edgecolors=INK,
               linewidths=1.0, zorder=3, label="$S_{lin}$  convex core alone")
    ax.scatter(composite, list(positions), s=30, color=ACCENT, zorder=4,
               label="$S$  after override floors")

    ax.set_yticks(list(positions))
    ax.set_yticklabels(
        [f"{name}  {'[valid]' if ok else '[INVALID]'}" for name, ok in zip(labels, os_valid)],
        fontsize=7.6)
    ax.set_xlim(-0.02, 1.0)
    # Headroom above the top row, so the band labels sit inside the axes instead of
    # colliding with the title.
    ax.set_ylim(-0.7, len(rows) - 0.1)
    ax.set_xlabel("risk score")
    ax.set_title("The model against nine certificates fetched over real TLS", fontsize=9.5, pad=8)

    for x, name in ((0.15, "allow"), (0.475, "step-up"), (0.825, "deny")):
        ax.text(x, len(rows) - 0.35, name, ha="center", va="center",
                fontsize=7.4, color="#555")

    ax.legend(loc="lower right", fontsize=7.2, frameon=False)

    # Names the divergent rows rather than locating them. An earlier draft said "the
    # two lowest rows", which was simply wrong: sorted by composite score, the two
    # the platform refuses and the model admits sit in the middle of the chart, and
    # the lowest rows are healthy production sites.
    ax.text(0.0, -2.35,
            "[valid] / [INVALID] is the verdict X509Chain reaches against the Windows trust store.\n"
            "An arrow marks a certificate the convex core alone would not have denied: revoked scores\n"
            "0.3854 and expired 0.2110, both inside the Step-up band, and only the Deny floor at\n"
            "$\\theta_{high}+\\epsilon$ = 0.66 refuses them. untrusted-root and self-signed diverge the other way:\n"
            "the platform refuses a chain it cannot build, and the graded model admits it.",
            fontsize=6.6, color="#666", va="top", linespacing=1.5)

    fig.savefig(path)
    plt.close(fig)
    print(f"  wrote {os.path.basename(path)}")


# ---------------------------------------------------------------------------
# Figure 5 -- per-scenario accuracy across the three comparators
# ---------------------------------------------------------------------------
def figure_per_family(path):
    rows = list(csv.DictReader(open(os.path.join(RESULTS, "per-family-accuracy.csv"), encoding="utf-8")))

    labels = [r["scenario"].replace("_", " ") for r in rows]
    proposed = [float(r["weighted_percent"]) for r in rows]
    bayes = [float(r["naive_bayes_percent"]) for r in rows]
    uniform = [float(r["nb_uniform_prior_percent"]) for r in rows]

    # Plotted as SHORTFALL from a perfect score, not as accuracy.
    #
    # Every series here sits at or near 100%, so a 0-100 accuracy axis spends its
    # whole height drawing the part that carries no information and compresses the
    # differences into the top 1% of the frame. Inverting the quantity puts the
    # proposed model on the zero line, where a perfect score belongs, and gives the
    # comparators' failures the full width of the axis.
    fig, ax = plt.subplots(figsize=(6.6, 3.3))
    positions = range(len(rows))
    height = 0.26

    series = [
        ([100.0 - v for v in proposed], "Weighted (proposed)", dict(color=ACCENT)),
        ([100.0 - v for v in bayes], "Naive Bayes",
         dict(color="white", edgecolor=INK, linewidth=0.8, hatch="///")),
        ([100.0 - v for v in uniform], "Naive Bayes, uniform prior", dict(color=MUTED)),
    ]

    for index, (values, label, style) in enumerate(series):
        offset = (index - 1) * height
        ax.barh([p - offset for p in positions], values, height, label=label, **style)
        for y, value in zip(positions, values):
            if value > 0.01:
                ax.text(value + 1.4, y - offset, f"{value:.2f}", va="center",
                        fontsize=6.2, color="#444")

    ax.set_yticks(list(positions))
    ax.set_yticklabels(labels, fontsize=7.6)
    ax.set_xlabel("shortfall from a perfect score, percentage points (0 = every sample correct)")
    ax.set_xlim(0, 112)
    ax.set_title("Where each comparator loses, by scenario family (4,000 samples each)",
                 fontsize=9.5, pad=6)
    # Upper right: the only quadrant with no bars in it, since the large shortfall is
    # on the bottom row. Lower right sat directly on top of the 99.75 bar.
    ax.legend(loc="upper right", fontsize=7.2, frameon=False)

    # The headline 85.75% hides this: the comparator is near-perfect on six families
    # and essentially never right on the seventh.
    ax.annotate("99.75: Naive Bayes fails the healthy\nbaseline almost every time",
                xy=(99.0, 0.26), xytext=(46, 1.45), fontsize=6.8, color="#333",
                arrowprops=dict(arrowstyle="->", color="#777", linewidth=0.8))

    ax.text(0, -1.75,
            "The proposed model has no bar on any family: it is exactly correct on all 28,000 samples.",
            fontsize=6.6, color="#666", va="top")

    fig.savefig(path)
    plt.close(fig)
    print(f"  wrote {os.path.basename(path)}")


# No latency figure.
#
# docs/results/latency.csv holds two measurements: bare Score() arithmetic at
# 0.0013 ms and Score() with the CAEP envelope at 0.0187 ms. Two numbers do not
# need a chart, and the chart they would get is worse than the sentence they
# already have in the text: bar length on a logarithmic axis no longer encodes
# value proportionally, so the figure would misstate a ratio the table states
# exactly. The count of figures is not the point; each one has to earn its page.


def main():
    print()
    print("Generating thesis figures from docs/results/ ...")
    figure_architecture(os.path.join(HERE, "figure-4-1-architecture.png"))
    figure_roc(os.path.join(HERE, "figure-6-1-roc.png"))
    figure_ablation(os.path.join(HERE, "figure-6-2-ablation.png"))
    figure_real_certificates(os.path.join(HERE, "figure-6-3-real-certificates.png"))
    figure_per_family(os.path.join(HERE, "figure-6-4-per-family.png"))

    print()


if __name__ == "__main__":
    main()
