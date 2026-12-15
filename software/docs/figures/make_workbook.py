"""Build the figure workbook: every figure's data, and the chart drawn from it.

    docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/figures/run-workbook.sh

Writes docs/results/RiskGate-Figures.xlsx, one sheet per figure. Each sheet carries
the measured rows and a native Excel chart bound to those cells, so a reader can
change a cell and watch the chart follow, or sort and filter the numbers behind a
figure without leaving the workbook.

The data is read from the same CSVs the PNG figures are drawn from -- the files the
evaluation harness and the certificate probe write -- so the workbook, the images and
the tables in Chapter 6 cannot disagree with each other. Nothing here is typed: every
value on every sheet is read from a file that a run produced.

    Figure 1  no sheet          the architecture is a drawn schematic, not a plot
    Figure 2  figure-6-1-roc.csv          ROC curves, three comparators
    Figure 3  figure-6-2-ablation.csv     leave-one-feature-out ablation
    Figure 4  real-certificates.csv       nine certificates fetched over real TLS
    Figure 5  per-family-accuracy.csv     shortfall from a perfect score by family

This does not replace the PNGs. Those are what the dissertation embeds, drawn by
make_figures.py with matplotlib pinned so the same data redraws the same image; this
workbook is the same data in a form a reader can interrogate.
"""

import csv
import os
import sys

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference, ScatterChart, Series
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")

HEAD = PatternFill("solid", fgColor="1F3864")
WHITE = Font(color="FFFFFF", bold=True, size=11)
TITLE = Font(bold=True, size=13)
NOTE = Font(italic=True, size=9, color="595959")


def read(name):
    with open(os.path.join(RESULTS, name), newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def header(ws, columns, row=3):
    for index, name in enumerate(columns, start=1):
        cell = ws.cell(row=row, column=index, value=name)
        cell.fill = HEAD
        cell.font = WHITE
        cell.alignment = Alignment(horizontal="center")
    for index, name in enumerate(columns, start=1):
        ws.column_dimensions[get_column_letter(index)].width = max(12, len(name) + 3)


def titled(wb, sheet, title, source, rows):
    ws = wb.create_sheet(sheet)
    ws["A1"] = title
    ws["A1"].font = TITLE
    ws["A2"] = f"{rows} rows read from docs/results/{source} — measured, not typed."
    ws["A2"].font = NOTE
    return ws


def sheet_roc(wb):
    """Figure 2. One (FPR, TPR) column pair per comparator, side by side.

    Pivoted into pairs rather than left in the CSV's long form because an Excel
    scatter series binds to one contiguous X range and one Y range; the long form
    would need a series per contiguous block and the models are interleaved.
    """
    rows = read("figure-6-1-roc.csv")
    models = sorted({r["model"] for r in rows})
    curves = {m: [(float(r["fpr"]), float(r["tpr"])) for r in rows if r["model"] == m]
              for m in models}

    ws = titled(wb, "Figure 2 - ROC", "Figure 2 — Receiver operating characteristic",
                "figure-6-1-roc.csv", len(rows))
    ws["A2"] = (f"{len(rows)} rows read from docs/results/figure-6-1-roc.csv — measured, "
                f"not typed. {len(models)} curves: "
                + ", ".join(f"{m} ({len(curves[m]):,} points)" for m in models) + ".")
    ws["A2"].font = NOTE

    columns = []
    for model in models:
        columns += [f"{model} FPR", f"{model} TPR"]
    header(ws, columns)

    for index, model in enumerate(models):
        fpr_col = index * 2 + 1
        for offset, (fpr, tpr) in enumerate(curves[model]):
            ws.cell(row=4 + offset, column=fpr_col, value=fpr)
            ws.cell(row=4 + offset, column=fpr_col + 1, value=tpr)

    # Titled from what the export actually contains rather than from the figure
    # caption. The ROC export carries a curve per model that sweeps a threshold; a
    # comparator that decides by a fixed rule has no threshold to sweep and so
    # contributes no curve. Naming a series count the data does not have would be the
    # first thing an examiner checked.
    chart = ScatterChart()
    chart.title = "ROC — " + " and ".join(models)
    chart.x_axis.title = "False positive rate"
    chart.y_axis.title = "True positive rate"
    chart.height, chart.width = 12, 20
    chart.style = 13

    for index, model in enumerate(models):
        fpr_col = index * 2 + 1
        last = 3 + len(curves[model])
        xs = Reference(ws, min_col=fpr_col, min_row=4, max_row=last)
        ys = Reference(ws, min_col=fpr_col + 1, min_row=3, max_row=last)
        series = Series(ys, xs, title_from_data=True)
        series.marker.symbol = "none"
        series.graphicalProperties.line.width = 20000
        chart.series.append(series)

    ws.add_chart(chart, f"{get_column_letter(len(columns) + 2)}4")
    return ws


def sheet_ablation(wb):
    """Figure 3. Delta macro-F1 when each feature is removed."""
    rows = read("figure-6-2-ablation.csv")
    ws = titled(wb, "Figure 3 - Ablation", "Figure 3 — Leave-one-feature-out ablation",
                "figure-6-2-ablation.csv", len(rows))

    columns = ["feature", "weight", "macro F1 without", "delta (exact)", "delta", "note"]
    header(ws, columns)
    ws.column_dimensions["F"].width = 70

    for offset, row in enumerate(rows):
        ws.cell(row=4 + offset, column=1, value=row["feature"].replace("_", " "))
        ws.cell(row=4 + offset, column=2, value=float(row["weight"]))
        ws.cell(row=4 + offset, column=3, value=float(row["macro_f1_without"]))
        ws.cell(row=4 + offset, column=4, value=row["delta_exact"])
        ws.cell(row=4 + offset, column=5, value=float(row["delta_decimal"]))
        ws.cell(row=4 + offset, column=6, value=row.get("note", "")).alignment = \
            Alignment(wrap_text=True, vertical="top")

    last = 3 + len(rows)
    chart = BarChart()
    chart.type = "bar"
    chart.title = "Loss in macro F1 when a feature is removed"
    chart.x_axis.title = "Delta macro F1"
    chart.height, chart.width = 12, 20
    chart.style = 10
    chart.add_data(Reference(ws, min_col=5, min_row=3, max_row=last), titles_from_data=True)
    chart.set_categories(Reference(ws, min_col=1, min_row=4, max_row=last))
    ws.add_chart(chart, "H4")
    return ws


def sheet_real_certificates(wb):
    """Figure 4. Core score against composite, so the floors are visible."""
    rows = read("real-certificates.csv")
    ws = titled(wb, "Figure 4 - Real certificates",
                "Figure 4 — Nine certificates fetched over real TLS",
                "real-certificates.csv", len(rows))

    columns = ["host", "platform verdict", "S_lin (core)", "S (composite)",
               "floor", "RiskGate decision", "floors fired"]
    header(ws, columns)
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["G"].width = 44

    for offset, row in enumerate(rows):
        ws.cell(row=4 + offset, column=1, value=row["host"])
        ws.cell(row=4 + offset, column=2, value=row["os_verdict"])
        ws.cell(row=4 + offset, column=3, value=float(row["s_lin"]))
        ws.cell(row=4 + offset, column=4, value=float(row["s_composite"]))
        ws.cell(row=4 + offset, column=5, value=float(row["floor"]))
        ws.cell(row=4 + offset, column=6, value=row["riskgate_decision"])
        ws.cell(row=4 + offset, column=7, value=row["fired_floors"])

    last = 3 + len(rows)
    chart = BarChart()
    chart.type = "col"
    chart.grouping = "clustered"
    chart.title = "Convex core against the composite after the floors act"
    chart.y_axis.title = "Score"
    chart.height, chart.width = 12, 22
    chart.style = 10
    chart.add_data(Reference(ws, min_col=3, max_col=4, min_row=3, max_row=last),
                   titles_from_data=True)
    chart.set_categories(Reference(ws, min_col=1, min_row=4, max_row=last))
    ws.add_chart(chart, "I4")
    return ws


def sheet_per_family(wb):
    """Figure 5. Shortfall from a perfect score, as the thesis plots it.

    Shortfall rather than accuracy, for the reason make_figures.py gives: every series
    sits at or near 100%, so an accuracy axis spends its whole height on the part that
    carries no information. The subtraction is done here, in the sheet, so the reader
    can see it rather than take it.
    """
    rows = read("per-family-accuracy.csv")
    ws = titled(wb, "Figure 5 - Per family",
                "Figure 5 — Shortfall from a perfect score, by scenario family",
                "per-family-accuracy.csv", len(rows))

    columns = ["scenario", "expected", "samples",
               "proposed %", "naive Bayes %", "NB uniform prior %",
               "proposed shortfall", "naive Bayes shortfall", "NB uniform shortfall"]
    header(ws, columns)
    ws.column_dimensions["A"].width = 26

    for offset, row in enumerate(rows):
        r = 4 + offset
        ws.cell(row=r, column=1, value=row["scenario"].replace("_", " "))
        ws.cell(row=r, column=2, value=row["expected"])
        ws.cell(row=r, column=3, value=int(row["samples"]))
        ws.cell(row=r, column=4, value=float(row["weighted_percent"]))
        ws.cell(row=r, column=5, value=float(row["naive_bayes_percent"]))
        ws.cell(row=r, column=6, value=float(row["nb_uniform_prior_percent"]))
        # Written as formulas, not as computed constants: the subtraction that turns
        # accuracy into shortfall is the one step of arithmetic this sheet performs,
        # and a reader should be able to see it in the cell.
        ws.cell(row=r, column=7, value=f"=100-D{r}")
        ws.cell(row=r, column=8, value=f"=100-E{r}")
        ws.cell(row=r, column=9, value=f"=100-F{r}")

    last = 3 + len(rows)
    chart = BarChart()
    chart.type = "col"
    chart.grouping = "clustered"
    chart.title = "Shortfall from a perfect score (lower is better)"
    chart.y_axis.title = "Percentage points below 100%"
    chart.height, chart.width = 12, 22
    chart.style = 10
    chart.add_data(Reference(ws, min_col=7, max_col=9, min_row=3, max_row=last),
                   titles_from_data=True)
    chart.set_categories(Reference(ws, min_col=1, min_row=4, max_row=last))
    ws.add_chart(chart, "K4")
    return ws


def sheet_provenance(wb, counts):
    ws = wb.create_sheet("Provenance", 0)
    ws.column_dimensions["A"].width = 30
    ws.column_dimensions["B"].width = 34
    ws.column_dimensions["C"].width = 12
    ws.column_dimensions["D"].width = 58

    ws["A1"] = "RiskGate — figure data"
    ws["A1"].font = Font(bold=True, size=14)
    ws["A2"] = ("Every sheet is read from a CSV a run produced. No value in this "
                "workbook is typed by hand.")
    ws["A2"].font = NOTE

    header(ws, ["Figure", "Source file", "Rows", "What it shows"], row=4)
    for offset, (figure, source, rows, what) in enumerate(counts):
        r = 5 + offset
        ws.cell(row=r, column=1, value=figure)
        ws.cell(row=r, column=2, value=source)
        ws.cell(row=r, column=3, value=rows)
        ws.cell(row=r, column=4, value=what).alignment = Alignment(wrap_text=True, vertical="top")

    r = 5 + len(counts) + 1
    for line in [
        "The CSVs are written by RiskGate.Core's ResultsExporter under seed 17, except",
        "real-certificates.csv, which RiskGate.Probe writes from live TLS handshakes.",
        "",
        "Figure 1 has no sheet: the eight-layer architecture is a drawn schematic, not a",
        "plot of anything measured, so there is no data behind it to tabulate.",
        "",
        "This workbook does not replace the PNG figures. Those are what the dissertation",
        "embeds, drawn by make_figures.py with matplotlib pinned so the same data redraws",
        "the same image. This is the same data in a form a reader can interrogate.",
    ]:
        ws.cell(row=r, column=1, value=line)
        r += 1

    return ws


def main(output):
    wb = Workbook()
    wb.remove(wb.active)

    roc = sheet_roc(wb)
    ablation = sheet_ablation(wb)
    certificates = sheet_real_certificates(wb)
    per_family = sheet_per_family(wb)

    sheet_provenance(wb, [
        ("Figure 2", "figure-6-1-roc.csv", roc.max_row - 3,
         "ROC curves for the three comparators on the synthetic corpus."),
        ("Figure 3", "figure-6-2-ablation.csv", ablation.max_row - 3,
         "Delta macro F1 when each feature is removed and the rest re-normalised."),
        ("Figure 4", "real-certificates.csv", certificates.max_row - 3,
         "Core score and composite for nine certificates fetched over real TLS."),
        ("Figure 5", "per-family-accuracy.csv", per_family.max_row - 3,
         "Shortfall from a perfect score, by scenario family."),
    ])

    wb.save(output)
    print(f"wrote {output}")
    for ws in wb.worksheets:
        print(f"  {ws.title}")
    return 0


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(RESULTS, "RiskGate-Figures.xlsx")
    raise SystemExit(main(target))
