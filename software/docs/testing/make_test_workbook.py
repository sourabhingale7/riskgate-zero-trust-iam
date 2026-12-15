"""Build the test-results workbook: every check the artefact runs, and its outcome.

    docker run --rm -v "$PWD:/w" -w /w python:3.12-slim sh docs/testing/run-test-workbook.sh

The figure workbook answers "what did the model conclude". This one answers the
question an examiner asks next: "how do you know it works, and can I see every
check rather than a count?" A summary line saying 365 tests passed is a claim; a
sheet naming all 365 with their outcomes is evidence.

Nothing here is typed by hand. Every row is read from an artefact a runner wrote:
the TRX the .NET test host emits, the JUnit XML pytest emits, the CSVs the UAT
runner and the three UI harnesses export, and the result set the evaluation
harness exports. Re-running the suites and re-running this script reproduces the
workbook; editing the workbook changes nothing, because it is an output.
"""

import csv
import os
import sys
import xml.etree.ElementTree as ET

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

RESULTS = os.path.join("docs", "results")
TESTING = os.path.join("docs", "testing")

TRX_NS = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}

HEAD_FILL = PatternFill("solid", fgColor="1F3B4D")
HEAD_FONT = Font(color="FFFFFF", bold=True)
PASS_FILL = PatternFill("solid", fgColor="D8EFD8")
FAIL_FILL = PatternFill("solid", fgColor="F6D0D0")
SKIP_FILL = PatternFill("solid", fgColor="FDF3D0")
TITLE_FONT = Font(bold=True, size=13)
NOTE_FONT = Font(italic=True, color="555555", size=9)


def read_csv(name, folder=RESULTS):
    path = os.path.join(folder, name)
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8-sig") as handle:
        return list(csv.DictReader(handle))


def verdict_fill(value):
    """Colour a cell by outcome. Skips are yellow, never green: a check that did
    not run is not a check that passed, and the workbook must not blur the two."""
    text = (value or "").strip().lower()
    if text in ("pass", "passed", "ok", "true"):
        return PASS_FILL
    if text in ("skip", "skipped", "no output", "notexecuted"):
        return SKIP_FILL
    if text:
        return FAIL_FILL
    return None


def sheet(wb, title, heading, source, columns, rows, widths=None, verdict_col=None):
    """One sheet: a title, the artefact it was read from, a header row, then data.

    The source line matters more than it looks. A reader who doubts a number needs
    to know which file to open, and naming it on the sheet removes the guesswork."""
    ws = wb.create_sheet(title[:31])

    ws["A1"] = heading
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"source: {source}"
    ws["A2"].font = NOTE_FONT

    for index, name in enumerate(columns, start=1):
        cell = ws.cell(row=4, column=index, value=name)
        cell.fill = HEAD_FILL
        cell.font = HEAD_FONT
        cell.alignment = Alignment(vertical="center", wrap_text=True)

    for offset, row in enumerate(rows, start=5):
        for index, value in enumerate(row, start=1):
            cell = ws.cell(row=offset, column=index, value=value)
            cell.alignment = Alignment(vertical="top", wrap_text=True)
        if verdict_col is not None:
            fill = verdict_fill(str(row[verdict_col]))
            if fill:
                ws.cell(row=offset, column=verdict_col + 1).fill = fill

    for index, width in enumerate(widths or [], start=1):
        ws.column_dimensions[get_column_letter(index)].width = width

    ws.freeze_panes = "A5"
    return ws


# --------------------------------------------------------------------------
# Layer 1 -- the .NET unit suite, read from the TRX the test host wrote
# --------------------------------------------------------------------------

def load_xunit():
    path = os.path.join(TESTING, "xunit.trx")
    if not os.path.exists(path):
        return []

    tree = ET.parse(path)
    rows = []

    for result in tree.getroot().findall(".//t:UnitTestResult", TRX_NS):
        name = result.get("testName", "")
        # The TRX carries the fully-qualified name; splitting it lets a reader sort
        # by test class, which is how the suite is actually organised.
        fixture, _, test = name.rpartition(".")
        if "(" in test and "." in fixture:
            pass
        duration = result.get("duration", "00:00:00")
        try:
            hours, minutes, seconds = duration.split(":")
            ms = (int(hours) * 3600 + int(minutes) * 60 + float(seconds)) * 1000.0
        except ValueError:
            ms = 0.0
        rows.append([
            fixture.replace("RiskGate.Tests.", ""),
            test,
            result.get("outcome", ""),
            round(ms, 3),
        ])

    return sorted(rows, key=lambda r: (r[0], r[1]))


# --------------------------------------------------------------------------
# Layer 2 -- the engine suite, read from the JUnit XML pytest wrote
# --------------------------------------------------------------------------

def load_pytest():
    path = os.path.join(TESTING, "pytest.xml")
    if not os.path.exists(path):
        return []

    tree = ET.parse(path)
    rows = []

    for case in tree.getroot().iter("testcase"):
        if case.find("failure") is not None or case.find("error") is not None:
            outcome = "Failed"
        elif case.find("skipped") is not None:
            outcome = "Skipped"
        else:
            outcome = "Passed"
        rows.append([
            case.get("classname", ""),
            case.get("name", ""),
            outcome,
            round(float(case.get("time", 0.0)) * 1000.0, 3),
        ])

    return sorted(rows, key=lambda r: (r[0], r[1]))


def counts(rows, index):
    passed = sum(1 for r in rows if str(r[index]).strip().lower() in ("pass", "passed"))
    skipped = sum(1 for r in rows if str(r[index]).strip().lower() in ("skip", "skipped", "no output"))
    return passed, len(rows) - passed - skipped, skipped


def main(output):
    wb = Workbook()
    wb.remove(wb.active)

    xunit = load_xunit()
    pytest_rows = load_pytest()
    uat = read_csv("uat-results.csv")
    buttons = read_csv("ui-smoke-test.csv")
    interactions = read_csv("ui-interaction-test.csv")
    watchdog = read_csv("ui-watchdog-test.csv")
    invariants = read_csv("derivation-invariants.csv")

    # ---- Summary -------------------------------------------------------
    layers = []

    def layer(name, rows, index, evidence, proves):
        passed, failed, skipped = counts(rows, index)
        layers.append([name, len(rows), passed, failed, skipped,
                       "PASS" if failed == 0 and len(rows) else "FAIL",
                       evidence, proves])

    layer("1. Model and theorems (xUnit)", xunit, 2, "docs/testing/xunit.trx",
          "the scoring model, the eleven feature maps, the derivation's propositions "
          "and theorems, the metric arithmetic and the PKI layer")
    layer("2. Policy Engine (pytest)", pytest_rows, 2, "docs/testing/pytest.xml",
          "the engine's configuration invariants, feature transforms, floor firing, "
          "audit chain and end-to-end HTTP path")
    layer("3. Deployment (UAT)", [[r["id"], r["group"], r["outcome"]] for r in uat], 2,
          "docs/results/uat-results.csv",
          "the composed stack end to end: real certificates, real tokens, real revocation")
    layer("4. Interface, buttons", [[r["Tab"], r["Button"], r["Result"]] for r in buttons], 2,
          "docs/results/ui-smoke-test.csv",
          "every Click handler in the desktop client, confirmed to produce output")
    layer("5. Interface, interactions",
          [[r["Interaction"], r["Item"], r["Result"]] for r in interactions], 2,
          "docs/results/ui-interaction-test.csv",
          "the scenario presets and the eleven feature sliders, including the "
          "out-of-order reply the cancellation guard exists to prevent")
    layer("6. Interface, recovery", [[r["Check"], r["Result"]] for r in watchdog], 1,
          "docs/results/ui-watchdog-test.csv",
          "the engine stopped and restarted beneath a live window, and the status "
          "lamp recovering unaided")
    layer("7. Derivation invariants",
          [[r["id"], r["group"], r["outcome"]] for r in invariants], 2,
          "docs/results/derivation-invariants.csv",
          "every constant, threshold, floor and weight the derivation prints, "
          "asserted at runtime against the loaded configuration")

    total = sum(row[1] for row in layers)
    total_pass = sum(row[2] for row in layers)
    total_fail = sum(row[3] for row in layers)

    ws = sheet(
        wb, "Summary", "RiskGate - verification summary",
        "generated by docs/testing/make_test_workbook.py from the runner artefacts",
        ["Verification layer", "Checks", "Passed", "Failed", "Skipped", "Verdict",
         "Evidence file", "What this layer proves"],
        layers,
        widths=[34, 9, 9, 9, 9, 10, 38, 62],
        verdict_col=5,
    )

    row = 5 + len(layers) + 1
    ws.cell(row=row, column=1, value="TOTAL").font = Font(bold=True)
    ws.cell(row=row, column=2, value=total).font = Font(bold=True)
    ws.cell(row=row, column=3, value=total_pass).font = Font(bold=True)
    ws.cell(row=row, column=4, value=total_fail).font = Font(bold=True)
    verdict = ws.cell(row=row, column=6, value="PASS" if total_fail == 0 else "FAIL")
    verdict.font = Font(bold=True)
    verdict.fill = PASS_FILL if total_fail == 0 else FAIL_FILL

    ws.cell(row=row + 2, column=1,
            value="A skipped check is counted separately and never as a pass. The "
                  "interface layers are listed apart from the rest because they are "
                  "the only ones that press anything: five defects lived in the "
                  "client's wiring and survived every other layer.").font = NOTE_FONT

    # ---- Per-layer detail ----------------------------------------------
    sheet(wb, "1 xUnit", f"Model and theorems - {len(xunit)} tests", "docs/testing/xunit.trx",
          ["Test class", "Test", "Outcome", "ms"], xunit,
          widths=[34, 96, 12, 10], verdict_col=2)

    sheet(wb, "2 pytest", f"Policy Engine - {len(pytest_rows)} tests", "docs/testing/pytest.xml",
          ["Module", "Test", "Outcome", "ms"], pytest_rows,
          widths=[30, 86, 12, 10], verdict_col=2)

    sheet(wb, "3 UAT", f"Deployment - {len(uat)} acceptance checks",
          "docs/results/uat-results.csv",
          ["ID", "Group", "Check", "Outcome", "ms", "What was found"],
          [[r["id"], r["group"], r["description"], r["outcome"], r["elapsed_ms"], r["detail"]]
           for r in uat],
          widths=[10, 34, 62, 11, 9, 70], verdict_col=3)

    sheet(wb, "4 UI buttons", f"Interface, buttons - {len(buttons)} actions",
          "docs/results/ui-smoke-test.csv",
          ["Tab", "Button", "Result", "Seconds", "Detail"],
          [[r["Tab"], r["Button"], r["Result"], r["Seconds"], r["Detail"]] for r in buttons],
          widths=[22, 34, 13, 10, 70], verdict_col=2)

    sheet(wb, "5 UI interactions", f"Interface, interactions - {len(interactions)} checks",
          "docs/results/ui-interaction-test.csv",
          ["Interaction", "Item", "Expected", "Shown", "Result", "Detail"],
          [[r["Interaction"], r["Item"], r["Expected"], r["Shown"], r["Result"], r["Detail"]]
           for r in interactions],
          widths=[16, 40, 14, 14, 11, 52], verdict_col=4)

    sheet(wb, "6 UI recovery", f"Interface, recovery - {len(watchdog)} checks",
          "docs/results/ui-watchdog-test.csv",
          ["Check", "Result", "Detail"],
          [[r["Check"], r["Result"], r["Detail"]] for r in watchdog],
          widths=[58, 12, 52], verdict_col=1)

    sheet(wb, "7 Invariants", f"Derivation invariants - {len(invariants)} assertions",
          "docs/results/derivation-invariants.csv",
          ["ID", "Group", "Claim", "Reference", "Expected", "Actual", "Outcome"],
          [[r["id"], r["group"], r["claim"], r["reference"], r["expected"], r["actual"], r["outcome"]]
           for r in invariants],
          widths=[10, 46, 58, 20, 34, 34, 11], verdict_col=6)

    # ---- The results those checks stand behind -------------------------
    headline = read_csv("table-6-2-headline-accuracy.csv")
    sheet(wb, "Results headline", "Headline accuracy (Table 7)",
          "docs/results/table-6-2-headline-accuracy.csv",
          ["Model", "Accuracy %", "CI lower", "CI upper", "TPR", "FPR", "Macro-F1", "ROC AUC", "Exact"],
          [[r["model"], r["accuracy_percent"], r["ci_lower_percent"], r["ci_upper_percent"],
            r["tpr"], r["fpr"], r["macro_f1"], r["roc_auc"], r["accuracy_exact"]] for r in headline],
          widths=[22, 12, 11, 11, 8, 10, 10, 10, 12])

    scenarios = read_csv("table-6-1-per-scenario-decisions.csv")
    sheet(wb, "Results scenarios", "Per-scenario decisions (Table 6)",
          "docs/results/table-6-1-per-scenario-decisions.csv",
          ["Scenario", "Expected", "Weighted", "Naive Bayes", "RBAC"],
          [[r["scenario"], r["expected"], r["weighted"], r["naive_bayes"], r["rbac"]]
           for r in scenarios],
          widths=[26, 12, 12, 14, 10])

    replay = read_csv("table-6-3-replay-study.csv")
    sheet(wb, "Results replay", "Adversarial replay study (Table 8)",
          "docs/results/table-6-3-replay-study.csv",
          ["Vector", "Trials", "Detected", "False allows", "Detection rate",
           "False-allow rate", "Floor firings"],
          [[r["vector"], r["trials"], r["detected"], r["false_allows"],
            r["detection_rate"], r["false_allow_rate"], r["behavioural_floor_firings"]]
           for r in replay],
          widths=[24, 10, 11, 13, 15, 17, 14])

    ablation = read_csv("figure-6-2-ablation.csv")
    sheet(wb, "Results ablation", "Leave-one-feature-out ablation (Figure 3)",
          "docs/results/figure-6-2-ablation.csv",
          ["Feature", "Weight", "Macro-F1 without", "Delta (exact)", "Delta", "Comparable", "Note"],
          [[r["feature"], r["weight"], r["macro_f1_without"], r["delta_exact"],
            r["delta_decimal"], r["comparable"], r["note"]] for r in ablation],
          widths=[26, 9, 18, 15, 11, 13, 56])

    # ---- Latency, all six boundaries in one table ----------------------
    latency = []
    for name in ("latency.csv", "latency-python.csv", "latency-e2e.csv"):
        for r in read_csv(name):
            latency.append([r["path"], r["engine"], r["median_ms"], r["p95_ms"],
                            r["mean_ms"], r["dispersion_ratio"], r["iterations"],
                            r["interpreter"], r["host"]])

    sheet(wb, "Latency", f"Decision latency - {len(latency)} measured boundaries",
          "docs/results/latency.csv, latency-python.csv, latency-e2e.csv",
          ["Path measured", "Engine", "Median ms", "p95 ms", "Mean ms",
           "p95/median", "Iterations", "Interpreter", "Host"],
          latency,
          widths=[42, 22, 11, 10, 10, 11, 11, 20, 60])

    certs = read_csv("real-certificates.csv")
    sheet(wb, "Real certificates", f"Certificates fetched over real TLS - {len(certs)} hosts",
          "docs/results/real-certificates.csv",
          ["Host", "Platform verdict", "S_lin", "Floor", "S", "Decision", "Floors fired", "Divergence"],
          [[r["host"], r["os_verdict"], r["s_lin"], r["floor"], r["s_composite"],
            r["riskgate_decision"], r["fired_floors"], r["divergence"]] for r in certs],
          widths=[30, 20, 10, 10, 10, 12, 30, 14])

    wb.save(output)

    print(f"  wrote {output}")
    print(f"  {len(wb.sheetnames)} sheets, {total} checks, {total_pass} passed, {total_fail} failed")
    return 0 if total_fail == 0 else 1


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(RESULTS, "RiskGate-Test-Results.xlsx")
    sys.exit(main(target))
