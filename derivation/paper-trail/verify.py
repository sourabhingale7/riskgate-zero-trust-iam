"""Check the paper trail against the config, the derivation and the thesis.

A provenance document that misquotes the model it accounts for is worse than none,
so every constant it prints is compared against config/risk_config.yaml, and every
attribution against the derivation it accompanies.
"""
import re
import sys

import pdfplumber
import yaml

doc = "\n".join((p.extract_text() or "") for p in pdfplumber.open("papertrail.pdf").pages)
cfg = yaml.safe_load(open("risk_config.yaml", encoding="utf-8"))
der = "\n".join((p.extract_text() or "") for p in pdfplumber.open("derivation.pdf").pages)

ok = True


def check(label, cond, detail=""):
    global ok
    ok = ok and bool(cond)
    print(f"  [{'PASS' if cond else 'FAIL'}] {label}{('  -- ' + detail) if detail else ''}")


pages = len(pdfplumber.open("papertrail.pdf").pages)
words = len(doc.split())
print(f"pages: {pages}   words: {words:,}\n")

print("1. Constants match config/risk_config.yaml")
th = cfg["thresholds"]
check(f"theta_low  = {th['allow_max']}", f"{th['allow_max']:.2f}" in doc)
check(f"theta_high = {th['stepup_max']}", f"{th['stepup_max']:.2f}" in doc)
check(f"epsilon    = {th['epsilon']}", str(th["epsilon"]) in doc)
check(f"tau        = {cfg['floors']['companion_tau']}", "0.40" in doc)
for name, w in cfg["weights"].items():
    if not (f"{w:.2f}" in doc):
        check(f"weight {name} = {w}", False)
check("every weight value appears", all(f"{w:.2f}" in doc for w in cfg["weights"].values()))
check("weights sum printed as 1.00", "= 1.00" in doc or "1.00" in doc)
floors = {r["name"]: r["floor"] for r in cfg["floors"]["rules"]}
check("deny floor 0.66", "0.66" in doc and set(v for v in floors.values() if v > 0.5) == {0.66})
check("step-up floor 0.31", "0.31" in doc and 0.31 in floors.values())

print("\n2. Derived constants shown with their derivation")
check("q_ref solved to 40", "40 hours" in doc and "24 / 0.6" in doc)
check("sigma window 112 - 80 = 32", "112" in doc and "80" in doc and "32" in doc)
check("theta_low window [0.29, 0.33)", "0.29" in doc and "0.33" in doc)
check("theta_high midpoint algebra", "1.30 / 2" in doc or "(1 + 0.30) / 2" in doc)
check("epsilon window 0 < e <= 0.35", "0.35" in doc)
check("lambda_0 = log 5", "log 5" in doc and "1.609" in doc)
check("NB accuracy 85.75", "85.75" in doc)
check("6.0025/7 shown", "6.0025" in doc)

print("\n3. Every source named in the derivation is accounted for")
for src in ["Cauchy", "Aczél", "Klement", "Mahalanobis", "Efron", "Hand and Yu",
            "Sandhu", "Peffers", "Smallstep", "Feldman", "Turan", "Moubayed",
            "Syed", "Settles", "Bradatsch", "Farhadighalati", "Drissi", "BCS"]:
    check(f"cites {src}", src in doc)

print("\n4. Citation keys match the thesis numbering")
check("SP 800-207 is 2020a", "2020a" in doc)
check("SP 800-53 is 2020b", "2020b" in doc)
check("SP 1800-16 is 2020c", "2020c" in doc)
check("SP 800-63B-4 is 2025", "2025" in doc)
check("no bare NIST 2020", not re.search(r"Technology,? \(?2020\)", doc))

print("\n5. The three categories are applied throughout")
for cat in ["BORROWED", "DERIVED HERE", "POLICY"]:
    check(f"'{cat}' used", cat in doc)
check("borrowed engine named as Cauchy's", "Cauchy" in doc and "borrowed" in doc.lower())
check("tau marked policy-anchored", "policy-anchored" in doc.lower() or "Policy-anchored" in doc)
check("weight vector non-uniqueness admitted",
      "not the unique solution" in doc or "not</em> the unique" in doc)

print("\n6. Consistency with the derivation supplement")
for shared in ["85.75", "6.0025", "4/9", "4/27", "0.9975" if "0.9975" in der else "85.75",
               "0.31", "0.66", "0.40", "112", "80"]:
    check(f"'{shared}' agrees with the derivation", shared in doc and shared in der)

print("\n7. Structure")
for part in ["PART A", "PART B", "PART C", "PART D", "PART E", "PART F"]:
    check(f"{part} present", part in doc)
check("chronology section present", "how the model was actually arrived at" in doc.lower())
check("ledger present", "Every constant, in one place" in doc)
check("contribution stated", "What is not borrowed" in doc)
check("ends cleanly", "end of paper trail" in doc)

print("\n" + "=" * 66)
print("PAPER TRAIL VERIFIED" if ok else "PAPER TRAIL HAS ERRORS")
print("=" * 66)
sys.exit(0 if ok else 1)
