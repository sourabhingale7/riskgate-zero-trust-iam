"""Measure the three in-process latency boundaries thesis S6.7 reports.

Run inside the risk-engine container so the engine, interpreter and configuration
are exactly the ones the evaluation uses:

    docker compose -f lab/docker-compose.yml exec -T risk-engine python bench_latency.py

The three boundaries, innermost first:

  1. bare score()            -- the ~33 primitive operations of the model itself
  2. score() + CAEP envelope -- adds the audit record the decision is accountable by
  3. FastAPI in-process path -- adds request parsing and response construction

Why these three and not one: a single end-to-end number cannot distinguish a slow
model from a slow web framework from a slow network, and the dissertation's claim is
specifically about the cost of the MODEL. Separating them is what makes the claim
checkable.

The envelope boundary writes to a throwaway chain, not the live audit log -- a
benchmark that appends thousands of records to the real chain would corrupt the very
artefact Chapter 5 claims is tamper-evident.

Results are exported to latency-python.csv in the working directory (override with
RISKGATE_LATENCY_CSV), in the same nine-column schema the .NET exporter writes. To
lift it out of the container:

    docker compose -f lab/docker-compose.yml cp \
        risk-engine:/srv/riskgate/latency-python.csv docs/results/latency-python.csv

These timings are measured, not derived. Unlike every other number in docs/results
they will not reproduce exactly on another machine, or on this one tomorrow -- which
is why they are reported as a median and a p95 with the host recorded alongside.
"""

from __future__ import annotations

import os
import statistics
import tempfile
import time

# Point the audit chain at a temporary file BEFORE the app imports it.
_TEMP_AUDIT = os.path.join(tempfile.mkdtemp(prefix="riskgate-bench-"), "audit.jsonl")
os.environ["RISKGATE_AUDIT_PATH"] = _TEMP_AUDIT

from app.audit import AuditChain  # noqa: E402
from app.config import get_config  # noqa: E402
from app.scoring import RiskScorer  # noqa: E402

ITERATIONS = 20_000
WARMUP = 2_000

# A nominal request: the common case, and the one the latency budget is about.
REQUEST = {
    "revocation_status": 0.0,
    "cert_expiry": 0.0,
    "issuer_trust": 0.0,
    "key_strength": 0.0,
    "key_usage_compliance": 0.0,
    "cert_age": 0.0667,
    "device_compliance": 0.0,
    "network_class": 0.0,
    "time_of_day": 0.0,
    "behavioural_deviation": 0.0,
    "token_replay": 0.0,
}


def percentile(samples, fraction):
    """Nearest-rank percentile. No interpolation: the reported value is one that
    was actually observed, which is the honest reading of a latency percentile."""
    ordered = sorted(samples)
    index = min(len(ordered) - 1, int(round(fraction * len(ordered))) - 1)
    return ordered[max(0, index)]


def measure(label, operation, rows=None):
    for _ in range(WARMUP):
        operation()

    samples = []
    for _ in range(ITERATIONS):
        start = time.perf_counter()
        operation()
        samples.append((time.perf_counter() - start) * 1000.0)

    median = statistics.median(samples)
    p95 = percentile(samples, 0.95)
    mean = statistics.fmean(samples)

    print(f"{label:<34} {median:.4f} ms   {p95:.4f} ms   {p95 / median:.2f}")

    if rows is not None:
        rows.append((label, median, p95, mean, p95 / median))

    return median, p95


def write_csv(rows, interpreter, host, destination):
    """Export in the same nine-column schema the .NET exporter uses for latency.csv.

    Identical columns on both sides means the six boundaries thesis S6.7 discusses can
    be read as one table instead of a printout and a file that happen to be about the
    same thing. Printing the numbers and exporting nothing was the reason the Python
    boundaries had no evidence artefact behind them.
    """
    lines = [
        "path,engine,host,interpreter,iterations,median_ms,p95_ms,mean_ms,dispersion_ratio"
    ]
    for label, median, p95, mean, ratio in rows:
        lines.append(
            f'"{label}","Python","{host}","{interpreter}",{ITERATIONS},'
            f"{median:.4f},{p95:.4f},{mean:.4f},{ratio:.2f}"
        )

    with open(destination, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")

    return destination


def main():
    config = get_config()
    scorer = RiskScorer(config)
    chain = AuditChain(_TEMP_AUDIT)

    import platform
    import sys

    rows = []

    print()
    print("=" * 78)
    print("  RiskGate -- in-process latency, Python engine")
    print("=" * 78)
    print(f"  interpreter : CPython {platform.python_version()} ({sys.platform})")
    print(f"  iterations  : {ITERATIONS:,} after {WARMUP:,} warm-up")
    print()
    print(f"{'Path measured':<34} {'Median':>10}   {'p95':>10}   {'p95/med':>7}")
    print("-" * 78)

    measure("bare score() arithmetic", lambda: scorer.score(REQUEST), rows)

    result = scorer.score(REQUEST)
    measure(
        "score() + CAEP envelope",
        lambda: chain.append("bench-subject", "/bench", scorer.score(REQUEST)),
        rows,
    )

    # The FastAPI in-process path: the framework's own request/response cycle,
    # exercised through the test client so no network is involved.
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as client:
        payload = {"features": REQUEST, "subject": "bench", "resource": "/bench"}
        measure(
            "FastAPI in-process path",
            lambda: client.post("/score/features", json=payload),
            rows,
        )

    print("-" * 78)
    print(f"  decision under benchmark: {result.decision}, S = {result.composite_score:.5f}")

    destination = os.environ.get("RISKGATE_LATENCY_CSV", "latency-python.csv")
    host = f"{platform.node()}, {os.cpu_count()} logical cores, {platform.platform()}"
    write_csv(rows, f"CPython {platform.python_version()}", host, destination)
    print(f"  exported: {os.path.abspath(destination)}")
    print()


if __name__ == "__main__":
    main()
