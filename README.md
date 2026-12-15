# RiskGate: PKI-Backed Risk-Adaptive IAM for Zero Trust

[![CI](https://github.com/sourabhingale7/riskgate-zero-trust-iam/actions/workflows/ci.yml/badge.svg)](https://github.com/sourabhingale7/riskgate-zero-trust-iam/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![.NET 8](https://img.shields.io/badge/.NET-8-512BD4?logo=dotnet)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Docker](https://img.shields.io/badge/lab-Docker%20Compose-2496ED?logo=docker&logoColor=white)

> **Design and Evaluation of a PKI-Backed Risk-Adaptive Identity and Access Management Model for Zero Trust Cloud Environments**
> MSc Computer Science for Cyber Security dissertation (Distinction), Oxford Brookes University, 2026.
> Sourabh Narayan Ingale. Supervisor: Dr Muhammad Younas.
>
> The `software/` folder holds the September 2026 revision of the code; the numbers below are unchanged from the submitted version.
>
> [Read the dissertation (PDF)](thesis/RiskGate-MSc-Dissertation.pdf) · [Mathematical derivation](derivation/) · [Generated results](software/docs/results/RESULTS.txt) · [Real-certificate study](software/docs/results/REAL-CERTIFICATES.txt)

---

## The problem

PKI and IAM are usually run as separate systems. During a TLS handshake, a certificate is only checked as **valid or invalid**. Its lifecycle state (how close it is to expiry, whether revocation was checked, how trustworthy its issuer is, its key strength, key usage and age) is thrown away before any access decision is made.

NIST SP 800-207 lists the enterprise PKI as an input to the Zero Trust trust algorithm, but it does not say **how** that input should be measured or used.

## What RiskGate does

RiskGate treats certificate lifecycle state as **graded authorisation evidence**, scored on every request:

- **6 certificate signals** read from the presented X.509 certificate: revocation status, time to expiry, issuer trust, effective key strength, key-usage compliance and certificate age.
- **5 contextual signals**: device compliance, network class, time of day, behavioural deviation and token replay.
- A transparent **ten-coefficient convex linear model**, followed by **nine Zero Trust override floors**.
- Every request is resolved into **allow**, **step-up** or **deny**, enforced per request at an NGINX Policy Enforcement Point (not once per session).
- Every decision is written to a **hash-chained, tamper-evident audit log** as OpenID CAEP events.

### A concrete example

Two certificates that standard path validation treats identically (correctly chained, inside their validity window, not revoked):

| Certificate | Standard TLS validation | RiskGate |
|---|---|---|
| RSA-2048, freshly issued | valid | **allow**, no floor fires |
| RSA-2048, 6 hours left | valid | **step-up**, `expiry_stepup_floor`, S = 0.310 |

No TLS stack objects to the second certificate. RiskGate asks for step-up authentication because its expiry signal (f_expiry = 1 − 6/40 = 0.85) reaches the near-expiry floor.

And because enforcement is **continuous**, revoking a certificate denies the very next request on an already-open session, with no re-login:

```text
1. responder silent       ->  200 allow   revocation contributes 0.16500 (fail-visible, not fail-open)
2. responder vouches      ->  200 allow   revocation contributes 0.00000
3. certificate REVOKED    ->  (session open, token untouched)
4. the very next request  ->  403 deny    revocation_deny_floor, S = 0.66000
```

## Architecture

![Eight-layer reference architecture](software/docs/figures/figure-4-1-architecture.png)

An access request passes through eight layers, mapped onto the NIST SP 800-207 components:

| # | Layer | Implementation | SP 800-207 role |
|---|---|---|---|
| 1 | Subject | User or workload holding an X.509 certificate | Subject |
| 2 | PKI | **step-ca** private CA, KU/EKU by purpose, OCSP | Data source (enterprise PKI) |
| 3 | Identity | **Keycloak** with client-certificate binding | Data source (ID management) |
| 4 | Context | Device posture, network class, time, behaviour, replay | Data sources |
| 5 | Risk scoring | **FastAPI** Policy Engine (Python) + .NET reference model | Policy Engine |
| 6 | Decision | Thresholds → allow / step-up / deny | Policy Administrator |
| 7 | Enforcement | **NGINX** `auth_request` on every request | Policy Enforcement Point |
| 8 | Audit | CAEP events, hash-chained log, **Elasticsearch** / Kibana | Continuous monitoring |

The laboratory runs as eight Docker services: Policy Engine, NGINX, step-ca, Keycloak (plus Postgres), Redis decision cache, Elasticsearch and Kibana.

## The risk model

**Stage 1: linear core.** Each feature is normalised to [0, 1] (higher means riskier) and combined:

```text
S_lin(x) = Σ wᵢ · fᵢ(xᵢ)      with  Σ wᵢ = 1,  wᵢ ≥ 0
```

| Feature | Weight | Normalisation |
|---|---|---|
| revocation_status | 0.33 | 0 good · 0.5 OCSP "unknown" (fail-visible) · 1 revoked |
| cert_expiry | 0.17 | clip(1 − q/40), q = hours remaining (24 h → 0.40) |
| device_compliance | 0.12 | weighted share of failed posture checks |
| behavioural_deviation | 0.08 | max(1 − e^(−d²/2), replay), d = Mahalanobis distance |
| issuer_trust | 0.07 | internal CA 0 · public CA 0.3 · unknown 1 |
| network_class | 0.07 | corporate 0 · VPN 0.2 · remote 0.4 · public Wi-Fi 0.7 · Tor 1 |
| key_strength | 0.06 | clip((112 − σ)/32), σ = effective security bits |
| key_usage_compliance | 0.06 | approved 0 · KU/EKU mismatch 0.5 · critical violation 1 |
| cert_age | 0.02 | elapsed ÷ total lifetime |
| time_of_day | 0.02 | distance to business hours |

**Stage 2: override floors.** A convex model that sums to one cannot give three different features the power to deny on their own (3 × 0.65 > 1), so nine floors lift the score when a single signal is decisive:

| Condition | Floor | Effect |
|---|---|---|
| revoked · key usage violated · expired | θ_high + ε = **0.66** | Deny |
| behaviour ≥ 0.95 · device ≥ 0.7 · near expiry ≥ 0.4 · network ≥ 0.6 · weak key ≥ 0.5 · untrusted issuer plus another signal | θ_low + ε = **0.31** | Step-up |

**Decision bands:** S ≤ 0.30 → allow · 0.30 < S ≤ 0.65 → step-up · S > 0.65 → deny.

All constants live in one file, [`software/config/risk_config.yaml`](software/config/risk_config.yaml), which both the .NET harness and the Python engine read, so the two implementations cannot drift apart. The full derivation, including 236 invariants proved and checked at runtime, is in [`derivation/`](derivation/).

## Results

Seven scenarios, 28,000 decisions, seed 17. Every number below is generated by the code, not typed by hand ([`RESULTS.txt`](software/docs/results/RESULTS.txt)).

| Model | Accuracy | TPR | FPR | Macro-F1 | ROC AUC |
|---|---|---|---|---|---|
| **RiskGate (proposed)** | **100.00%** | 1.00 | 0.0000 | **1.000** | **1.0000** |
| Naïve Bayes | 85.75% | 1.00 | 0.9975 | 0.638 | 0.9994 |
| Static RBAC | 14.29% | 0.00 | 0.0000 | 0.083 | n/a |

| | |
|---|---|
| ![ROC curves](software/docs/figures/figure-6-1-roc.png) | ![Ablation](software/docs/figures/figure-6-2-ablation.png) |

- **Adversarial replay study:** 600/600 attacks detected, 0 false allows.
- **Ablation:** revocation status is the dominant signal (removing it costs 4/9 macro-F1, three times any other feature).
- **Latency:** 10.4 ms median and 21.1 ms p95 end to end through the enforcement point, inside the 50 ms target. The bare scoring arithmetic takes about 3 µs.

### Against real certificates from the internet

`RiskGate.Probe` opens real TLS connections and compares the operating system's own verdict with RiskGate's score:

| Host | OS verdict | S_lin | Floor | RiskGate |
|---|---|---|---|---|
| expired.badssl.com | INVALID (expired) | 0.2110 | 0.66 | **DENY** |
| revoked.badssl.com | INVALID (revoked) | 0.3854 | 0.66 | **DENY** |
| self-signed.badssl.com | INVALID (untrusted root) | 0.0702 | none | ALLOW* |
| github.com | VALID | 0.0580 | none | ALLOW |
| www.bbc.co.uk | VALID | 0.0231 | none | ALLOW |

The revoked certificate scores only 0.39 under the linear core and is denied **because the override floors exist**. This shows, outside the synthetic corpus, that the floors carry real weight in the model. (*The untrusted-chain divergence is discussed as Finding 2 in [`REAL-CERTIFICATES.txt`](software/docs/results/REAL-CERTIFICATES.txt).)

![Real certificates](software/docs/figures/figure-6-3-real-certificates.png)

## Verification

| Suite | Count | Where |
|---|---|---|
| xUnit (model, theorems, feature maps, audit chain) | 365 tests | `software/tests/RiskGate.Tests` |
| Derivation invariants (checked at runtime) | 236 | `software/src/RiskGate.Core/Verification` |
| pytest (Policy Engine) | 348 tests | `software/lab/risk-engine/tests` |
| End-to-end acceptance checks against the live lab | 82 | `software/tests/RiskGate.Uat` |
| UI Automation checks on the desktop clients | 34 | `software/tests/*.ps1` |
| Paper-trail check of every printed constant | all | `derivation/paper-trail/verify.py` |

GitHub Actions runs the model suite (Windows), the Policy Engine suite, the **whole composed lab end to end** (health of every service, pytest in the container, UAT, and the continuous-verification demo) and the paper-trail check on every push.

## Run it

### Everything, on Windows (about 5 minutes)

Prerequisites: .NET 8 SDK and Docker Desktop.

```powershell
cd software
.\verify-all.ps1
```

This builds the solution, runs all three suites, brings the lab up, drives the desktop client through UI Automation and runs both demonstrations.

### Step by step (any OS with Docker and .NET 8)

```bash
cd software

# 1. Start the eight-service laboratory
docker compose -f lab/docker-compose.yml up -d

# 2. The model, theorems and derivation invariants
dotnet test tests/RiskGate.Tests -c Release

# 3. The Policy Engine's own suite, inside its container
docker compose -f lab/docker-compose.yml exec risk-engine pytest tests/ -q

# 4. End-to-end acceptance against the running deployment
dotnet run --project tests/RiskGate.Uat -c Release -- --seed 17

# 5. The headline claims, demonstrated live
docker run --rm --network riskgate_riskgate -v riskgate_nginx-certs:/certs \
  -v "$PWD/lab:/lab" alpine:3.20 sh /lab/demo-graded-pki-signals.sh
docker run --rm --network riskgate_riskgate -v riskgate_nginx-certs:/certs \
  -v "$PWD/lab:/lab" alpine:3.20 sh /lab/demo-continuous-verification.sh
```

### Score a real website (no lab needed)

```bash
cd software
dotnet run --project src/RiskGate.Probe -c Release -- revoked.badssl.com github.com
```

On Windows, `RiskGate.ProbeUi` shows both verdicts side by side in a window. You can type a host or drop a certificate file onto it.

### Windows installer

The `installer/` folder builds `RiskGateSetup.exe` with WiX v5. It checks prerequisites, installs Docker Desktop and WSL 2 if needed, and carries its own .NET runtime:

```powershell
dotnet tool install --global wix --version 5.*
dotnet build installer\RiskGate.Bundle\RiskGate.Bundle.wixproj -c Release
```

Pre-built installers are attached to the [Releases](../../releases) page when available.

## Repository layout

```text
software/                      the artefact
  RiskGate.sln
  config/risk_config.yaml      single source of truth for every model constant
  src/
    RiskGate.Core/             scoring model, feature maps, evaluation harness, audit chain, invariants
    RiskGate.Pki/              X.509 path validation, certificate fact extraction, OCSP client
    RiskGate.Probe/            score real hosts and certificate files from the command line
    RiskGate.ProbeUi/          the same probe as a WPF window
    RiskGate.Desktop/          WPF client that drives the laboratory
    RiskGate.Doctor/           prerequisite checker used by the installer
  lab/                         Docker Compose laboratory
    risk-engine/               FastAPI Policy Engine (Python) and its pytest suite
    nginx/                     Policy Enforcement Point (mTLS, auth_request)
    keycloak/                  realm with client-certificate binding
    step-ca/                   private CA notes
  tests/                       xUnit suite, UAT runner, UI Automation scripts
  docs/                        results, figures, testing SOP, presentation
installer/                     WiX v5 sources for RiskGateSetup.exe
thesis/                        the dissertation PDF
derivation/                    the mathematical derivation, working notebooks and paper trail
project-record/                project workbook and dated timeline
references/                    every source cited, with DOI, link and access status
```

## Standards alignment

The architecture is mapped to **NIST SP 800-207**, **NIST SP 800-53 Rev. 5**, **ISO/IEC 27001** and **27005**, **ISO 31000**, the **GDPR**, **PCI DSS 4.0.1** and the **BCS Code of Conduct**. Chapter 7 of the dissertation covers this mapping, a data protection impact assessment and a threat model.

## A note on the lab credentials

The passwords and client secrets in `software/lab/` (for example `demo-lab-password` and `riskgate-api-lab-secret`) are deliberately fixed, throwaway values for a local, isolated Docker laboratory, so that results are reproducible. They protect nothing and must never be reused. The dissertation's "Laboratory Affordances and Deliberate Insecurities" section (Chapter 5) lists each one and its production replacement.

## Scope and limitations

This is a laboratory-scale prototype on a single workstation. All identities, devices and certificates in the evaluation are synthetic, and no personal data is processed. The 100% accuracy is measured on a designed scenario corpus and shows that the model behaves as specified. It is not a claim about real-world traffic. Threats to validity are discussed in Chapters 3, 6 and 7 of the dissertation.

## Citation

```bibtex
@mastersthesis{ingale2026riskgate,
  author = {Ingale, Sourabh Narayan},
  title  = {Design and Evaluation of a PKI-Backed Risk-Adaptive Identity and Access
            Management Model for Zero Trust Cloud Environments},
  school = {Oxford Brookes University},
  year   = {2026},
  type   = {MSc dissertation}
}
```

## License

Code is released under the [MIT License](LICENSE). The dissertation and derivation documents are © 2026 Sourabh Narayan Ingale and are shared for reading and citation.
