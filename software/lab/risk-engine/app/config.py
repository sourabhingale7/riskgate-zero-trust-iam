"""Loads and validates ``config/risk_config.yaml`` -- the single source of truth.

This module is the Python mirror of ``RiskGate.Core.Configuration.RiskConfigLoader``.
Both engines read the *same file*: the .NET assembly and this container cannot drift
apart in their weights, thresholds or floors without a configuration change, and the
validation below rejects a configuration that violates a relationship the derivation
proves, before a single request is scored.

Cross-references are to the derivation (v8), written ``S9.4`` for section 9.4 because
this file crosses a Windows host, a Linux container and two YAML parsers.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import yaml

# --------------------------------------------------------------------------
# Canonical feature names -- Derivation S1, S4.10
# --------------------------------------------------------------------------

REVOCATION_STATUS = "revocation_status"
CERT_EXPIRY = "cert_expiry"
ISSUER_TRUST = "issuer_trust"
KEY_STRENGTH = "key_strength"
KEY_USAGE_COMPLIANCE = "key_usage_compliance"
CERT_AGE = "cert_age"
DEVICE_COMPLIANCE = "device_compliance"
NETWORK_CLASS = "network_class"
TIME_OF_DAY = "time_of_day"
BEHAVIOURAL_DEVIATION = "behavioural_deviation"
TOKEN_REPLAY = "token_replay"

#: All eleven observable signals, in canonical S4.10 order.
ALL_FEATURES: Tuple[str, ...] = (
    REVOCATION_STATUS,
    CERT_EXPIRY,
    ISSUER_TRUST,
    KEY_STRENGTH,
    KEY_USAGE_COMPLIANCE,
    CERT_AGE,
    DEVICE_COMPLIANCE,
    NETWORK_CLASS,
    TIME_OF_DAY,
    BEHAVIOURAL_DEVIATION,
    TOKEN_REPLAY,
)

#: The six PKI signals -- I_PKI, |I_PKI| = 6.
PKI_FEATURES: Tuple[str, ...] = (
    REVOCATION_STATUS,
    CERT_EXPIRY,
    ISSUER_TRUST,
    KEY_STRENGTH,
    KEY_USAGE_COMPLIANCE,
    CERT_AGE,
)

#: The five contextual signals -- I_ctx, |I_ctx| = 5.
CONTEXTUAL_FEATURES: Tuple[str, ...] = (
    DEVICE_COMPLIANCE,
    NETWORK_CLASS,
    TIME_OF_DAY,
    BEHAVIOURAL_DEVIATION,
    TOKEN_REPLAY,
)

#: The ten weighted features, in criticality order (S18). Replay is absent: it is
#: folded into behavioural deviation by S8 and carries no weight of its own.
WEIGHTED_FEATURES: Tuple[str, ...] = (
    REVOCATION_STATUS,
    CERT_EXPIRY,
    DEVICE_COMPLIANCE,
    BEHAVIOURAL_DEVIATION,
    ISSUER_TRUST,
    NETWORK_CLASS,
    KEY_STRENGTH,
    KEY_USAGE_COMPLIANCE,
    CERT_AGE,
    TIME_OF_DAY,
)

TOLERANCE = 1e-9


class RiskConfigError(RuntimeError):
    """Raised when the configuration is missing, malformed, or violates a proved invariant."""


@dataclass(frozen=True)
class FloorRule:
    """One Stage-2 override floor -- Derivation S9.4."""

    name: str
    feature: str
    trigger: float
    floor: float
    effect: str  # "deny" | "stepup"
    requires_companion: bool
    derivation: str

    def fires_on(self, value: float) -> bool:
        """Predicates have the form f_i >= t_i, defining an upward-closed region (S9.2)."""
        return value >= self.trigger


@dataclass(frozen=True)
class Thresholds:
    """Decision thresholds and the floor offset -- Derivation S10, S19."""

    allow_max: float
    stepup_max: float
    epsilon: float

    @property
    def theta_low(self) -> float:
        return self.allow_max

    @property
    def theta_high(self) -> float:
        return self.stepup_max

    @property
    def stepup_floor(self) -> float:
        """phi_S = theta_low + epsilon = 0.31."""
        return self.theta_low + self.epsilon

    @property
    def deny_floor(self) -> float:
        """phi_D = theta_high + epsilon = 0.66."""
        return self.theta_high + self.epsilon

    @property
    def epsilon_upper_bound(self) -> float:
        """The bound collected from R1-R4: min(theta_high - theta_low, 1 - theta_high)."""
        return min(self.theta_high - self.theta_low, 1.0 - self.theta_high)


@dataclass(frozen=True)
class RiskConfig:
    """The validated in-memory image of ``config/risk_config.yaml``."""

    source: str
    schema_version: int
    derivation_version: int
    thesis_version: int
    thresholds: Thresholds
    weights: Mapping[str, float]
    features: Mapping[str, Any]
    floors: Tuple[FloorRule, ...]
    companion_tau: float
    evaluation: Mapping[str, Any]
    scenarios: Tuple[Mapping[str, Any], ...]
    rbac: Mapping[str, Any]
    audit: Mapping[str, Any]
    service: Mapping[str, Any]

    # -- convenience accessors ------------------------------------------------

    def weight_of(self, feature: str) -> float:
        """Weight of a feature, or 0 for token_replay, which carries none (S8)."""
        return float(self.weights.get(feature, 0.0))

    @property
    def max_weight(self) -> float:
        """max_j w_j -- 0.33, the revocation weight (Theorem 3)."""
        return max(self.weights.values())

    @property
    def pki_weight_mass(self) -> float:
        """Sum over the six PKI features. C6 requires this to exceed 0.50."""
        return sum(w for f, w in self.weights.items() if f in PKI_FEATURES)

    def floor(self, name: str) -> FloorRule:
        for rule in self.floors:
            if rule.name == name:
                return rule
        raise RiskConfigError(f"No floor rule named {name!r}.")

    def floors_reading(self, feature: str) -> List[FloorRule]:
        """Floors that read a feature. Expiry returns two -- the expiry pair (S9.4)."""
        return [r for r in self.floors if r.feature == feature]

    def scenario(self, id_or_name: str) -> Mapping[str, Any]:
        for scenario in self.scenarios:
            if id_or_name.lower() in (scenario["id"].lower(), scenario["name"].lower()):
                return scenario
        raise RiskConfigError(f"No scenario {id_or_name!r}.")

    @property
    def deny_floor_count(self) -> int:
        return sum(1 for r in self.floors if r.effect == "deny")

    @property
    def stepup_floor_count(self) -> int:
        return sum(1 for r in self.floors if r.effect == "stepup")


# --------------------------------------------------------------------------
# Discovery
# --------------------------------------------------------------------------

#: Environment variable that overrides configuration discovery.
CONFIG_ENV_VAR = "RISKGATE_CONFIG"

_SEARCH_PATHS = (
    "/config/risk_config.yaml",  # the read-only bind mount inside the container
    "config/risk_config.yaml",
    "../config/risk_config.yaml",
    "../../config/risk_config.yaml",
    "../../../config/risk_config.yaml",
)


def discover_path() -> Path:
    """Resolve the configuration path, honouring ``RISKGATE_CONFIG`` first."""
    override = os.environ.get(CONFIG_ENV_VAR)
    if override:
        candidate = Path(override).expanduser().resolve()
        if not candidate.is_file():
            raise RiskConfigError(
                f"{CONFIG_ENV_VAR} is set to {override!r} but no file exists there."
            )
        return candidate

    here = Path(__file__).resolve().parent
    for relative in _SEARCH_PATHS:
        for base in (Path.cwd(), here, *here.parents):
            candidate = (base / relative).resolve()
            if candidate.is_file():
                return candidate

    raise RiskConfigError(
        "config/risk_config.yaml was not found. Set "
        f"{CONFIG_ENV_VAR}, or bind-mount it at /config/risk_config.yaml."
    )


def load(path: Optional[Path | str] = None) -> RiskConfig:
    """Load and validate the configuration from ``path`` or from discovery."""
    resolved = Path(path).resolve() if path is not None else discover_path()

    try:
        raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:  # pragma: no cover - exercised by the malformed-config test
        raise RiskConfigError(f"{resolved} is not valid YAML: {exc}") from exc

    if not isinstance(raw, dict):
        raise RiskConfigError(f"{resolved} does not contain a YAML mapping.")

    config = _parse(raw, str(resolved))
    validate(config)
    return config


def load_from_text(text: str, source: str = "<memory>") -> RiskConfig:
    """Load and validate a configuration held in memory. Used by the tests."""
    raw = yaml.safe_load(text)
    if not isinstance(raw, dict):
        raise RiskConfigError(f"{source} does not contain a YAML mapping.")
    config = _parse(raw, source)
    validate(config)
    return config


@lru_cache(maxsize=1)
def get_config() -> RiskConfig:
    """The process-wide configuration, loaded once and cached."""
    return load()


def reset_cache() -> None:
    """Clear the cached configuration. Used by the tests, never on the request path."""
    get_config.cache_clear()


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------


def _parse(raw: Dict[str, Any], source: str) -> RiskConfig:
    def require(section: str) -> Dict[str, Any]:
        value = raw.get(section)
        if not isinstance(value, dict):
            raise RiskConfigError(f"Configuration is missing the required {section!r} section.")
        return value

    thresholds_raw = require("thresholds")
    thresholds = Thresholds(
        allow_max=float(thresholds_raw["allow_max"]),
        stepup_max=float(thresholds_raw["stepup_max"]),
        epsilon=float(thresholds_raw["epsilon"]),
    )

    weights = {str(k): float(v) for k, v in require("weights").items()}

    floors_raw = require("floors")
    rules: List[FloorRule] = []
    for entry in floors_raw.get("rules", []):
        companion = entry.get("companion") or {}
        rules.append(
            FloorRule(
                name=str(entry["name"]),
                feature=str(entry["feature"]),
                trigger=float(entry["trigger"]),
                floor=float(entry["floor"]),
                effect=str(entry["effect"]).strip().lower().replace("-", "").replace("_", ""),
                requires_companion=bool(companion.get("required", False)),
                derivation=str(entry.get("derivation", "")),
            )
        )

    scenarios = tuple(
        {
            "id": str(s["id"]),
            "name": str(s["name"]),
            "expected": _normalise_decision(str(s["expected"])),
            "exercises": str(s.get("exercises", "")),
            "fixed": {str(k): (float(v[0]), float(v[1])) for k, v in (s.get("fixed") or {}).items()},
        }
        for s in raw.get("scenarios", [])
    )

    return RiskConfig(
        source=source,
        schema_version=int(raw.get("schema_version", 1)),
        derivation_version=int(raw.get("derivation_version", 13)),
        thesis_version=int(raw.get("thesis_version", 13)),
        thresholds=thresholds,
        weights=weights,
        features=require("features"),
        floors=tuple(rules),
        companion_tau=float(floors_raw["companion_tau"]),
        evaluation=require("evaluation"),
        scenarios=scenarios,
        rbac=require("rbac"),
        audit=require("audit"),
        service=raw.get("service", {}) or {},
    )


def _normalise_decision(value: str) -> str:
    normalised = value.strip().lower().replace("-", "").replace("_", "")
    if normalised == "allow":
        return "allow"
    if normalised in ("stepup",):
        return "step-up"
    if normalised == "deny":
        return "deny"
    raise RiskConfigError(f"Unknown expected decision {value!r}.")


# --------------------------------------------------------------------------
# Validation -- every check corresponds to a proved relationship
# --------------------------------------------------------------------------


def validate(config: RiskConfig) -> None:
    """Reject a configuration that breaks something the derivation proves.

    Fail-fast and total. A configuration that would produce wrong decisions is
    refused at start-up rather than at request time.
    """
    t = config.thresholds

    # -- C1 / Theorem 1: the weights form a convex combination ----------------
    if TOKEN_REPLAY in config.weights:
        raise RiskConfigError(
            "token_replay must NOT carry a weight -- it is folded into "
            "behavioural_deviation by S8."
        )

    if len(config.weights) != 10:
        raise RiskConfigError(
            f"Expected exactly 10 weighted features (S7); found {len(config.weights)}."
        )

    for name, weight in config.weights.items():
        if name not in ALL_FEATURES:
            raise RiskConfigError(f"Weight declared for unknown feature {name!r}.")
        if weight < 0.0:
            raise RiskConfigError(f"Weight for {name!r} is negative; A2 requires w_i >= 0.")

    total = sum(config.weights.values())
    if abs(total - 1.0) > TOLERANCE:
        raise RiskConfigError(f"Weights sum to {total!r}, not 1 (C1, Theorem 1 Step 5).")

    missing = [f for f in WEIGHTED_FEATURES if f not in config.weights]
    if missing:
        raise RiskConfigError(f"Missing weights for: {', '.join(missing)}.")

    # -- S10: band ordering and the epsilon bound -----------------------------
    if not (0.0 < t.theta_low < t.theta_high < 1.0):
        raise RiskConfigError(
            f"Thresholds must satisfy 0 < theta_low ({t.theta_low}) < "
            f"theta_high ({t.theta_high}) < 1."
        )

    if t.epsilon <= 0.0:
        raise RiskConfigError("epsilon must be > 0 (R1, R2).")

    if t.epsilon > t.epsilon_upper_bound + TOLERANCE:
        raise RiskConfigError(
            f"epsilon = {t.epsilon} exceeds min(theta_high - theta_low, 1 - theta_high) "
            f"= {t.epsilon_upper_bound} (R3, R4)."
        )

    # -- Theorem 3: no single feature may Deny alone through the core ---------
    if config.max_weight >= t.theta_high:
        raise RiskConfigError(
            f"max_j w_j = {config.max_weight} must be < theta_high = {t.theta_high} "
            "(Theorem 3(i))."
        )

    # -- S9.4 / S20: the floors have no independent freedom -------------------
    if len(config.floors) != 9:
        raise RiskConfigError(f"Expected exactly 9 floor rules (S9.4); found {len(config.floors)}.")

    if config.deny_floor_count != 3 or config.stepup_floor_count != 6:
        raise RiskConfigError(
            f"Expected 3 Deny and 6 Step-up floors; found "
            f"{config.deny_floor_count} and {config.stepup_floor_count}."
        )

    for rule in config.floors:
        if rule.feature not in ALL_FEATURES:
            raise RiskConfigError(f"Floor {rule.name!r} reads unknown feature {rule.feature!r}.")

        if rule.effect not in ("deny", "stepup"):
            raise RiskConfigError(f"Floor {rule.name!r} has unknown effect {rule.effect!r}.")

        expected = t.deny_floor if rule.effect == "deny" else t.stepup_floor
        if abs(rule.floor - expected) > TOLERANCE:
            raise RiskConfigError(
                f"Floor {rule.name!r} is {rule.floor}, but {rule.effect} floors must equal "
                f"theta + epsilon = {expected} (S10 R1/R2, S20 'no independent freedom')."
            )

        if not 0.0 < rule.trigger <= 1.0:
            raise RiskConfigError(
                f"Floor {rule.name!r} trigger {rule.trigger} must lie in (0, 1] (S14 warning 4)."
            )

        if rule.effect == "deny" and abs(rule.trigger - 1.0) > TOLERANCE:
            raise RiskConfigError(
                f"Deny floor {rule.name!r} triggers at {rule.trigger}; "
                "Deny rules fire only at f = 1.0."
            )

    companions = [r for r in config.floors if r.requires_companion]
    if len(companions) != 1 or companions[0].feature != ISSUER_TRUST:
        raise RiskConfigError(
            "Exactly one floor rule may require a companion signal, and it must be the "
            "issuer conjunction (S9.4 row 9)."
        )

    # -- tau: the sound upper bracket ----------------------------------------
    single_feature_stepups = [
        r.trigger for r in config.floors if r.effect == "stepup" and not r.requires_companion
    ]
    if config.companion_tau > min(single_feature_stepups) + TOLERANCE:
        raise RiskConfigError(
            f"tau = {config.companion_tau} exceeds the smallest single-feature step-up "
            f"trigger {min(single_feature_stepups)}; the conjunction could then fire on a "
            "request no single feature would escalate (S9.4)."
        )

    # -- The expiry pair ------------------------------------------------------
    expiry_rules = config.floors_reading(CERT_EXPIRY)
    if (
        len(expiry_rules) != 2
        or sum(1 for r in expiry_rules if r.effect == "deny") != 1
        or sum(1 for r in expiry_rules if r.effect == "stepup") != 1
    ):
        raise RiskConfigError(
            "cert_expiry must carry exactly two floors: a Step-up at f >= 0.4 and a "
            "Deny at f = 1.0 (S9.4)."
        )

    # -- S4.4 / O3: the issuer clause is reachable only via `unknown` ---------
    issuer_levels = config.features[ISSUER_TRUST]["levels"]
    at_or_above_half = [k for k, v in issuer_levels.items() if float(v) >= 0.5]
    if at_or_above_half != ["unknown"]:
        raise RiskConfigError(
            "f_issuer >= 0.5 must be reachable only through the 'unknown' category "
            "(S9.4 verification note, O3)."
        )

    # -- S4.1: q_ref is solved, not chosen ------------------------------------
    q_ref = float(config.features[CERT_EXPIRY]["reference_hours"])
    expiry_stepup_trigger = config.floor("expiry_stepup_floor").trigger
    f_at_24 = 1.0 - (24.0 / q_ref)
    if abs(f_at_24 - expiry_stepup_trigger) > TOLERANCE:
        raise RiskConfigError(
            f"q_ref = {q_ref} h gives f(24 h) = {f_at_24}, but the expiry step-up trigger "
            f"is {expiry_stepup_trigger}. q_ref is solved from f(24) = trigger (S4.1)."
        )

    # -- S4.3: the key-strength deficit needs a positive span -----------------
    key = config.features[KEY_STRENGTH]
    if float(key["sigma_min"]) <= float(key["sigma_fail"]):
        raise RiskConfigError("features.key_strength requires sigma_min > sigma_fail (S4.3).")

    # -- S22.1: the scenario set ---------------------------------------------
    if len(config.scenarios) != 7:
        raise RiskConfigError(
            f"Expected exactly 7 scenario families (S22.1); found {len(config.scenarios)}."
        )

    expected_counts = {"allow": 1, "deny": 1, "step-up": 5}
    for decision, count in expected_counts.items():
        actual = sum(1 for s in config.scenarios if s["expected"] == decision)
        if actual != count:
            raise RiskConfigError(
                f"The scenario mix must be 1 Allow, 1 Deny and 5 Step-up (S22.1); "
                f"found {actual} {decision}."
            )

    # -- O8 (D15, D20): a Step-up family must not be able to draw a Deny ------
    deny_rules = [r for r in config.floors if r.effect == "deny"]
    for scenario in config.scenarios:
        if scenario["expected"] != "step-up":
            continue
        for rule in deny_rules:
            span = scenario["fixed"].get(rule.feature)
            if span is None:
                continue
            if span[1] >= rule.trigger:
                raise RiskConfigError(
                    f"Scenario {scenario['name']!r} expects Step-up but samples "
                    f"{rule.feature!r} up to {span[1]}, which reaches the Deny trigger "
                    f"{rule.trigger} of {rule.name!r}. Tighten the range (obligation O8)."
                )

    # -- S14 warning 3 / O7: the design condition on nominal traffic ----------
    nominal = config.evaluation.get("nominal_range", [0.0, 0.2])
    declared_bound = float(config.evaluation.get("nominal_design_bound", 0.0))
    derived_bound = t.theta_low * (1.0 - config.max_weight)
    if abs(declared_bound - derived_bound) > TOLERANCE:
        raise RiskConfigError(
            f"evaluation.nominal_design_bound is {declared_bound} but "
            f"theta_low * (1 - max w_j) = {derived_bound} (S14 warning 3, O7)."
        )

    smallest_trigger = min(r.trigger for r in config.floors)
    if float(nominal[1]) >= smallest_trigger:
        raise RiskConfigError(
            f"The nominal upper bound {nominal[1]} reaches the smallest floor trigger "
            f"{smallest_trigger}; the valid_baseline family could then escalate (S22.1)."
        )
