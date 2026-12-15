"""The two-stage scorer: convex linear core, monotone override layer, three-way band.

The Python mirror of ``RiskGate.Core.Scoring.RiskScorer``. Both engines read the same
configuration, so the weights, thresholds and floors below are not duplicated -- they
are loaded.

Stage 1 is *forced*, not chosen: Theorem 1 shows the five aggregation axioms admit
exactly one aggregator, the convex weighted sum. Stage 2 is *necessary*, not
decorative: Theorem 3 shows that with this weight vector no single feature can Deny
alone through the core, so a weak RSA-1024 key (0.06) and an expired certificate
(0.17) would both be waved through. Theorem 2 proves the repair is safe -- the floors
can only raise the score, they preserve monotonicity, and they are inert on nominal
traffic so the audit record is the plain weighted sum.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence

from .config import (
    ALL_FEATURES,
    BEHAVIOURAL_DEVIATION,
    TOKEN_REPLAY,
    WEIGHTED_FEATURES,
    FloorRule,
    RiskConfig,
    get_config,
)
from .features import FeatureExtractor, FeatureMaps, clip, validate_feature_vector

ALLOW = "allow"
STEP_UP = "step-up"
DENY = "deny"


@dataclass(frozen=True)
class FiredFloor:
    """A floor rule that fired, with the value that fired it."""

    name: str
    feature: str
    trigger: float
    value: float
    floor: float
    effect: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "feature": self.feature,
            "trigger": self.trigger,
            "value": self.value,
            "floor": self.floor,
            "effect": self.effect,
        }


@dataclass(frozen=True)
class ScoreResult:
    """The complete, auditable outcome of scoring one request."""

    raw_features: Mapping[str, float]
    features: Mapping[str, float]
    contributions: Mapping[str, float]
    linear_score: float
    floor_value: float
    fired_floors: Sequence[FiredFloor]
    composite_score: float
    decision: str
    core_only_decision: str

    @property
    def floor_was_decisive(self) -> bool:
        """True when Stage 2 raised the score above what the core alone produced."""
        return self.floor_value > self.linear_score + 1e-12

    @property
    def decisive_floor_name(self) -> Optional[str]:
        if not self.fired_floors:
            return None
        return max(self.fired_floors, key=lambda f: f.floor).name

    def to_dict(self) -> Dict[str, object]:
        return {
            "decision": self.decision,
            "score": self.composite_score,
            "linear_score": self.linear_score,
            "floor_value": self.floor_value,
            "weighted_contributions": dict(self.contributions),
            "features": dict(self.features),
            "raw_features": dict(self.raw_features),
            "fired_floors": [f.name for f in self.fired_floors],
            "fired_floor_detail": [f.to_dict() for f in self.fired_floors],
            "core_only_decision": self.core_only_decision,
            "floor_was_decisive": self.floor_was_decisive,
        }


def band(score: float, config: Optional[RiskConfig] = None) -> str:
    """delta(x): Allow if S <= theta_low; Step-up if theta_low < S <= theta_high; Deny otherwise."""
    cfg = config or get_config()
    if score <= cfg.thresholds.theta_low:
        return ALLOW
    if score <= cfg.thresholds.theta_high:
        return STEP_UP
    return DENY


class RiskScorer:
    """The RiskGate scoring model. Immutable and safe to share across requests."""

    def __init__(
        self,
        config: Optional[RiskConfig] = None,
        extractor: Optional[FeatureExtractor] = None,
    ) -> None:
        self._config = config or get_config()
        self._extractor = extractor or FeatureExtractor(FeatureMaps(self._config))

        # Cache the weight vector so scoring is a tight loop rather than repeated lookups.
        self._weighted = tuple(f for f in WEIGHTED_FEATURES if f in self._config.weights)
        self._weights = tuple(self._config.weight_of(f) for f in self._weighted)

    @property
    def config(self) -> RiskConfig:
        return self._config

    @property
    def extractor(self) -> FeatureExtractor:
        return self._extractor

    # -- the pipeline --------------------------------------------------------

    def score(self, raw: Mapping[str, float]) -> ScoreResult:
        """Score an already-normalised observation.

        The supplied vector carries ``behavioural_deviation`` as the raw drift value
        and ``token_replay`` separately; the S8 fold is applied here so a caller
        cannot accidentally bypass it.
        """
        validated = validate_feature_vector(raw)

        # -- Step 2: fold replay into behaviour (S8; Eq. 4.3) ----------------
        folded = dict(validated)
        folded[BEHAVIOURAL_DEVIATION] = FeatureMaps.fold_replay(
            validated[BEHAVIOURAL_DEVIATION], validated[TOKEN_REPLAY]
        )

        # -- Steps 3 & 4: contributions and the linear core (S7) -------------
        contributions: Dict[str, float] = {}
        linear = 0.0
        for feature, weight in zip(self._weighted, self._weights):
            contribution = weight * folded[feature]
            contributions[feature] = contribution
            linear += contribution

        # P2: a convex combination of values in [0, 1] lies in [0, 1]. Remove
        # floating-point dust without hiding a real violation.
        linear = clip(linear)

        # -- Step 5: evaluate the floors (S9) --------------------------------
        fired = self._evaluate_floors(folded)
        phi = max((f.floor for f in fired), default=0.0)

        # -- Step 6: composite (S9.1; Eq. 4.4) -------------------------------
        composite = clip(max(linear, phi))

        # -- Step 7: banding (S10; Eqs. 4.5-4.7) -----------------------------
        return ScoreResult(
            raw_features=validated,
            features=folded,
            contributions=contributions,
            linear_score=linear,
            floor_value=phi,
            fired_floors=tuple(fired),
            composite_score=composite,
            decision=band(composite, self._config),
            core_only_decision=band(linear, self._config),
        )

    def score_request(self, certificate, context) -> ScoreResult:
        """Extract the eleven features from raw facts, then score."""
        return self.score(self._extractor.extract(certificate, context))

    def linear_core(self, folded: Mapping[str, float]) -> float:
        """S_lin = Sum w_i f_i, evaluated on an already-folded vector."""
        return clip(sum(w * folded[f] for f, w in zip(self._weighted, self._weights)))

    def floor_operator(self, folded: Mapping[str, float]) -> float:
        """Phi(x) = max{phi_k : predicate c_k fires}, and 0 when none fire (S9.1)."""
        return max((f.floor for f in self._evaluate_floors(folded)), default=0.0)

    # -- the floor layer -----------------------------------------------------

    def _evaluate_floors(self, folded: Mapping[str, float]) -> List[FiredFloor]:
        fired: List[FiredFloor] = []

        for rule in self._config.floors:
            value = folded[rule.feature]
            if not rule.fires_on(value):
                continue
            if rule.requires_companion and not self._has_companion_signal(folded, rule.feature):
                continue

            fired.append(
                FiredFloor(
                    name=rule.name,
                    feature=rule.feature,
                    trigger=rule.trigger,
                    value=value,
                    floor=rule.floor,
                    effect=rule.effect,
                )
            )

        return fired

    def _has_companion_signal(self, folded: Mapping[str, float], self_feature: str) -> bool:
        """The second clause of the issuer conjunction: exists j != issuer with f_j >= tau.

        Evaluated over the ten weighted features. token_replay is excluded because it
        has already been folded into behavioural deviation by S8; counting it again
        would let one signal satisfy the companion clause twice.
        """
        tau = self._config.companion_tau
        return any(
            folded[feature] >= tau
            for feature in WEIGHTED_FEATURES
            if feature != self_feature and feature in folded
        )


def explain(result: ScoreResult, config: Optional[RiskConfig] = None) -> str:
    """A human-readable explanation suitable for an audit record or an operator."""
    cfg = config or get_config()
    lines = [
        f"Decision: {result.decision}   S = {result.composite_score:.5f}",
        f"Bands: Allow <= {cfg.thresholds.theta_low:.2f} "
        f"< Step-up <= {cfg.thresholds.theta_high:.2f} < Deny",
        "",
        f"Stage 1 -- linear core  S_lin = {result.linear_score:.5f}",
    ]

    for feature in WEIGHTED_FEATURES:
        if feature not in result.contributions:
            continue
        lines.append(
            f"    {feature:<24} f={result.features[feature]:.4f}"
            f"  w={cfg.weight_of(feature):.2f}  -> {result.contributions[feature]:.5f}"
        )

    lines.append("")
    if not result.fired_floors:
        lines.append("Stage 2 -- no override floor fired; Phi = 0, so S = S_lin (Theorem 2 (iv)).")
    else:
        lines.append(f"Stage 2 -- override floors, Phi = {result.floor_value:.2f}")
        for f in result.fired_floors:
            lines.append(
                f"    {f.name} ({f.feature} = {f.value:.4f} >= {f.trigger:.4f})"
                f" -> {f.floor:.2f} [{f.effect}]"
            )
        lines.append(f"    Core alone would have returned: {result.core_only_decision}")

    return "\n".join(lines)
