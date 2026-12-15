"""The eleven normalisation maps f_i : X_i -> [0, 1].

The Python mirror of ``RiskGate.Core.Features.FeatureMaps``. Every map is oriented so
that **bigger always means riskier**, and every one is a pure function of its raw
signal and the configured constants. Five shapes cover all eleven features: a
saturating ramp, a ratio, a security-level deficit, ordinal ladders and a squashed
distance.

The two engines are held to the same corner values by the shared configuration and by
the runtime invariant checks, so a divergence here is a bug that the suite catches
rather than a difference of opinion between implementations.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Optional, Sequence

from .config import (
    ALL_FEATURES,
    BEHAVIOURAL_DEVIATION,
    CERT_AGE,
    CERT_EXPIRY,
    DEVICE_COMPLIANCE,
    ISSUER_TRUST,
    KEY_STRENGTH,
    KEY_USAGE_COMPLIANCE,
    NETWORK_CLASS,
    REVOCATION_STATUS,
    TIME_OF_DAY,
    TOKEN_REPLAY,
    RiskConfig,
    RiskConfigError,
    get_config,
)


def clip(u: float, low: float = 0.0, high: float = 1.0) -> float:
    """clip(u, 0, 1) = max(0, min(1, u))."""
    if isinstance(u, float) and math.isnan(u):
        raise ValueError("Feature value is NaN; a sensor produced an undefined reading.")
    return max(low, min(high, u))


class FeatureMaps:
    """The eleven maps, bound to a configuration."""

    def __init__(self, config: Optional[RiskConfig] = None) -> None:
        self._config = config or get_config()

    @property
    def config(self) -> RiskConfig:
        return self._config

    # -- The saturating ramp: time to expiry ---------------------------------

    def cert_expiry(self, hours_until_expiry: float) -> float:
        """f_expiry(q) = clip(1 - q / q_ref), with q_ref = 40 h solved from f(24) = 0.4.

        Corners: q = 0 -> 1.00 (expired, maximal); q = 24 -> 0.40 (step-up trigger);
        q = 40 -> 0.00 (saturates).
        """
        q = max(0.0, float(hours_until_expiry))
        q_ref = float(self._config.features[CERT_EXPIRY]["reference_hours"])
        return clip(1.0 - (q / q_ref))

    # -- The ratio to the certificate's own window ---------------------------

    def cert_age(self, age_hours: float, total_lifetime_hours: float) -> float:
        """f_age = clip(t / T) -- a ratio, so each certificate is judged against its own design."""
        if total_lifetime_hours <= 0.0:
            raise ValueError("Total certificate lifetime T must be positive.")
        return clip(max(0.0, float(age_hours)) / float(total_lifetime_hours))

    # -- The security-level deficit -------------------------------------------

    def key_strength(self, effective_security_bits: float) -> float:
        """f_key(sigma) = clip((sigma_min - sigma) / (sigma_min - sigma_fail)) = clip((112 - sigma) / 32).

        The lower clip protects the [0, 1] contract: a strong key is not a credit.
        """
        key = self._config.features[KEY_STRENGTH]
        sigma_min = float(key["sigma_min"])
        sigma_fail = float(key["sigma_fail"])
        return clip((sigma_min - float(effective_security_bits)) / (sigma_min - sigma_fail))

    def effective_bits_for(self, algorithm: str) -> float:
        """Effective security bits for a named algorithm, e.g. ``RSA-2048``."""
        table = self._config.features[KEY_STRENGTH]["algorithm_bits"]
        for name, bits in table.items():
            if str(name).lower() == algorithm.lower():
                return float(bits)
        raise ValueError(
            f"Unknown key algorithm {algorithm!r}. "
            "Add it to features.key_strength.algorithm_bits."
        )

    # -- The ordinal ladders ---------------------------------------------------

    def _ladder(self, feature: str, level: str) -> float:
        levels = self._config.features[feature]["levels"]
        for name, value in levels.items():
            if str(name).lower() == str(level).lower():
                return float(value)
        raise RiskConfigError(f"features.{feature}.levels has no entry for {level!r}.")

    def issuer_trust(self, level: str) -> float:
        """internal -> 0.00 | public -> 0.30 | unknown -> 1.00.

        The hole between 0.30 and 1.00 is deliberate: f_issuer >= 0.5 is reachable
        only through ``unknown``, which the issuer step-up floor relies on.
        """
        return self._ladder(ISSUER_TRUST, level)

    def network_class(self, level: str) -> float:
        """corporate 0.00 | VPN 0.20 | remote 0.40 | public 0.70 | Tor 1.00.

        Spaced against the network step-up trigger: public sits above 0.6, remote below it.
        """
        return self._ladder(NETWORK_CLASS, level)

    def key_usage(self, level: str) -> float:
        """approved 0.00 | mismatch 0.50 | critical_violation 1.00."""
        return self._ladder(KEY_USAGE_COMPLIANCE, level)

    def revocation(self, level: str) -> float:
        """good 0.0 | unknown 0.5 (fail-visible) | revoked 1.0.

        0.5 is the adopted middle policy: an unreachable responder registers in the
        score (0.33 x 0.5 = 0.165 into the core) rather than becoming an invisible
        pass, and without denying outright on an infrastructure hiccup.
        """
        return self._ladder(REVOCATION_STATUS, level)

    # -- A graded share --------------------------------------------------------

    def device_compliance(self, failed_share: float) -> float:
        """The weighted share of endpoint posture checks failed. 0 = compliant, 1 = fails everything."""
        return clip(float(failed_share))

    def device_compliance_from_checks(self, failed: int, total: int) -> float:
        if total <= 0:
            raise ValueError("Posture reporting must contain at least one check.")
        return clip(failed / total)

    # -- Circular distance -----------------------------------------------------

    def hours_from_business_window(self, hour_of_day: int) -> float:
        """d(h): 0 inside business hours, else the shortest arc (mod 24) to the nearest edge."""
        cfg = self._config.features[TIME_OF_DAY]
        start = int(cfg["business_hours_start"])
        end = int(cfg["business_hours_end"])
        h = int(hour_of_day) % 24

        if start <= h <= end:
            return 0.0

        def arc(a: int, b: int) -> float:
            raw = abs(a - b)
            return float(min(raw, 24 - raw))

        return min(arc(h, start), arc(h, end))

    def time_of_day(self, hour_of_day: int) -> float:
        """f_time(h) = clip(d(h) / 12).

        The point farthest from business hours is 01:00 (d = 8), so the attainable
        range is [0, 2/3] and the upper clip never engages. The normaliser stays 12 so
        the map's meaning survives a change to the business window.
        """
        normaliser = float(self._config.features[TIME_OF_DAY]["normaliser_hours"])
        return clip(self.hours_from_business_window(hour_of_day) / normaliser)

    # -- The squashed Mahalanobis distance -------------------------------------

    def behavioural_deviation_raw(self, mahalanobis_distance: float) -> float:
        """f_behav_raw = 1 - exp(-d^2 / 2).

        At baseline d = 0 -> 0; as d -> infinity -> 1; strictly monotone.
        """
        d = abs(float(mahalanobis_distance))
        return clip(1.0 - math.exp(-(d * d) / 2.0))

    @staticmethod
    def mahalanobis_distance(
        observation: Sequence[float],
        mean: Sequence[float],
        inverse_covariance: Sequence[Sequence[float]],
    ) -> float:
        """d_M(v)^2 = (v - mu)^T Sigma^-1 (v - mu).

        Euclidean distance is wrong here: units differ and the variables correlate.
        """
        n = len(observation)
        if len(mean) != n or len(inverse_covariance) != n:
            raise ValueError("Observation, mean and inverse covariance must share a dimension.")

        delta = [observation[i] - mean[i] for i in range(n)]
        quadratic = 0.0
        for i in range(n):
            row = inverse_covariance[i]
            if len(row) != n:
                raise ValueError("Inverse covariance must be square.")
            quadratic += delta[i] * sum(row[j] * delta[j] for j in range(n))

        # Sigma^-1 is positive semi-definite, so clamp floating-point dust.
        return math.sqrt(max(0.0, quadratic))

    # -- The replay indicator ---------------------------------------------------

    @staticmethod
    def token_replay(replayed: bool) -> float:
        """f_replay in {0, 1}. Carries no independent weight of its own -- it is folded into behaviour."""
        return 1.0 if replayed else 0.0

    # -- Folding replay into behaviour ------------------------------------------

    @staticmethod
    def fold_replay(behavioural_raw: float, replay_indicator: float) -> float:
        """f_behav = max(f_behav_raw, f_replay).

        max is chosen against its rivals: among the standard fuzzy-OR operators it
        is the pointwise smallest, so it is the most cautious admissible choice. A
        request with both drift and replay scores the worse of the two, never an
        inflated blend. A confirmed replay therefore saturates the channel and the
        behavioural step-up floor fires regardless of drift.
        """
        return max(float(behavioural_raw), float(replay_indicator))


# --------------------------------------------------------------------------
# Extraction: raw facts -> normalised features
# --------------------------------------------------------------------------


@dataclass
class CertificateFacts:
    """The six PKI signals, on their own scales."""

    hours_until_expiry: float
    revocation: str = "good"
    issuer: str = "internal"
    effective_security_bits: float = 128.0
    key_usage: str = "approved"
    age_hours: float = 0.0
    total_lifetime_hours: float = 720.0
    serial_number: Optional[str] = None
    subject: Optional[str] = None


@dataclass
class ContextFacts:
    """The five contextual signals."""

    failed_posture_share: float = 0.0
    network: str = "corporate"
    hour_of_day: int = 14
    mahalanobis_distance: float = 0.0
    token_replayed: bool = False
    subject_id: Optional[str] = None
    roles: Sequence[str] = field(default_factory=tuple)


class FeatureExtractor:
    """Step 1 of the backend pipeline: raw facts -> normalised risk values in [0, 1]."""

    def __init__(self, maps: Optional[FeatureMaps] = None) -> None:
        self._maps = maps or FeatureMaps()

    @property
    def maps(self) -> FeatureMaps:
        return self._maps

    def extract(self, certificate: CertificateFacts, context: ContextFacts) -> Dict[str, float]:
        """Extract the eleven normalised features.

        ``behavioural_deviation`` is the **raw** drift value here; the replay fold
        happens in the scorer, so the audit envelope can show both.
        """
        m = self._maps
        return {
            REVOCATION_STATUS: m.revocation(certificate.revocation),
            CERT_EXPIRY: m.cert_expiry(certificate.hours_until_expiry),
            ISSUER_TRUST: m.issuer_trust(certificate.issuer),
            KEY_STRENGTH: m.key_strength(certificate.effective_security_bits),
            KEY_USAGE_COMPLIANCE: m.key_usage(certificate.key_usage),
            CERT_AGE: m.cert_age(certificate.age_hours, certificate.total_lifetime_hours),
            DEVICE_COMPLIANCE: m.device_compliance(context.failed_posture_share),
            NETWORK_CLASS: m.network_class(context.network),
            TIME_OF_DAY: m.time_of_day(context.hour_of_day),
            BEHAVIOURAL_DEVIATION: m.behavioural_deviation_raw(context.mahalanobis_distance),
            TOKEN_REPLAY: FeatureMaps.token_replay(context.token_replayed),
        }


def validate_feature_vector(values: Mapping[str, float]) -> Dict[str, float]:
    """Enforce totality and the [0, 1] contract on a normalised vector.

    Deliberately total: every one of the eleven features must be present, so no
    scoring path can silently read a missing signal as zero.
    """
    validated: Dict[str, float] = {}

    for feature in ALL_FEATURES:
        if feature not in values:
            raise ValueError(
                f"Feature vector is missing {feature!r}. All eleven features must be present."
            )

        value = float(values[feature])
        if math.isnan(value) or math.isinf(value):
            raise ValueError(f"Feature {feature!r} is {value}; values must be finite.")
        if not 0.0 <= value <= 1.0:
            raise ValueError(
                f"Feature {feature!r} is {value}, outside [0, 1]. "
                "Every normalised feature must lie in this range."
            )
        validated[feature] = value

    unknown = set(values) - set(ALL_FEATURES)
    if unknown:
        raise ValueError(f"Unknown feature(s) supplied: {', '.join(sorted(unknown))}.")

    return validated
