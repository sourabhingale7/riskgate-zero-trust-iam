"""The feature maps, the fold, the floors and the banding rule.

The Python counterpart of ``FeatureMapTests.cs`` and ``ScoringTests.cs``. The worked
examples of Derivation S17 are computed here to the same digits the .NET engine
produces, which is the operational meaning of "both engines read the same file".
"""

from __future__ import annotations

import math

import pytest

from app import config as cfg
from app.features import CertificateFacts, ContextFacts, FeatureExtractor, FeatureMaps, clip
from app.scoring import ALLOW, DENY, STEP_UP, RiskScorer, band, explain


@pytest.fixture(scope="module")
def config():
    return cfg.get_config()


@pytest.fixture(scope="module")
def maps(config):
    return FeatureMaps(config)


@pytest.fixture(scope="module")
def scorer(config):
    return RiskScorer(config)


def _zero():
    return {f: 0.0 for f in cfg.ALL_FEATURES}


def _only(feature: str, value: float = 1.0):
    vector = _zero()
    vector[feature] = value
    return vector


# ==========================================================================
# S4.1 -- the saturating ramp
# ==========================================================================


@pytest.mark.parametrize(
    "hours,expected",
    [(0.0, 1.00), (10.0, 0.75), (20.0, 0.50), (24.0, 0.40), (40.0, 0.00), (672.0, 0.00)],
)
def test_cert_expiry_is_a_clipped_linear_ramp(maps, hours, expected):
    assert maps.cert_expiry(hours) == pytest.approx(expected, abs=1e-12)


def test_cert_expiry_treats_negative_remaining_time_as_expired(maps):
    assert maps.cert_expiry(-50) == pytest.approx(1.0, abs=1e-12)


def test_cert_expiry_is_non_increasing(maps):
    values = [maps.cert_expiry(q / 2.0) for q in range(0, 160)]
    assert all(values[i] <= values[i - 1] + 1e-12 for i in range(1, len(values)))


# ==========================================================================
# S4.2 -- the ratio to the certificate's own window
# ==========================================================================


@pytest.mark.parametrize(
    "age,lifetime,expected",
    [(0.0, 720.0, 0.0), (48.0, 720.0, 2.0 / 30.0), (432.0, 720.0, 0.6), (720.0, 720.0, 1.0), (1440.0, 720.0, 1.0)],
)
def test_cert_age_is_a_ratio(maps, age, lifetime, expected):
    assert maps.cert_age(age, lifetime) == pytest.approx(expected, abs=1e-12)


def test_cert_age_is_scale_free(maps):
    """A 90-day web certificate and a 24-hour workload certificate are judged alike."""
    assert maps.cert_age(12, 24) == pytest.approx(maps.cert_age(1080, 2160), abs=1e-12)


def test_cert_age_rejects_a_non_positive_lifetime(maps):
    with pytest.raises(ValueError):
        maps.cert_age(10, 0)


# ==========================================================================
# S4.3 -- the security-level deficit
# ==========================================================================


@pytest.mark.parametrize(
    "bits,expected",
    [(80.0, 1.00), (96.0, 0.50), (112.0, 0.00), (128.0, 0.00), (256.0, 0.00), (40.0, 1.00)],
)
def test_key_strength_is_a_normalised_deficit(maps, bits, expected):
    assert maps.key_strength(bits) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize(
    "algorithm,expected",
    [("RSA-1024", 80), ("RSA-2048", 112), ("RSA-3072", 128), ("ECDSA-P256", 128)],
)
def test_effective_bits_come_from_the_configured_table(maps, algorithm, expected):
    assert maps.effective_bits_for(algorithm) == pytest.approx(expected)


def test_an_unknown_algorithm_is_rejected_rather_than_guessed(maps):
    with pytest.raises(ValueError):
        maps.effective_bits_for("Kyber-768")


# ==========================================================================
# S4.4 -- the ordinal ladders
# ==========================================================================


@pytest.mark.parametrize("level,expected", [("internal", 0.00), ("public", 0.30), ("unknown", 1.00)])
def test_issuer_trust_ladder(maps, level, expected):
    assert maps.issuer_trust(level) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize(
    "level,expected",
    [("corporate", 0.00), ("vpn", 0.20), ("remote", 0.40), ("public", 0.70), ("tor", 1.00)],
)
def test_network_class_ladder(maps, level, expected):
    assert maps.network_class(level) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize(
    "level,expected", [("approved", 0.00), ("mismatch", 0.50), ("critical_violation", 1.00)]
)
def test_key_usage_ladder(maps, level, expected):
    assert maps.key_usage(level) == pytest.approx(expected, abs=1e-12)


def test_the_ladders_are_strictly_increasing(maps):
    assert maps.issuer_trust("internal") < maps.issuer_trust("public") < maps.issuer_trust("unknown")
    assert (
        maps.network_class("corporate")
        < maps.network_class("vpn")
        < maps.network_class("remote")
        < maps.network_class("public")
        < maps.network_class("tor")
    )


# ==========================================================================
# S4.5, S4.6, S4.7, S4.8, S4.9
# ==========================================================================


@pytest.mark.parametrize("share,expected", [(-0.5, 0.0), (0.0, 0.0), (0.42, 0.42), (1.0, 1.0), (1.7, 1.0)])
def test_device_compliance_clips(maps, share, expected):
    assert maps.device_compliance(share) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize(
    "hour,expected", [(9, 0.0), (14, 0.0), (17, 0.0), (18, 1.0), (3, 6.0), (1, 8.0), (23, 6.0)]
)
def test_hours_from_business_window_is_the_shortest_arc(maps, hour, expected):
    assert maps.hours_from_business_window(hour) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize("hour,expected", [(14, 0.0), (3, 0.5), (1, 2.0 / 3.0)])
def test_time_of_day_is_the_normalised_arc(maps, hour, expected):
    assert maps.time_of_day(hour) == pytest.approx(expected, abs=1e-12)


def test_the_time_map_never_engages_its_upper_clip(maps):
    """O7: 01:00 is the hourly-sweep maximum at 8/12, so the upper clip is unreachable."""
    by_hour = {h: maps.time_of_day(h) for h in range(24)}
    peak = max(by_hour.values())

    assert peak == pytest.approx(2.0 / 3.0, abs=1e-12)
    assert peak < 1.0
    assert [h for h, v in by_hour.items() if v == pytest.approx(peak, abs=1e-12)] == [1]


def test_the_time_map_wraps_around_midnight(maps):
    assert maps.time_of_day(1) == pytest.approx(maps.time_of_day(25), abs=1e-12)


@pytest.mark.parametrize(
    "distance,expected",
    [(0.0, 0.0), (1.0, 1 - math.exp(-0.5)), (2.0, 1 - math.exp(-2.0)), (3.0, 1 - math.exp(-4.5))],
)
def test_behavioural_deviation_squashes_the_distance(maps, distance, expected):
    assert maps.behavioural_deviation_raw(distance) == pytest.approx(expected, abs=1e-12)


def test_behavioural_deviation_is_strictly_monotone(maps):
    values = [maps.behavioural_deviation_raw(d / 20.0) for d in range(0, 120)]
    assert all(values[i] > values[i - 1] for i in range(1, len(values)))


def test_mahalanobis_reduces_to_euclidean_under_identity():
    identity = [[1.0, 0.0], [0.0, 1.0]]
    assert FeatureMaps.mahalanobis_distance([3, 4], [0, 0], identity) == pytest.approx(5.0, abs=1e-12)


def test_mahalanobis_rescales_with_the_inverse_covariance():
    quarter = [[0.25, 0.0], [0.0, 0.25]]
    assert FeatureMaps.mahalanobis_distance([3, 4], [0, 0], quarter) == pytest.approx(2.5, abs=1e-12)


@pytest.mark.parametrize("state,expected", [("good", 0.0), ("unknown", 0.5), ("revoked", 1.0)])
def test_revocation_is_the_fail_visible_indicator(maps, state, expected):
    assert maps.revocation(state) == pytest.approx(expected, abs=1e-12)


def test_an_unreachable_responder_registers_without_denying(config, maps, scorer):
    """S4.8: 0.165 into the core -- visible, but not on its own an escalation."""
    contribution = config.weight_of(cfg.REVOCATION_STATUS) * maps.revocation("unknown")
    assert contribution == pytest.approx(0.165, abs=1e-12)

    result = scorer.score(_only(cfg.REVOCATION_STATUS, 0.5))
    assert result.decision == ALLOW
    assert result.fired_floors == ()


@pytest.mark.parametrize("replayed,expected", [(False, 0.0), (True, 1.0)])
def test_token_replay_is_a_binary_indicator(replayed, expected):
    assert FeatureMaps.token_replay(replayed) == pytest.approx(expected, abs=1e-12)


@pytest.mark.parametrize("value,expected", [(-1.0, 0.0), (0.0, 0.0), (0.5, 0.5), (1.0, 1.0), (2.0, 1.0)])
def test_clip_is_max_zero_min_one(value, expected):
    assert clip(value) == pytest.approx(expected, abs=1e-12)


def test_clip_refuses_nan_rather_than_propagating_it():
    with pytest.raises(ValueError):
        clip(float("nan"))


# ==========================================================================
# S8 -- the replay fold
# ==========================================================================


@pytest.mark.parametrize(
    "raw,replay,expected", [(0.0, 0.0, 0.0), (0.7, 0.0, 0.7), (0.0, 1.0, 1.0), (0.7, 1.0, 1.0)]
)
def test_the_fold_takes_the_maximum(raw, replay, expected):
    assert FeatureMaps.fold_replay(raw, replay) == pytest.approx(expected, abs=1e-12)


def test_max_is_the_smallest_t_conorm():
    """P5: every admissible OR returns at least max(a, b)."""
    for i in range(21):
        for j in range(21):
            a, b = i / 20.0, j / 20.0
            m = FeatureMaps.fold_replay(a, b)
            assert a + b >= m - 1e-12
            assert a + b - a * b >= m - 1e-12


def test_a_confirmed_replay_saturates_the_behavioural_channel(scorer):
    result = scorer.score(_only(cfg.TOKEN_REPLAY, 1.0))
    assert result.features[cfg.BEHAVIOURAL_DEVIATION] == pytest.approx(1.0, abs=1e-12)
    assert any(f.feature == cfg.BEHAVIOURAL_DEVIATION for f in result.fired_floors)


# ==========================================================================
# S17 -- the worked examples, every digit shown
# ==========================================================================


def test_example_1_a_clean_request_is_allowed(scorer):
    facts = CertificateFacts(
        hours_until_expiry=672.0,
        revocation="good",
        issuer="internal",
        effective_security_bits=128.0,
        key_usage="approved",
        age_hours=48.0,
        total_lifetime_hours=720.0,
    )
    result = scorer.score_request(facts, ContextFacts())

    assert result.linear_score == pytest.approx(0.0013, abs=5e-5)
    assert result.fired_floors == ()
    assert result.decision == ALLOW


def test_example_2_a_weak_key_is_stepped_up_only_because_of_its_floor(scorer):
    facts = CertificateFacts(
        hours_until_expiry=672.0, effective_security_bits=80.0, age_hours=48.0, total_lifetime_hours=720.0
    )
    result = scorer.score_request(facts, ContextFacts())

    assert result.linear_score == pytest.approx(0.0613, abs=5e-5)
    assert result.composite_score == pytest.approx(0.31, abs=1e-12)
    assert result.decision == STEP_UP
    assert result.core_only_decision == ALLOW


def test_example_3_a_revoked_certificate_is_denied_where_the_core_would_challenge(scorer):
    facts = CertificateFacts(
        hours_until_expiry=672.0, revocation="revoked", age_hours=48.0, total_lifetime_hours=720.0
    )
    result = scorer.score_request(facts, ContextFacts())

    assert result.linear_score == pytest.approx(0.3313, abs=5e-5)
    assert result.composite_score == pytest.approx(0.66, abs=1e-12)
    assert result.decision == DENY
    assert result.core_only_decision == STEP_UP


def test_example_3b_an_expired_certificate_is_denied_where_the_core_would_allow(scorer):
    facts = CertificateFacts(hours_until_expiry=0.0, age_hours=48.0, total_lifetime_hours=720.0)
    result = scorer.score_request(facts, ContextFacts())

    assert result.linear_score == pytest.approx(0.1713, abs=5e-5)
    assert result.composite_score == pytest.approx(0.66, abs=1e-12)
    assert result.decision == DENY
    assert result.core_only_decision == ALLOW
    assert len(result.fired_floors) == 2


def _example_4():
    return {
        cfg.CERT_EXPIRY: 0.375,
        cfg.DEVICE_COMPLIANCE: 0.650,
        cfg.BEHAVIOURAL_DEVIATION: 0.700,
        cfg.NETWORK_CLASS: 0.400,
        cfg.ISSUER_TRUST: 0.300,
        cfg.KEY_USAGE_COMPLIANCE: 0.500,
        cfg.KEY_STRENGTH: 0.000,
        cfg.CERT_AGE: 1.000,
        cfg.TIME_OF_DAY: 0.500,
        cfg.REVOCATION_STATUS: 0.000,
        cfg.TOKEN_REPLAY: 0.0,
    }


def test_example_4_the_accumulation_region_is_decided_by_the_weights_alone(scorer):
    result = scorer.score(_example_4())

    assert result.linear_score == pytest.approx(0.30675, abs=1e-9)
    assert result.fired_floors == ()
    assert result.decision == STEP_UP


def test_example_5_nominal_noise_falls_back_into_allow(scorer):
    vector = _example_4()
    vector[cfg.BEHAVIOURAL_DEVIATION] = 0.300
    vector[cfg.DEVICE_COMPLIANCE] = 0.300

    result = scorer.score(vector)

    assert result.linear_score == pytest.approx(0.23275, abs=1e-9)
    assert result.fired_floors == ()
    assert result.decision == ALLOW


# ==========================================================================
# S22.2 -- all seven scenarios, longhand
# ==========================================================================


@pytest.mark.parametrize(
    "feature,value,expected_core,expected_floor,expected",
    [
        (cfg.REVOCATION_STATUS, 1.0, 0.330, 0.66, DENY),
        (cfg.CERT_EXPIRY, 0.85, 0.1445, 0.31, STEP_UP),
        (cfg.DEVICE_COMPLIANCE, 1.0, 0.120, 0.31, STEP_UP),
        (cfg.NETWORK_CLASS, 0.70, 0.049, 0.31, STEP_UP),
        (cfg.TOKEN_REPLAY, 1.0, 0.080, 0.31, STEP_UP),
        (cfg.KEY_STRENGTH, 1.0, 0.060, 0.31, STEP_UP),
    ],
)
def test_all_seven_scenarios_computed_longhand(
    scorer, feature, value, expected_core, expected_floor, expected
):
    result = scorer.score(_only(feature, value))

    assert result.linear_score == pytest.approx(expected_core, abs=1e-9)
    assert result.floor_value == pytest.approx(expected_floor, abs=1e-12)
    assert result.decision == expected


def test_s1_the_nominal_path_is_decided_by_the_core_alone(scorer):
    result = scorer.score(_zero())
    assert result.linear_score == pytest.approx(0.0, abs=1e-12)
    assert result.fired_floors == ()
    assert result.decision == ALLOW


# ==========================================================================
# S9 -- the floor operator
# ==========================================================================


@pytest.mark.parametrize(
    "feature,value,should_fire",
    [
        (cfg.CERT_EXPIRY, 0.39, False),
        (cfg.CERT_EXPIRY, 0.40, True),
        (cfg.DEVICE_COMPLIANCE, 0.69, False),
        (cfg.DEVICE_COMPLIANCE, 0.70, True),
        (cfg.NETWORK_CLASS, 0.59, False),
        (cfg.NETWORK_CLASS, 0.60, True),
        (cfg.KEY_STRENGTH, 0.49, False),
        (cfg.KEY_STRENGTH, 0.50, True),
        (cfg.BEHAVIOURAL_DEVIATION, 0.94, False),
        (cfg.BEHAVIOURAL_DEVIATION, 0.95, True),
    ],
)
def test_floor_predicates_fire_at_their_trigger_and_not_below(scorer, feature, value, should_fire):
    result = scorer.score(_only(feature, value))
    assert bool(result.fired_floors) == should_fire


def test_phi_is_the_maximum_not_the_sum(scorer):
    result = scorer.score({f: 1.0 for f in cfg.ALL_FEATURES})
    assert len(result.fired_floors) > 1
    assert result.floor_value == pytest.approx(0.66, abs=1e-12)


def test_the_issuer_conjunction_needs_a_companion_signal(config, scorer):
    alone = scorer.score(_only(cfg.ISSUER_TRUST, 1.0))
    assert alone.fired_floors == ()
    assert alone.decision == ALLOW

    vector = _only(cfg.ISSUER_TRUST, 1.0)
    vector[cfg.CERT_AGE] = config.companion_tau
    with_companion = scorer.score(vector)

    assert any(f.name == "issuer_conjunction_stepup_floor" for f in with_companion.fired_floors)
    assert with_companion.decision == STEP_UP


def test_the_issuer_is_not_its_own_companion(scorer):
    result = scorer.score(_only(cfg.ISSUER_TRUST, 1.0))
    assert not any(f.name == "issuer_conjunction_stepup_floor" for f in result.fired_floors)


# ==========================================================================
# Theorem 2 and P17
# ==========================================================================


def _pseudo_random_vectors(count: int, seed: int = 17):
    """A tiny linear congruential generator: deterministic and dependency-free."""
    state = seed
    for _ in range(count):
        vector = {}
        for feature in cfg.ALL_FEATURES:
            state = (1103515245 * state + 12345) % (1 << 31)
            vector[feature] = state / float(1 << 31)
        yield vector


def test_theorem_2_the_composite_stays_in_the_unit_interval(scorer):
    for vector in _pseudo_random_vectors(400):
        assert 0.0 <= scorer.score(vector).composite_score <= 1.0


def test_theorem_2_iii_the_composite_never_falls_below_the_core(scorer):
    for vector in _pseudo_random_vectors(400):
        result = scorer.score(vector)
        assert result.composite_score >= result.linear_score - 1e-12


def test_theorem_2_iv_a_quiet_request_scores_exactly_the_weighted_sum(scorer):
    quiet = 0
    for vector in _pseudo_random_vectors(400):
        result = scorer.score(vector)
        if not result.fired_floors:
            quiet += 1
            assert result.composite_score == pytest.approx(result.linear_score, abs=1e-12)
    assert quiet > 0


def test_p17_a_replay_can_never_land_in_allow(config, scorer):
    """A replay cannot land in Allow, for any values of the other ten features."""
    for vector in _pseudo_random_vectors(600):
        vector[cfg.TOKEN_REPLAY] = 1.0
        result = scorer.score(vector)
        assert result.decision != ALLOW
        assert result.composite_score >= config.thresholds.stepup_floor - 1e-12


# ==========================================================================
# S10 -- banding
# ==========================================================================


@pytest.mark.parametrize(
    "score,expected",
    [
        (0.0, ALLOW),
        (0.2999, ALLOW),
        (0.30, ALLOW),
        (0.3001, STEP_UP),
        (0.31, STEP_UP),
        (0.65, STEP_UP),
        (0.6501, DENY),
        (0.66, DENY),
        (1.0, DENY),
    ],
)
def test_the_bands_are_closed_below_and_open_above(config, score, expected):
    assert band(score, config) == expected


# ==========================================================================
# The audit surface of a score
# ==========================================================================


def test_the_contributions_reconstruct_the_linear_core(scorer):
    for vector in _pseudo_random_vectors(200):
        result = scorer.score(vector)
        assert sum(result.contributions.values()) == pytest.approx(result.linear_score, abs=1e-12)


def test_the_contributions_cover_exactly_the_ten_weighted_features(scorer):
    result = scorer.score({f: 1.0 for f in cfg.ALL_FEATURES})
    assert len(result.contributions) == 10
    assert cfg.TOKEN_REPLAY not in result.contributions


def test_a_score_can_explain_itself(config, scorer):
    text = explain(scorer.score(_zero()), config)
    assert "Decision:" in text
    assert "Stage 1" in text
    assert "Stage 2" in text


def test_the_vector_must_be_total(scorer):
    partial = {f: 0.0 for f in list(cfg.ALL_FEATURES)[:5]}
    with pytest.raises(ValueError, match="missing"):
        scorer.score(partial)


def test_the_vector_rejects_values_outside_the_unit_interval(scorer):
    vector = _zero()
    vector[cfg.CERT_EXPIRY] = 1.5
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        scorer.score(vector)


def test_the_vector_rejects_unknown_features(scorer):
    vector = _zero()
    vector["quantum_readiness"] = 0.1
    with pytest.raises(ValueError, match="Unknown feature"):
        scorer.score(vector)
