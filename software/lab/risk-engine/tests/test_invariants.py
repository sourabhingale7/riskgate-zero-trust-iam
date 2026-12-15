"""Configuration invariants asserted against ``config/risk_config.yaml``.

The Python counterpart of ``ConfigInvariantTests.cs``. Both engines assert the same
relationships against the same file, which is what stops the containerised Policy
Engine and the .NET evaluation harness from drifting apart.

Section references are to the derivation (v8), written ``S9.4`` for section 9.4.
"""

from __future__ import annotations

import pytest

from app import config as cfg
from app.config import RiskConfigError
from app.features import FeatureMaps
from app.scoring import ALLOW, DENY, STEP_UP, RiskScorer, band


@pytest.fixture(scope="module")
def config():
    return cfg.get_config()


@pytest.fixture(scope="module")
def maps(config):
    return FeatureMaps(config)


@pytest.fixture(scope="module")
def scorer(config):
    return RiskScorer(config)


# ==========================================================================
# C1-C7 -- the weight constraint system (S18)
# ==========================================================================


def test_c1_weights_sum_to_one(config):
    """C1: the ten coefficients form a convex combination (Theorem 1 Step 5)."""
    assert sum(config.weights.values()) == pytest.approx(1.0, abs=1e-12)


def test_c1_there_are_exactly_ten_coefficients(config):
    assert len(config.weights) == 10


def test_c1_token_replay_carries_no_weight(config):
    """Ten coefficients govern eleven features: replay is folded, not weighted (S8)."""
    assert cfg.TOKEN_REPLAY not in config.weights


def test_c2_only_revocation_escapes_allow_alone(config):
    above = [f for f, w in config.weights.items() if w > config.thresholds.theta_low]
    assert above == [cfg.REVOCATION_STATUS]


def test_c3_no_single_weight_can_deny_alone(config):
    """Theorem 3(i): max_j w_j = 0.33 < 0.65 = theta_high."""
    assert config.max_weight < config.thresholds.theta_high


def test_c4_two_lesser_signals_cannot_escape_allow_but_three_can(config):
    ordered = [config.weights[f] for f in cfg.WEIGHTED_FEATURES]
    assert ordered[1] + ordered[2] <= config.thresholds.theta_low + 1e-12
    assert ordered[1] + ordered[2] + ordered[3] > config.thresholds.theta_low


def test_c5_deny_needs_four_maxed_features(config):
    ordered = [config.weights[f] for f in cfg.WEIGHTED_FEATURES]
    assert sum(ordered[:3]) <= config.thresholds.theta_high + 1e-12
    assert sum(ordered[:4]) > config.thresholds.theta_high


def test_c6_pki_carries_the_majority(config):
    assert config.pki_weight_mass == pytest.approx(0.71, abs=1e-12)
    assert config.pki_weight_mass > 0.50


def test_c7_proxy_weights_stay_far_below_the_band_widths(config):
    band_width = config.thresholds.theta_high - config.thresholds.theta_low
    assert config.weight_of(cfg.CERT_AGE) * 5 < band_width
    assert config.weight_of(cfg.TIME_OF_DAY) * 5 < band_width


@pytest.mark.parametrize(
    "feature,expected",
    [
        (cfg.REVOCATION_STATUS, 0.33),
        (cfg.CERT_EXPIRY, 0.17),
        (cfg.DEVICE_COMPLIANCE, 0.12),
        (cfg.BEHAVIOURAL_DEVIATION, 0.08),
        (cfg.ISSUER_TRUST, 0.07),
        (cfg.NETWORK_CLASS, 0.07),
        (cfg.KEY_STRENGTH, 0.06),
        (cfg.KEY_USAGE_COMPLIANCE, 0.06),
        (cfg.CERT_AGE, 0.02),
        (cfg.TIME_OF_DAY, 0.02),
    ],
)
def test_weights_match_table_4_2(config, feature, expected):
    assert config.weight_of(feature) == pytest.approx(expected, abs=1e-12)


def test_weights_follow_the_criticality_ordering(config):
    ordered = [config.weights[f] for f in cfg.WEIGHTED_FEATURES]
    assert all(ordered[i] <= ordered[i - 1] + 1e-12 for i in range(1, len(ordered)))


# ==========================================================================
# tau -- obligation O3
# ==========================================================================


def test_tau_is_pinned_at_the_most_conservative_admissible_value(config):
    """O3: an equality assertion, not a range check. tau = 0.40 exactly."""
    assert config.companion_tau == pytest.approx(0.40, abs=1e-12)


def test_tau_upper_bracket_is_sound(config):
    """The sound half: tau must not exceed the smallest single-feature step-up trigger."""
    smallest = min(
        r.trigger for r in config.floors if r.effect == "stepup" and not r.requires_companion
    )
    assert config.companion_tau <= smallest + 1e-12


def test_tau_lower_bracket_is_a_policy_anchor(config):
    """A POLICY ANCHOR, not a derivation (D14, qualified in v6).

    The brackets meet at 0.40 only because two *independent* policy constants
    coincide: the expiry step-up trigger and the network ladder's remote rung. This
    test records that coincidence as a coincidence; it deliberately does not assert
    that the pin is forced, because it is not.
    """
    remote_rung = float(config.features[cfg.NETWORK_CLASS]["levels"]["remote"])
    expiry_trigger = config.floor("expiry_stepup_floor").trigger

    assert config.companion_tau == pytest.approx(remote_rung, abs=1e-12)
    assert config.companion_tau == pytest.approx(expiry_trigger, abs=1e-12)
    assert remote_rung == pytest.approx(expiry_trigger, abs=1e-12)


def test_issuer_half_is_unreachable_below_unknown(config):
    """O3, second clause: f_issuer >= 0.5 only through `unknown`."""
    levels = config.features[cfg.ISSUER_TRUST]["levels"]
    assert float(levels["internal"]) < 0.5
    assert float(levels["public"]) < 0.5
    assert float(levels["unknown"]) >= 0.5
    assert [k for k, v in levels.items() if float(v) >= 0.5] == ["unknown"]


# ==========================================================================
# O1 -- the floor table has no independent freedom
# ==========================================================================


def test_floor_values_have_no_freedom(config):
    """O1: every floor equals theta + epsilon. They are determined, not tuned."""
    for rule in config.floors:
        expected = (
            config.thresholds.deny_floor if rule.effect == "deny" else config.thresholds.stepup_floor
        )
        assert rule.floor == pytest.approx(expected, abs=1e-12), rule.name


def test_there_are_nine_floor_rules(config):
    assert len(config.floors) == 9


def test_three_deny_and_six_stepup_floors(config):
    assert config.deny_floor_count == 3
    assert config.stepup_floor_count == 6


def test_deny_floors_fire_only_at_unity(config):
    """A Deny floor is a definitive failure, so it fires only at f = 1.0."""
    for rule in config.floors:
        if rule.effect == "deny":
            assert rule.trigger == pytest.approx(1.0, abs=1e-12), rule.name


def test_every_floor_trigger_is_strictly_positive(config):
    assert all(r.trigger > 0.0 for r in config.floors)


def test_the_smallest_floor_trigger_is_four_tenths(config):
    assert min(r.trigger for r in config.floors) == pytest.approx(0.4, abs=1e-12)


@pytest.mark.parametrize(
    "name,feature,trigger,floor",
    [
        ("revocation_deny_floor", cfg.REVOCATION_STATUS, 1.0, 0.66),
        ("key_usage_deny_floor", cfg.KEY_USAGE_COMPLIANCE, 1.0, 0.66),
        ("expiry_deny_floor", cfg.CERT_EXPIRY, 1.0, 0.66),
        ("behavioural_stepup_floor", cfg.BEHAVIOURAL_DEVIATION, 0.95, 0.31),
        ("device_stepup_floor", cfg.DEVICE_COMPLIANCE, 0.7, 0.31),
        ("expiry_stepup_floor", cfg.CERT_EXPIRY, 0.4, 0.31),
        ("network_stepup_floor", cfg.NETWORK_CLASS, 0.6, 0.31),
        ("key_strength_stepup_floor", cfg.KEY_STRENGTH, 0.5, 0.31),
        ("issuer_conjunction_stepup_floor", cfg.ISSUER_TRUST, 0.5, 0.31),
    ],
)
def test_the_floor_table_matches_section_9_4(config, name, feature, trigger, floor):
    rule = config.floor(name)
    assert rule.feature == feature
    assert rule.trigger == pytest.approx(trigger, abs=1e-12)
    assert rule.floor == pytest.approx(floor, abs=1e-12)


def test_expiry_has_two_rules(config, scorer):
    """O2: the expiry pair. 24 h from expiry steps up; expired denies."""
    rules = config.floors_reading(cfg.CERT_EXPIRY)
    assert len(rules) == 2
    assert sum(1 for r in rules if r.effect == "stepup") == 1
    assert sum(1 for r in rules if r.effect == "deny") == 1

    near = scorer.score(_only(cfg.CERT_EXPIRY, 0.4))
    assert near.decision == STEP_UP

    expired = scorer.score(_only(cfg.CERT_EXPIRY, 1.0))
    assert expired.decision == DENY
    assert len(expired.fired_floors) == 2
    assert expired.floor_value == pytest.approx(0.66, abs=1e-12)


def test_exactly_one_two_clause_predicate(config):
    companions = [r for r in config.floors if r.requires_companion]
    assert len(companions) == 1
    assert companions[0].feature == cfg.ISSUER_TRUST


# ==========================================================================
# S10 / S19 -- thresholds and the offset
# ==========================================================================


def test_thresholds_are_the_printed_values(config):
    assert config.thresholds.theta_low == pytest.approx(0.30, abs=1e-12)
    assert config.thresholds.theta_high == pytest.approx(0.65, abs=1e-12)
    assert config.thresholds.epsilon == pytest.approx(0.01, abs=1e-12)


def test_epsilon_sits_inside_the_bound_collected_from_r1_to_r4(config):
    assert config.thresholds.epsilon > 0.0
    assert config.thresholds.epsilon <= config.thresholds.epsilon_upper_bound
    assert config.thresholds.epsilon_upper_bound == pytest.approx(0.35, abs=1e-12)


def test_p13_theta_high_is_the_max_headroom_midpoint(config):
    assert config.thresholds.theta_high == pytest.approx(
        (1.0 + config.thresholds.theta_low) / 2.0, abs=1e-12
    )


def test_the_offset_arms_are_symmetric(config):
    assert (config.thresholds.theta_high - config.thresholds.theta_low) == pytest.approx(
        1.0 - config.thresholds.theta_high, abs=1e-12
    )


def test_floor_values_are_the_printed_ones(config):
    assert config.thresholds.deny_floor == pytest.approx(0.66, abs=1e-12)
    assert config.thresholds.stepup_floor == pytest.approx(0.31, abs=1e-12)


# ==========================================================================
# S4 -- constants the maps depend on
# ==========================================================================


def test_q_reference_is_solved_from_the_policy_anchor(config, maps):
    """q_ref is solved, not chosen: f(24 h) must land on the expiry step-up trigger."""
    assert float(config.features[cfg.CERT_EXPIRY]["reference_hours"]) == pytest.approx(40.0)
    assert maps.cert_expiry(24) == pytest.approx(config.floor("expiry_stepup_floor").trigger, abs=1e-12)


def test_key_strength_anchors_are_the_nist_values(config):
    key = config.features[cfg.KEY_STRENGTH]
    assert float(key["sigma_min"]) == pytest.approx(112.0)
    assert float(key["sigma_fail"]) == pytest.approx(80.0)


def test_the_network_ladder_straddles_its_trigger(config, maps):
    trigger = config.floor("network_stepup_floor").trigger
    assert maps.network_class("remote") < trigger
    assert maps.network_class("public") > trigger


# ==========================================================================
# O8 -- the near-expiry sampling range (D15, closed in D20)
# ==========================================================================


def test_near_expiry_range_cannot_reach_the_deny_floor(config):
    """O8, structural half: the range stops strictly below the Deny trigger."""
    low, high = config.scenario("S3")["fixed"][cfg.CERT_EXPIRY]

    assert low == pytest.approx(0.40, abs=1e-12)
    assert high == pytest.approx(0.99, abs=1e-12)
    assert high < config.floor("expiry_deny_floor").trigger
    assert low >= config.floor("expiry_stepup_floor").trigger


def test_no_stepup_family_can_sample_into_a_deny_floor(config):
    deny_rules = [r for r in config.floors if r.effect == "deny"]
    for scenario in config.scenarios:
        if scenario["expected"] != STEP_UP:
            continue
        for rule in deny_rules:
            span = scenario["fixed"].get(rule.feature)
            if span is not None:
                assert span[1] < rule.trigger, f"{scenario['name']} can trip {rule.name}"


# ==========================================================================
# S21-S22 -- the protocol and the scenario set
# ==========================================================================


def test_there_are_exactly_seven_scenario_families(config):
    assert len(config.scenarios) == 7


def test_the_scenario_mix_is_one_allow_one_deny_five_stepup(config):
    counts = {d: sum(1 for s in config.scenarios if s["expected"] == d) for d in (ALLOW, DENY, STEP_UP)}
    assert counts == {ALLOW: 1, DENY: 1, STEP_UP: 5}


@pytest.mark.parametrize(
    "scenario_id,name",
    [
        ("S1", "valid_baseline"),
        ("S2", "revoked"),
        ("S3", "near_expiry"),
        ("S4", "non_compliant_device"),
        ("S5", "anomalous_network"),
        ("S6", "token_replay"),
        ("S7", "weak_key"),
    ],
)
def test_the_scenario_set_matches_section_22_1(config, scenario_id, name):
    assert config.scenario(scenario_id)["name"] == name


def test_the_evaluation_protocol_is_the_printed_one(config):
    e = config.evaluation
    assert int(e["seed"]) == 17
    assert int(e["samples_per_repeat"]) == 80
    assert int(e["repeats"]) == 50
    assert int(e["bootstrap_resamples"]) == 1000
    assert int(e["samples_per_repeat"]) * int(e["repeats"]) == 4000


def test_the_replay_study_is_two_hundred_trials_across_three_vectors(config):
    replay = config.evaluation["replay_study"]
    assert int(replay["trials_per_vector"]) == 200
    assert len(replay["vectors"]) == 3
    assert int(replay["trials_per_vector"]) * len(replay["vectors"]) == 600


def test_o7_nominal_design_bound_is_rederived(config):
    derived = config.thresholds.theta_low * (1.0 - config.max_weight)
    assert derived == pytest.approx(0.201, abs=1e-12)
    assert float(config.evaluation["nominal_design_bound"]) == pytest.approx(derived, abs=1e-12)


def test_the_nominal_band_cannot_trip_any_floor(config):
    nominal_max = float(config.evaluation["nominal_range"][1])
    assert nominal_max < min(r.trigger for r in config.floors)


# ==========================================================================
# The loader must reject a configuration that breaks a proved relationship
# ==========================================================================


def _mutate(config, old: str, new: str) -> str:
    from pathlib import Path

    text = Path(config.source).read_text(encoding="utf-8")
    assert old in text, f"anchor not found in configuration: {old!r}"
    return text.replace(old, new)


def test_the_loader_rejects_weights_that_do_not_sum_to_one(config):
    broken = _mutate(config, "revocation_status: 0.33", "revocation_status: 0.43")
    with pytest.raises(RiskConfigError, match="sum"):
        cfg.load_from_text(broken)


def test_the_loader_rejects_a_floor_moved_off_theta_plus_epsilon(config):
    broken = _mutate(
        config,
        "      trigger: 0.7\n      floor: 0.31",
        "      trigger: 0.7\n      floor: 0.35",
    )
    with pytest.raises(RiskConfigError, match="no independent freedom"):
        cfg.load_from_text(broken)


def test_the_loader_rejects_a_widened_near_expiry_range(config):
    broken = _mutate(config, "cert_expiry: [0.40, 0.99]", "cert_expiry: [0.40, 1.00]")
    with pytest.raises(RiskConfigError, match="O8"):
        cfg.load_from_text(broken)


def test_the_loader_rejects_a_tau_above_its_upper_bracket(config):
    broken = _mutate(config, "companion_tau: 0.40", "companion_tau: 0.55")
    with pytest.raises(RiskConfigError, match="tau"):
        cfg.load_from_text(broken)


def test_the_loader_rejects_a_weight_for_token_replay(config):
    broken = _mutate(config, "  time_of_day: 0.02", "  time_of_day: 0.02\n  token_replay: 0.0")
    with pytest.raises(RiskConfigError, match="token_replay"):
        cfg.load_from_text(broken)


def test_the_loader_rejects_a_deny_floor_that_fires_below_unity(config):
    broken = _mutate(
        config,
        "      feature: revocation_status\n      trigger: 1.0",
        "      feature: revocation_status\n      trigger: 0.8",
    )
    with pytest.raises(RiskConfigError, match="fire only at f = 1.0"):
        cfg.load_from_text(broken)


def test_both_engines_read_the_same_file(config):
    """The configuration must come from disk, not from a default baked into the code."""
    assert config.source.endswith("risk_config.yaml")


def _only(feature: str, value: float = 1.0):
    vector = {f: 0.0 for f in cfg.ALL_FEATURES}
    vector[feature] = value
    return vector
