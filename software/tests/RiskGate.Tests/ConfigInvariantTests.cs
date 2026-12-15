using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;
using RiskGate.Core.Verification;
using Xunit;

namespace RiskGate.Tests;

/// Configuration invariants asserted against config/risk_config.yaml.
/// These are the tests named by rule number in the design documentation. They do
/// not test the code against itself: they test the configuration the shipped
/// artefact actually loads against the relationships it must satisfy.
/// A weight nudged by hand, a floor moved off theta + epsilon, or a sampling range
/// widened back to [0.40, 1.00] fails here with the section reference that forbids it.
public sealed class ConfigInvariantTests
{
    private readonly RiskConfig _config = TestConfig.Config;

    // =================================================================
    // Rule O3 -- tau
    // =================================================================

    /// Rule O3: an equality assertion, not a range check. tau is pinned at exactly 0.40.
    [Fact]
    public void TauIsPinned()
    {
        Assert.Equal(0.40, _config.Floors.CompanionTau, precision: 10);
    }

    /// The upper bracket is the sound half of the argument: tau must not exceed
    /// the smallest single-feature step-up trigger, or the issuer conjunction could
    /// fire on a request that no single feature would escalate.
    [Fact]
    public void TauUpperBracketIsSound()
    {
        var smallestSingleFeatureTrigger = _config.Floors.Rules
            .Where(r => r.Effect == FloorEffect.StepUp && !r.RequiresCompanion)
            .Min(r => r.Trigger);

        Assert.True(
            _config.Floors.CompanionTau <= smallestSingleFeatureTrigger,
            $"tau = {_config.Floors.CompanionTau} exceeds the smallest single-feature step-up " +
            $"trigger {smallestSingleFeatureTrigger}.");
    }

    /// The lower bracket is a POLICY ANCHOR, not a derivation (D14, qualified in
    /// derivation v6). The brackets meet at 0.40 only because two independent policy
    /// constants coincide: the expiry step-up trigger and the network ladder's remote
    /// rung. This test records that coincidence as a coincidence. It deliberately does
    /// not assert that the pin is forced, because it is not, and the derivation stopped
    /// pretending otherwise.
    [Fact]
    public void TauLowerBracketIsAPolicyAnchor()
    {
        var networkRemoteRung = _config.Features.NetworkClassLevels["remote"];
        var expiryStepUpTrigger = _config.Floors["expiry_stepup_floor"].Trigger;

        Assert.Equal(_config.Floors.CompanionTau, networkRemoteRung, precision: 10);
        Assert.Equal(_config.Floors.CompanionTau, expiryStepUpTrigger, precision: 10);

        // The two anchors are independent policy constants that happen to agree. If a
        // future policy change moves either one, tau is no longer pinned by their
        // coincidence and the bracket argument must be restated rather than patched.
        Assert.Equal(networkRemoteRung, expiryStepUpTrigger, precision: 10);
    }

    /// O3, second clause: f_issuer &gt;= 0.5 must be unreachable for internal and
    /// public-CA issuers, so the issuer conjunction can only fire on `unknown`.
    [Fact]
    public void IssuerHalfIsUnreachableBelowUnknown()
    {
        var levels = _config.Features.IssuerTrustLevels;

        Assert.True(levels["internal"] < 0.5, "an internal CA must not reach the issuer trigger");
        Assert.True(levels["public"] < 0.5, "a public CA must not reach the issuer trigger");
        Assert.True(levels["unknown"] >= 0.5, "an unknown issuer must reach the issuer trigger");
        Assert.Single(levels, kv => kv.Value >= 0.5);
    }

    // =================================================================
    // C1-C7 -- the weight constraint system
    // =================================================================

    [Fact]
    public void C1_WeightsSumToOne()
    {
        Assert.Equal(1.0, _config.Weights.Values.Sum(), precision: 10);
    }

    [Fact]
    public void C1_ThereAreExactlyTenCoefficients()
    {
        Assert.Equal(10, _config.Weights.Count);
    }

    [Fact]
    public void C1_TokenReplayCarriesNoWeight()
    {
        Assert.False(_config.Weights.ContainsKey(FeatureNames.TokenReplay));
    }

    [Fact]
    public void C2_OnlyRevocationEscapesAllowAlone()
    {
        var above = _config.Weights.Where(kv => kv.Value > _config.Thresholds.ThetaLow).ToList();
        Assert.Single(above);
        Assert.Equal(FeatureNames.RevocationStatus, above[0].Key);
    }

    /// Confirms no single feature in this weight vector can Deny alone through the
    /// core, and closes the obvious reply to it -- "then choose better weights".
    ///
    /// The first assertion is direct: no single feature in THIS vector reaches
    /// theta_high, so none can Deny through the core alone. The rest of this test
    /// shows no weight vector could.
    ///
    /// For the core alone to deny when only feature j is maxed, S_lin = w_j must
    /// exceed theta_high. The floor table carries three Deny rules -- revocation,
    /// key-usage and full expiry -- so three separate weights would each have to
    /// exceed theta_high, summing to more than 3 x 0.65 = 1.95. Since the weights
    /// are non-negative and must sum to exactly 1, that is impossible.
    ///
    /// So a convex core can give single-feature Deny power to at most
    /// floor(1 / theta_high) features. Here that is one; the policy requires three.
    /// The override layer is forced by arithmetic, not preferred for convenience.
    [Fact]
    public void C3_NoSingleWeightCanDenyAlone()
    {
        var thetaHigh = _config.Thresholds.ThetaHigh;
        Assert.True(_config.MaxWeight < thetaHigh);

        // ... and no other convex vector could do it either.
        var denyRules = _config.Floors.DenyRuleCount;
        var capacity = (int)Math.Floor(1.0 / thetaHigh);

        Assert.True(denyRules > capacity,
            $"The floor table has {denyRules} Deny rules but a convex core could support at most " +
            $"{capacity} single-feature Deny condition(s) at theta_high = {thetaHigh}. If this ever " +
            "ceased to hold, the second stage would no longer be forced and S11 would need rewriting.");

        Assert.True(denyRules * thetaHigh > 1.0,
            $"{denyRules} weights each above {thetaHigh} would sum past {denyRules * thetaHigh:F2}, " +
            "which cannot hold in a vector summing to 1.");

        // The premise the counting rests on, asserted here so this cannot pass
        // because the weights quietly stopped being convex.
        Assert.Equal(1.0, _config.Weights.Values.Sum(), precision: 9);
        Assert.All(_config.Weights.Values, w => Assert.True(w >= 0));
    }

    [Fact]
    public void C4_TwoLesserSignalsCannotEscapeAllowButThreeCan()
    {
        var ordered = _config.WeightsByCriticality.Select(kv => kv.Value).ToList();

        Assert.True(ordered[1] + ordered[2] <= _config.Thresholds.ThetaLow + TestConfig.Tolerance);
        Assert.True(ordered[1] + ordered[2] + ordered[3] > _config.Thresholds.ThetaLow);
    }

    [Fact]
    public void C5_DenyNeedsFourMaxedFeatures()
    {
        var ordered = _config.WeightsByCriticality.Select(kv => kv.Value).ToList();

        Assert.True(ordered.Take(3).Sum() <= _config.Thresholds.ThetaHigh + TestConfig.Tolerance);
        Assert.True(ordered.Take(4).Sum() > _config.Thresholds.ThetaHigh);
    }

    [Fact]
    public void C6_PkiCarriesTheMajority()
    {
        Assert.True(_config.PkiWeightMass > 0.50);
        Assert.Equal(0.71, _config.PkiWeightMass, precision: 10);
    }

    [Fact]
    public void C7_ProxyWeightsStayFarBelowTheBandWidths()
    {
        var bandWidth = _config.Thresholds.ThetaHigh - _config.Thresholds.ThetaLow;

        Assert.True(_config.WeightOf(FeatureNames.CertAge) * 5 < bandWidth);
        Assert.True(_config.WeightOf(FeatureNames.TimeOfDay) * 5 < bandWidth);
    }

    [Theory]
    [InlineData(FeatureNames.RevocationStatus, 0.33)]
    [InlineData(FeatureNames.CertExpiry, 0.17)]
    [InlineData(FeatureNames.DeviceCompliance, 0.12)]
    [InlineData(FeatureNames.BehaviouralDeviation, 0.08)]
    [InlineData(FeatureNames.IssuerTrust, 0.07)]
    [InlineData(FeatureNames.NetworkClass, 0.07)]
    [InlineData(FeatureNames.KeyStrength, 0.06)]
    [InlineData(FeatureNames.KeyUsageCompliance, 0.06)]
    [InlineData(FeatureNames.CertAge, 0.02)]
    [InlineData(FeatureNames.TimeOfDay, 0.02)]
    public void WeightsMatchTable42(string feature, double expected)
    {
        Assert.Equal(expected, _config.WeightOf(feature), precision: 10);
    }

    [Fact]
    public void WeightsFollowTheCriticalityOrdering()
    {
        var ordered = _config.WeightsByCriticality.Select(kv => kv.Value).ToList();

        for (var i = 1; i < ordered.Count; i++)
        {
            Assert.True(
                ordered[i] <= ordered[i - 1] + TestConfig.Tolerance,
                $"weight {i} ({ordered[i]}) exceeds weight {i - 1} ({ordered[i - 1]}), breaking the S18 ordering");
        }
    }

    // =================================================================
    // O1 -- the floor table has no independent freedom
    // =================================================================

    /// O1: every floor equals theta + epsilon. The floors are not free parameters that
    /// happen to sit near the thresholds -- they are determined by them, and this test
    /// is what stops someone "tuning" one.
    [Fact]
    public void FloorValuesHaveNoFreedom()
    {
        foreach (var rule in _config.Floors.Rules)
        {
            var expected = rule.Effect == FloorEffect.Deny
                ? _config.Thresholds.ThetaHigh + _config.Thresholds.Epsilon
                : _config.Thresholds.ThetaLow + _config.Thresholds.Epsilon;

            Assert.Equal(expected, rule.Floor, precision: 10);
        }
    }

    [Fact]
    public void ThereAreExactlyNineFloorRules()
    {
        Assert.Equal(9, _config.Floors.Rules.Count);
    }

    [Fact]
    public void ThereAreThreeDenyFloorsAndSixStepUpFloors()
    {
        Assert.Equal(3, _config.Floors.DenyRuleCount);
        Assert.Equal(6, _config.Floors.StepUpRuleCount);
    }

    /// O1, second clause: a Deny floor is a definitive failure, so it fires only at
    /// f = 1.0. A Deny rule triggering below unity would deny on a graded concern,
    /// which is precisely the policy failure the three-valued decision exists to avoid.
    [Fact]
    public void DenyFloorsFireOnlyAtUnity()
    {
        foreach (var rule in _config.Floors.Rules.Where(r => r.Effect == FloorEffect.Deny))
        {
            Assert.Equal(1.0, rule.Trigger, precision: 10);
        }
    }

    [Fact]
    public void EveryFloorTriggerIsStrictlyPositive()
    {
        Assert.All(_config.Floors.Rules, r => Assert.True(r.Trigger > 0.0));
    }

    [Fact]
    public void TheSmallestFloorTriggerIsFourTenths()
    {
        Assert.Equal(0.4, _config.Floors.Rules.Min(r => r.Trigger), precision: 10);
    }

    [Theory]
    [InlineData("revocation_deny_floor", FeatureNames.RevocationStatus, 1.0, 0.66)]
    [InlineData("key_usage_deny_floor", FeatureNames.KeyUsageCompliance, 1.0, 0.66)]
    [InlineData("expiry_deny_floor", FeatureNames.CertExpiry, 1.0, 0.66)]
    [InlineData("behavioural_stepup_floor", FeatureNames.BehaviouralDeviation, 0.95, 0.31)]
    [InlineData("device_stepup_floor", FeatureNames.DeviceCompliance, 0.7, 0.31)]
    [InlineData("expiry_stepup_floor", FeatureNames.CertExpiry, 0.4, 0.31)]
    [InlineData("network_stepup_floor", FeatureNames.NetworkClass, 0.6, 0.31)]
    [InlineData("key_strength_stepup_floor", FeatureNames.KeyStrength, 0.5, 0.31)]
    [InlineData("issuer_conjunction_stepup_floor", FeatureNames.IssuerTrust, 0.5, 0.31)]
    public void TheFloorTableMatchesSection94(string name, string feature, double trigger, double floor)
    {
        var rule = _config.Floors[name];

        Assert.Equal(feature, rule.Feature);
        Assert.Equal(trigger, rule.Trigger, precision: 10);
        Assert.Equal(floor, rule.Floor, precision: 10);
    }

    /// O2, second clause: expiry carries two rules and they are exercised separately.
    /// A certificate 24 hours from expiry is stepped up; an expired certificate is
    /// denied. Both are single-feature thresholds, so S9.2 is untouched, and because
    /// Phi is a max a request tripping both simply takes the larger.
    [Fact]
    public void ExpiryHasTwoRules()
    {
        var rules = _config.FloorsReading(FeatureNames.CertExpiry);

        Assert.Equal(2, rules.Count);
        Assert.Single(rules, r => r.Effect == FloorEffect.StepUp);
        Assert.Single(rules, r => r.Effect == FloorEffect.Deny);

        var scorer = TestConfig.Scorer();

        var nearExpiry = scorer.Score(TestConfig.Only(FeatureNames.CertExpiry, 0.4));
        Assert.Equal(Decision.StepUp, nearExpiry.Decision);

        var expired = scorer.Score(TestConfig.Only(FeatureNames.CertExpiry, 1.0));
        Assert.Equal(Decision.Deny, expired.Decision);

        // Both predicates fire on an expired certificate; the larger floor wins.
        Assert.Equal(2, expired.FiredFloors.Count);
        Assert.Equal(0.66, expired.FloorValue, precision: 10);
    }

    [Fact]
    public void ExactlyOneFloorRuleIsATwoClausePredicate()
    {
        var companion = _config.Floors.Rules.Where(r => r.RequiresCompanion).ToList();

        Assert.Single(companion);
        Assert.Equal(FeatureNames.IssuerTrust, companion[0].Feature);
    }

    // =================================================================
    // S10 / S19 -- thresholds and the offset
    // =================================================================

    [Fact]
    public void ThresholdsAreThePrintedValues()
    {
        Assert.Equal(0.30, _config.Thresholds.ThetaLow, precision: 10);
        Assert.Equal(0.65, _config.Thresholds.ThetaHigh, precision: 10);
        Assert.Equal(0.01, _config.Thresholds.Epsilon, precision: 10);
    }

    [Fact]
    public void EpsilonSitsInsideTheBoundCollectedFromR1ToR4()
    {
        Assert.True(_config.Thresholds.Epsilon > 0.0);
        Assert.True(_config.Thresholds.Epsilon <= _config.Thresholds.EpsilonUpperBound);
        Assert.Equal(0.35, _config.Thresholds.EpsilonUpperBound, precision: 10);
    }

    [Fact]
    public void P13_ThetaHighIsTheMaxHeadroomMidpoint()
    {
        Assert.Equal((1.0 + _config.Thresholds.ThetaLow) / 2.0, _config.Thresholds.ThetaHigh, precision: 10);
    }

    [Fact]
    public void TheOffsetArmsAreSymmetric()
    {
        Assert.Equal(
            _config.Thresholds.ThetaHigh - _config.Thresholds.ThetaLow,
            1.0 - _config.Thresholds.ThetaHigh,
            precision: 10);
    }

    [Fact]
    public void ThetaLowIsSandwichedByC2AndC4()
    {
        var ordered = _config.WeightsByCriticality.Select(kv => kv.Value).ToList();

        Assert.True(_config.Thresholds.ThetaLow >= ordered[1] + ordered[2] - TestConfig.Tolerance);
        Assert.True(_config.Thresholds.ThetaLow < ordered[0]);
    }

    // =================================================================
    // S4 -- constants that the maps depend on
    // =================================================================

    /// q_ref is solved, not chosen. If someone edits reference_hours away from 40,
    /// f(24 h) no longer lands on the expiry step-up trigger and the derivation's
    /// corner check fails.
    [Fact]
    public void QReferenceIsSolvedFromThePolicyAnchor()
    {
        var maps = TestConfig.Maps();

        Assert.Equal(40.0, _config.Features.ExpiryReferenceHours, precision: 10);
        Assert.Equal(_config.Floors["expiry_stepup_floor"].Trigger, maps.CertExpiry(24), precision: 10);
    }

    [Fact]
    public void KeyStrengthAnchorsAreTheNistValues()
    {
        Assert.Equal(112.0, _config.Features.KeyStrength.SigmaMin, precision: 10);
        Assert.Equal(80.0, _config.Features.KeyStrength.SigmaFail, precision: 10);
        Assert.Equal(32.0, _config.Features.KeyStrength.Span, precision: 10);
    }

    [Fact]
    public void TheNetworkLadderStraddlesItsTrigger()
    {
        var trigger = _config.Floors["network_stepup_floor"].Trigger;

        Assert.True(_config.Features.NetworkClassLevels["remote"] < trigger);
        Assert.True(_config.Features.NetworkClassLevels["public"] > trigger);
    }

    // =================================================================
    // O8 -- the near-expiry sampling range (D15, closed in D20)
    // =================================================================

    /// O8, structural half: the configured upper bound must lie strictly below the
    /// expiry Deny trigger, and the lower bound must reach the Step-up trigger. This
    /// makes the family's expected verdict a property of the configuration rather than
    /// an accident of the generator being half-open.
    [Fact]
    public void NearExpiryRangeCannotReachTheDenyFloor()
    {
        var range = _config.Scenario("S3").Fixed[FeatureNames.CertExpiry];
        var denyTrigger = _config.Floors["expiry_deny_floor"].Trigger;
        var stepUpTrigger = _config.Floors["expiry_stepup_floor"].Trigger;

        Assert.True(
            range.Max < denyTrigger,
            $"S3 samples cert_expiry up to {range.Max}, which reaches the Deny trigger {denyTrigger}.");

        Assert.True(
            range.Min >= stepUpTrigger,
            $"S3 samples cert_expiry from {range.Min}, which does not reach the Step-up trigger {stepUpTrigger}.");

        Assert.Equal(0.40, range.Min, precision: 10);
        Assert.Equal(0.99, range.Max, precision: 10);
    }

    /// Generalised O8: no Step-up family may sample any feature into a Deny trigger.
    /// The concrete S3 case is the one the derivation caught; this is the property
    /// that would have caught it automatically.
    [Fact]
    public void NoStepUpFamilyCanSampleIntoADenyFloor()
    {
        var denyRules = _config.Floors.Rules.Where(r => r.Effect == FloorEffect.Deny).ToList();

        foreach (var scenario in _config.Scenarios.Where(s => s.Expected == Decision.StepUp))
        {
            foreach (var rule in denyRules)
            {
                if (scenario.Fixed.TryGetValue(rule.Feature, out var range))
                {
                    Assert.True(
                        range.Max < rule.Trigger,
                        $"{scenario.Name} can draw {rule.Feature} = {range.Max}, tripping {rule.Name}.");
                }
            }
        }
    }

    // =================================================================
    // S22 -- the scenario set
    // =================================================================

    [Fact]
    public void ThereAreExactlySevenScenarioFamilies()
    {
        Assert.Equal(7, _config.Scenarios.Count);
    }

    [Fact]
    public void TheScenarioMixIsOneAllowOneDenyFiveStepUp()
    {
        Assert.Single(_config.Scenarios, s => s.Expected == Decision.Allow);
        Assert.Single(_config.Scenarios, s => s.Expected == Decision.Deny);
        Assert.Equal(5, _config.Scenarios.Count(s => s.Expected == Decision.StepUp));
    }

    [Theory]
    [InlineData("S1", "valid_baseline")]
    [InlineData("S2", "revoked")]
    [InlineData("S3", "near_expiry")]
    [InlineData("S4", "non_compliant_device")]
    [InlineData("S5", "anomalous_network")]
    [InlineData("S6", "token_replay")]
    [InlineData("S7", "weak_key")]
    public void TheScenarioSetMatchesSection221(string id, string name)
    {
        Assert.Equal(name, _config.Scenario(id).Name);
    }

    [Fact]
    public void TheNominalBandCannotTripAnyFloor()
    {
        Assert.True(_config.Evaluation.NominalMax < _config.Floors.Rules.Min(r => r.Trigger));
    }

    /// O7: the design condition on nominal traffic,
    /// theta_low (1 - max w_j) = 0.30 x 0.67 = 0.201.
    [Fact]
    public void O7_NominalDesignBoundIsRederived()
    {
        var derived = _config.Thresholds.ThetaLow * (1.0 - _config.MaxWeight);

        Assert.Equal(0.201, derived, precision: 10);
        Assert.Equal(_config.Evaluation.NominalDesignBound, derived, precision: 10);
    }

    // =================================================================
    // S21 -- the evaluation protocol
    // =================================================================

    [Fact]
    public void TheEvaluationProtocolIsThePrintedOne()
    {
        Assert.Equal(17, _config.Evaluation.Seed);
        Assert.Equal(80, _config.Evaluation.SamplesPerRepeat);
        Assert.Equal(50, _config.Evaluation.Repeats);
        Assert.Equal(1000, _config.Evaluation.BootstrapResamples);
        Assert.Equal(4000, _config.Evaluation.DecisionsPerFamily);
        Assert.Equal(28000, _config.Evaluation.DecisionsPerFamily * _config.Scenarios.Count);
    }

    [Fact]
    public void TheReplayStudyIsTwoHundredTrialsAcrossThreeVectors()
    {
        Assert.Equal(200, _config.Evaluation.ReplayStudy.TrialsPerVector);
        Assert.Equal(3, _config.Evaluation.ReplayStudy.Vectors.Count);
        Assert.Equal(600, _config.Evaluation.ReplayStudy.TotalTrials);
    }

    [Theory]
    [InlineData("clean_session")]
    [InlineData("starved_floors")]
    [InlineData("unconstrained")]
    public void TheThreeReplayVectorsAreNamed(string vector)
    {
        Assert.Contains(vector, _config.Evaluation.ReplayStudy.Vectors);
    }

    // =================================================================
    // S26.1 -- the supplementary families stay supplementary
    // =================================================================

    [Fact]
    public void SupplementaryScenariosAreDisabledByDefault()
    {
        Assert.False(_config.SupplementaryScenarios.Enabled);
    }

    [Fact]
    public void TheTwoSupplementaryCandidatesAreDeclared()
    {
        Assert.Equal(2, _config.SupplementaryScenarios.Scenarios.Count);
        Assert.Contains(_config.SupplementaryScenarios.Scenarios, s => s.Name == "aggregate_stepup");
        Assert.Contains(_config.SupplementaryScenarios.Scenarios, s => s.Name == "expired_cert");
    }

    // =================================================================
    // The loader must reject configurations that break a proved relationship
    // =================================================================

    [Fact]
    public void TheLoaderRejectsWeightsThatDoNotSumToOne()
    {
        var broken = File.ReadAllText(RiskConfigLoader.DiscoverPath()!)
            .Replace("revocation_status: 0.33", "revocation_status: 0.43", StringComparison.Ordinal);

        var ex = Assert.Throws<RiskConfigException>(() => RiskConfigLoader.LoadFromYaml(broken, "test"));
        Assert.Contains("sum", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheLoaderRejectsAFloorMovedOffThetaPlusEpsilon()
    {
        var broken = File.ReadAllText(RiskConfigLoader.DiscoverPath()!)
            .Replace(
                "      trigger: 0.7\n      floor: 0.31",
                "      trigger: 0.7\n      floor: 0.35",
                StringComparison.Ordinal)
            .Replace(
                "      trigger: 0.7\r\n      floor: 0.31",
                "      trigger: 0.7\r\n      floor: 0.35",
                StringComparison.Ordinal);

        var ex = Assert.Throws<RiskConfigException>(() => RiskConfigLoader.LoadFromYaml(broken, "test"));
        Assert.Contains("no independent freedom", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheLoaderRejectsAWidenedNearExpiryRange()
    {
        var broken = File.ReadAllText(RiskConfigLoader.DiscoverPath()!)
            .Replace("cert_expiry: [0.40, 0.99]", "cert_expiry: [0.40, 1.00]", StringComparison.Ordinal);

        var ex = Assert.Throws<RiskConfigException>(() => RiskConfigLoader.LoadFromYaml(broken, "test"));
        Assert.Contains("O8", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheLoaderRejectsATauAboveItsUpperBracket()
    {
        var broken = File.ReadAllText(RiskConfigLoader.DiscoverPath()!)
            .Replace("companion_tau: 0.40", "companion_tau: 0.55", StringComparison.Ordinal);

        var ex = Assert.Throws<RiskConfigException>(() => RiskConfigLoader.LoadFromYaml(broken, "test"));
        Assert.Contains("tau", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void TheLoaderRejectsAWeightForTokenReplay()
    {
        var broken = File.ReadAllText(RiskConfigLoader.DiscoverPath()!)
            .Replace("  time_of_day: 0.02", "  time_of_day: 0.02\n  token_replay: 0.0", StringComparison.Ordinal);

        var ex = Assert.Throws<RiskConfigException>(() => RiskConfigLoader.LoadFromYaml(broken, "test"));
        Assert.Contains("token_replay", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // =================================================================
    // The derivation verifier itself
    // =================================================================

    [Fact]
    public void EveryDerivationInvariantHolds()
    {
        var report = new DerivationVerifier(_config).Verify();

        Assert.True(
            report.AllPassed,
            "Derivation invariants failed:" + Environment.NewLine + report.Render(failuresOnly: true));
    }

    [Fact]
    public void TheInvariantsAreGroupedIntoNineCategories()
    {
        var report = new DerivationVerifier(_config).Verify();
        Assert.Equal(9, report.Groups.Count);
    }

    /// A floor on the invariant count. The suite must not shrink silently: if a group
    /// is deleted or a loop stops iterating, this fails.
    [Fact]
    public void TheVerifierAssertsAtLeastTwoHundredAndThirtySixInvariants()
    {
        var report = new DerivationVerifier(_config).Verify();
        Assert.True(
            report.Total >= 236,
            $"the verifier asserts only {report.Total} invariants; at least 236 are expected");
    }

    [Fact]
    public void TheConfigurationIsLoadedFromDiskNotFromTheEmbeddedCopy()
    {
        Assert.DoesNotContain("embedded:", _config.Source, StringComparison.Ordinal);
        Assert.EndsWith("risk_config.yaml", _config.Source, StringComparison.OrdinalIgnoreCase);
    }
}
