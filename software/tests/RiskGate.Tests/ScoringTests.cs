using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Core.Scoring;
using RiskGate.Core.Util;
using Xunit;

namespace RiskGate.Tests;

/// The two-stage scorer: the linear core, the replay fold, the override floors,
/// the composite score and the banding rule.
public sealed class ScoringTests
{
    private readonly RiskScorer _scorer = TestConfig.Scorer();
    private readonly RiskConfig _config = TestConfig.Config;

    // =================================================================
    // The worked examples of S17, every digit shown
    // =================================================================

    [Fact]
    public void Example1_ACleanRequestIsAllowed()
    {
        var result = _scorer.Score(AccessRequest.Baseline());

        Assert.Equal(0.0013, result.LinearScore, precision: 4);
        Assert.Empty(result.FiredFloors);
        Assert.Equal(0.0, result.FloorValue, precision: 10);
        Assert.Equal(Decision.Allow, result.Decision);
    }

    [Fact]
    public void Example2_AWeakKeyIsSteppedUpOnlyBecauseOfItsFloor()
    {
        var baseline = AccessRequest.Baseline();
        var request = baseline with
        {
            Certificate = baseline.Certificate with { EffectiveSecurityBits = 80 },
        };

        var result = _scorer.Score(request);

        Assert.Equal(0.0613, result.LinearScore, precision: 4);
        Assert.Equal(0.31, result.FloorValue, precision: 10);
        Assert.Equal(0.31, result.CompositeScore, precision: 10);
        Assert.Equal(Decision.StepUp, result.Decision);

        // Direct evidence the floor is necessary: without it this would be waved through.
        Assert.Equal(Decision.Allow, result.CoreOnlyDecision);
    }

    [Fact]
    public void Example3_ARevokedCertificateIsDeniedWhereTheCoreWouldOnlyChallenge()
    {
        var baseline = AccessRequest.Baseline();
        var request = baseline with
        {
            Certificate = baseline.Certificate with { Revocation = RevocationState.Revoked },
        };

        var result = _scorer.Score(request);

        Assert.Equal(0.3313, result.LinearScore, precision: 4);
        Assert.Equal(0.66, result.CompositeScore, precision: 10);
        Assert.Equal(Decision.Deny, result.Decision);

        // The most important counterfactual in the derivation.
        Assert.Equal(Decision.StepUp, result.CoreOnlyDecision);
    }

    [Fact]
    public void Example3b_AnExpiredCertificateIsDeniedWhereTheCoreWouldAllow()
    {
        var baseline = AccessRequest.Baseline();
        var request = baseline with
        {
            Certificate = baseline.Certificate with { HoursUntilExpiry = 0 },
        };

        var result = _scorer.Score(request);

        Assert.Equal(0.1713, result.LinearScore, precision: 4);
        Assert.Equal(0.66, result.CompositeScore, precision: 10);
        Assert.Equal(Decision.Deny, result.Decision);
        Assert.Equal(Decision.Allow, result.CoreOnlyDecision);

        // Both expiry predicates fire; Phi is a max, so the larger wins.
        Assert.Equal(2, result.FiredFloors.Count);
    }

    [Fact]
    public void Example4_TheAccumulationRegionIsDecidedByTheWeightsAlone()
    {
        var result = _scorer.Score(Example4Vector());

        Assert.Equal(0.30675, result.LinearScore, precision: 5);
        Assert.Empty(result.FiredFloors);
        Assert.Equal(Decision.StepUp, result.Decision);
    }

    [Fact]
    public void Example5_NominalNoiseFallsBackIntoAllow()
    {
        var vector = Example4Vector().With(new Dictionary<string, double>
        {
            [FeatureNames.BehaviouralDeviation] = 0.300,
            [FeatureNames.DeviceCompliance] = 0.300,
        });

        var result = _scorer.Score(vector);

        Assert.Equal(0.23275, result.LinearScore, precision: 5);
        Assert.Empty(result.FiredFloors);
        Assert.Equal(Decision.Allow, result.Decision);
    }

    /// Examples 4 and 5 bracket the Allow/Step-up boundary from both sides. That pair
    /// is the whole point of a graded core: the floors decide nothing here.
    [Fact]
    public void Examples4And5BracketTheBoundaryWithoutAnyFloorFiring()
    {
        var above = _scorer.Score(Example4Vector());
        var below = _scorer.Score(Example4Vector().With(new Dictionary<string, double>
        {
            [FeatureNames.BehaviouralDeviation] = 0.300,
            [FeatureNames.DeviceCompliance] = 0.300,
        }));

        Assert.Empty(above.FiredFloors);
        Assert.Empty(below.FiredFloors);
        Assert.True(above.CompositeScore > _config.Thresholds.ThetaLow);
        Assert.True(below.CompositeScore <= _config.Thresholds.ThetaLow);
    }

    private static FeatureVector Example4Vector() => FeatureVector.Create(
        new Dictionary<string, double>(StringComparer.Ordinal)
        {
            [FeatureNames.CertExpiry] = 0.375,
            [FeatureNames.DeviceCompliance] = 0.650,
            [FeatureNames.BehaviouralDeviation] = 0.700,
            [FeatureNames.NetworkClass] = 0.400,
            [FeatureNames.IssuerTrust] = 0.300,
            [FeatureNames.KeyUsageCompliance] = 0.500,
            [FeatureNames.KeyStrength] = 0.000,
            [FeatureNames.CertAge] = 1.000,
            [FeatureNames.TimeOfDay] = 0.500,
            [FeatureNames.RevocationStatus] = 0.000,
            [FeatureNames.TokenReplay] = 0.0,
        });

    // =================================================================
    // S22.2 -- all seven scenarios, longhand
    // =================================================================

    [Theory]
    [InlineData(FeatureNames.RevocationStatus, 1.0, 0.330, 0.66, Decision.Deny)]
    [InlineData(FeatureNames.CertExpiry, 0.85, 0.1445, 0.31, Decision.StepUp)]
    [InlineData(FeatureNames.DeviceCompliance, 1.0, 0.120, 0.31, Decision.StepUp)]
    [InlineData(FeatureNames.NetworkClass, 0.70, 0.049, 0.31, Decision.StepUp)]
    [InlineData(FeatureNames.TokenReplay, 1.0, 0.080, 0.31, Decision.StepUp)]
    [InlineData(FeatureNames.KeyStrength, 1.0, 0.060, 0.31, Decision.StepUp)]
    public void AllSevenScenariosComputedLonghand(
        string feature, double value, double expectedCore, double expectedFloor, Decision expected)
    {
        var result = _scorer.Score(TestConfig.Only(feature, value));

        Assert.Equal(expectedCore, result.LinearScore, precision: 5);
        Assert.Equal(expectedFloor, result.FloorValue, precision: 10);
        Assert.Equal(expected, result.Decision);
    }

    [Fact]
    public void S1TheNominalPathIsDecidedByTheCoreAlone()
    {
        var result = _scorer.Score(FeatureVector.Zero());

        Assert.Equal(0.0, result.LinearScore, precision: 12);
        Assert.Empty(result.FiredFloors);
        Assert.Equal(Decision.Allow, result.Decision);
    }

    /// In six of the seven families the floor is decisive: the core alone would have
    /// said Allow (S3-S7) or merely Step-up (S2) -- direct evidence that no single
    /// feature can reach Deny through the linear core alone.
    [Fact]
    public void InSixOfSevenFamiliesTheFloorIsDecisive()
    {
        var decisive = 0;

        foreach (var scenario in _config.Scenarios)
        {
            var vector = FeatureVector.Zero();
            foreach (var (feature, range) in scenario.Fixed)
            {
                vector = vector.With(feature, range.Max);
            }

            var result = _scorer.Score(vector);
            if (result.Decision != result.CoreOnlyDecision)
            {
                decisive++;
            }
        }

        Assert.Equal(6, decisive);
    }

    // =================================================================
    // S8 -- the replay fold
    // =================================================================

    [Theory]
    [InlineData(0.0, 0.0, 0.0)]
    [InlineData(0.7, 0.0, 0.7)]
    [InlineData(0.0, 1.0, 1.0)]
    [InlineData(0.7, 1.0, 1.0)]
    [InlineData(1.0, 1.0, 1.0)]
    public void TheFoldTakesTheMaximum(double raw, double replay, double expected)
    {
        Assert.Equal(expected, FeatureMaps.FoldReplay(raw, replay), precision: 12);
    }

    [Fact]
    public void AConfirmedReplaySaturatesTheBehaviouralChannel()
    {
        var result = _scorer.Score(TestConfig.Only(FeatureNames.TokenReplay, 1.0));

        Assert.Equal(1.0, result.Features[FeatureNames.BehaviouralDeviation], precision: 12);
        Assert.Contains(result.FiredFloors, f => f.Feature == FeatureNames.BehaviouralDeviation);
    }

    [Fact]
    public void TheFoldIsInertWhenReplayIsAbsent()
    {
        var vector = TestConfig.Only(FeatureNames.BehaviouralDeviation, 0.42);
        var result = _scorer.Score(vector);

        Assert.Equal(0.42, result.Features[FeatureNames.BehaviouralDeviation], precision: 12);
    }

    [Fact]
    public void AReplayScoresTheWorseOfDriftAndReplayNeverAnInflatedBlend()
    {
        var driftOnly = _scorer.Score(TestConfig.Only(FeatureNames.BehaviouralDeviation, 0.6));
        var both = _scorer.Score(TestConfig.Clean(
            (FeatureNames.BehaviouralDeviation, 0.6),
            (FeatureNames.TokenReplay, 1.0)));

        // The bounded sum would give 1.6 and the probabilistic sum 1.0 - 0.4 x 0.4 = 0.84
        // before clipping; max gives exactly 1.0, which is the most cautious admissible OR.
        Assert.Equal(1.0, both.Features[FeatureNames.BehaviouralDeviation], precision: 12);
        Assert.True(both.CompositeScore >= driftOnly.CompositeScore);
    }

    /// A replay can never land in Allow, for any values of the other ten features.
    [Fact]
    public void P17_AReplayCanNeverLandInAllow()
    {
        var rng = new DeterministicRandom(17, 0xF17);

        for (var trial = 0; trial < 5000; trial++)
        {
            var values = FeatureNames.All.ToDictionary(f => f, _ => rng.NextDouble(), StringComparer.Ordinal);
            values[FeatureNames.TokenReplay] = 1.0;

            var result = _scorer.Score(FeatureVector.Create(values));
            Assert.NotEqual(Decision.Allow, result.Decision);
            Assert.True(result.CompositeScore >= _config.Thresholds.StepUpFloorValue - TestConfig.Tolerance);
        }
    }

    // =================================================================
    // S9 -- the floor operator
    // =================================================================

    [Fact]
    public void PhiIsZeroWhenNoPredicateFires()
    {
        Assert.Equal(0.0, _scorer.FloorOperator(FeatureVector.Zero()), precision: 12);
    }

    [Fact]
    public void PhiIsTheMaximumNotTheSumOfFiredFloors()
    {
        var result = _scorer.Score(FeatureVector.One());

        Assert.True(result.FiredFloors.Count > 1);
        Assert.Equal(0.66, result.FloorValue, precision: 10);
    }

    [Theory]
    [InlineData(FeatureNames.CertExpiry, 0.39, false)]
    [InlineData(FeatureNames.CertExpiry, 0.40, true)]
    [InlineData(FeatureNames.DeviceCompliance, 0.69, false)]
    [InlineData(FeatureNames.DeviceCompliance, 0.70, true)]
    [InlineData(FeatureNames.NetworkClass, 0.59, false)]
    [InlineData(FeatureNames.NetworkClass, 0.60, true)]
    [InlineData(FeatureNames.KeyStrength, 0.49, false)]
    [InlineData(FeatureNames.KeyStrength, 0.50, true)]
    [InlineData(FeatureNames.BehaviouralDeviation, 0.94, false)]
    [InlineData(FeatureNames.BehaviouralDeviation, 0.95, true)]
    public void FloorPredicatesFireAtTheirTriggerAndNotBelow(string feature, double value, bool shouldFire)
    {
        var result = _scorer.Score(TestConfig.Only(feature, value));
        Assert.Equal(shouldFire, result.FiredFloors.Count > 0);
    }

    /// The issuer conjunction needs both clauses. An unknown issuer on an otherwise
    /// clean request does not escalate; an unknown issuer alongside any other signal
    /// at or above tau does.
    [Fact]
    public void TheIssuerConjunctionNeedsACompanionSignal()
    {
        var issuerAlone = _scorer.Score(TestConfig.Only(FeatureNames.IssuerTrust, 1.0));
        Assert.Empty(issuerAlone.FiredFloors);
        Assert.Equal(Decision.Allow, issuerAlone.Decision);

        var withCompanion = _scorer.Score(TestConfig.Clean(
            (FeatureNames.IssuerTrust, 1.0),
            (FeatureNames.CertAge, _config.Floors.CompanionTau)));

        Assert.Contains(withCompanion.FiredFloors, f => f.Name == "issuer_conjunction_stepup_floor");
        Assert.Equal(Decision.StepUp, withCompanion.Decision);
    }

    [Fact]
    public void TheIssuerConjunctionDoesNotCountTheIssuerItselfAsItsOwnCompanion()
    {
        var result = _scorer.Score(TestConfig.Only(FeatureNames.IssuerTrust, 1.0));
        Assert.DoesNotContain(result.FiredFloors, f => f.Name == "issuer_conjunction_stepup_floor");
    }

    [Fact]
    public void TheIssuerConjunctionCompanionThresholdIsTau()
    {
        var justBelow = _scorer.Score(TestConfig.Clean(
            (FeatureNames.IssuerTrust, 1.0),
            (FeatureNames.CertAge, _config.Floors.CompanionTau - 0.01)));

        var atTau = _scorer.Score(TestConfig.Clean(
            (FeatureNames.IssuerTrust, 1.0),
            (FeatureNames.CertAge, _config.Floors.CompanionTau)));

        Assert.DoesNotContain(justBelow.FiredFloors, f => f.Name == "issuer_conjunction_stepup_floor");
        Assert.Contains(atTau.FiredFloors, f => f.Name == "issuer_conjunction_stepup_floor");
    }

    // =================================================================
    // The floors are safe
    // =================================================================

    [Fact]
    public void Theorem2i_TheCompositeStaysInTheUnitInterval()
    {
        var rng = new DeterministicRandom(17, 0x72A);

        for (var trial = 0; trial < 3000; trial++)
        {
            var v = RandomVector(rng);
            Assert.InRange(_scorer.Score(v).CompositeScore, 0.0, 1.0);
        }
    }

    [Fact]
    public void Theorem2ii_TheCompositeIsMonotone()
    {
        var rng = new DeterministicRandom(17, 0x72B);

        for (var trial = 0; trial < 2000; trial++)
        {
            var low = RandomVector(rng);
            var bumps = FeatureNames.All.ToDictionary(
                f => f, f => Math.Min(1.0, low[f] + (rng.NextDouble() * (1.0 - low[f]))), StringComparer.Ordinal);
            var high = low.With(bumps);

            Assert.True(
                _scorer.Score(low).CompositeScore <= _scorer.Score(high).CompositeScore + TestConfig.Tolerance,
                "adding evidence of risk lowered the assessed risk");
        }
    }

    [Fact]
    public void Theorem2iii_TheCompositeNeverFallsBelowTheCore()
    {
        var rng = new DeterministicRandom(17, 0x72C);

        for (var trial = 0; trial < 3000; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            Assert.True(result.CompositeScore >= result.LinearScore - TestConfig.Tolerance);
        }
    }

    [Fact]
    public void Theorem2iv_OnNominalTrafficTheScoreIsExactlyTheAuditableWeightedSum()
    {
        var rng = new DeterministicRandom(17, 0x72D);
        var quiet = 0;

        for (var trial = 0; trial < 3000; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            if (result.FiredFloors.Count != 0)
            {
                continue;
            }

            quiet++;
            Assert.Equal(result.LinearScore, result.CompositeScore, precision: 12);
        }

        Assert.True(quiet > 0, "no quiet request was drawn, so the transparency guarantee went untested");
    }

    // =================================================================
    // S10 -- banding
    // =================================================================

    [Theory]
    [InlineData(0.0, Decision.Allow)]
    [InlineData(0.2999, Decision.Allow)]
    [InlineData(0.30, Decision.Allow)]
    [InlineData(0.3001, Decision.StepUp)]
    [InlineData(0.31, Decision.StepUp)]
    [InlineData(0.50, Decision.StepUp)]
    [InlineData(0.65, Decision.StepUp)]
    [InlineData(0.6501, Decision.Deny)]
    [InlineData(0.66, Decision.Deny)]
    [InlineData(1.0, Decision.Deny)]
    public void TheBandsAreClosedBelowAndOpenAbove(double score, Decision expected)
    {
        Assert.Equal(expected, RiskScorer.Band(score, TestConfig.Config.Thresholds));
    }

    // =================================================================
    // The audit surface of a score
    // =================================================================

    [Fact]
    public void TheContributionsReconstructTheLinearCore()
    {
        var rng = new DeterministicRandom(17, 0xC0);

        for (var trial = 0; trial < 1000; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            Assert.Equal(result.LinearScore, result.Contributions.Values.Sum(), precision: 12);
        }
    }

    [Fact]
    public void TheContributionsCoverExactlyTheTenWeightedFeatures()
    {
        var result = _scorer.Score(FeatureVector.One());

        Assert.Equal(10, result.Contributions.Count);
        Assert.All(FeatureNames.Weighted, f => Assert.True(result.Contributions.ContainsKey(f)));
        Assert.False(result.Contributions.ContainsKey(FeatureNames.TokenReplay));
    }

    [Fact]
    public void AScoreCanExplainItself()
    {
        var explanation = _scorer.Score(AccessRequest.Baseline()).Explain();

        Assert.Contains("Decision:", explanation, StringComparison.Ordinal);
        Assert.Contains("Stage 1", explanation, StringComparison.Ordinal);
        Assert.Contains("Stage 2", explanation, StringComparison.Ordinal);
        Assert.Contains(FeatureNames.RevocationStatus, explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void TheDecisiveFloorIsTheLargestOneThatFired()
    {
        var result = _scorer.Score(TestConfig.Only(FeatureNames.CertExpiry, 1.0));

        Assert.Equal("expiry_deny_floor", result.DecisiveFloorName);
        Assert.True(result.FloorWasDecisive);
    }

    [Fact]
    public void ANominalRequestHasNoDecisiveFloor()
    {
        var result = _scorer.Score(AccessRequest.Baseline());

        Assert.Null(result.DecisiveFloorName);
        Assert.False(result.FloorWasDecisive);
    }

    private static FeatureVector RandomVector(DeterministicRandom rng)
        => FeatureVector.Create(
            FeatureNames.All.ToDictionary(f => f, _ => rng.NextDouble(), StringComparer.Ordinal));
}
