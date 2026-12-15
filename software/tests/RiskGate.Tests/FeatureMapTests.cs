using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using Xunit;

namespace RiskGate.Tests;

/// The eleven normalisation maps.
/// Every map must satisfy three things: it lands in [0, 1], it is oriented so that
/// bigger means riskier, and it hits the exact corner values computed by hand. The
/// corners are what the rest of the model is built on -- q_ref is solved from one,
/// the ordinal ladders are spaced against the floor triggers, and the attainable
/// maximum of the time map is a design constraint the configuration records.
public sealed class FeatureMapTests
{
    private readonly FeatureMaps _maps = TestConfig.Maps();
    private readonly RiskConfig _config = TestConfig.Config;

    // =================================================================
    // S4.1 -- the saturating ramp: time to expiry
    // =================================================================

    [Theory]
    [InlineData(0.0, 1.00)]     // expired: maximal risk
    [InlineData(4.0, 0.90)]
    [InlineData(10.0, 0.75)]
    [InlineData(20.0, 0.50)]
    [InlineData(24.0, 0.40)]    // the step-up trigger, by construction
    [InlineData(30.0, 0.25)]
    [InlineData(40.0, 0.00)]    // saturates
    [InlineData(100.0, 0.00)]
    [InlineData(672.0, 0.00)]   // a 28-day certificate reads clean
    public void CertExpiryIsAClippedLinearRamp(double hoursRemaining, double expected)
    {
        Assert.Equal(expected, _maps.CertExpiry(hoursRemaining), precision: 10);
    }

    [Fact]
    public void CertExpiryTreatsNegativeRemainingTimeAsExpired()
    {
        Assert.Equal(1.0, _maps.CertExpiry(-50), precision: 10);
    }

    [Fact]
    public void CertExpiryIsNonIncreasingInRemainingTime()
    {
        var previous = _maps.CertExpiry(0);

        for (var q = 0.5; q <= 80; q += 0.5)
        {
            var current = _maps.CertExpiry(q);
            Assert.True(current <= previous + TestConfig.Tolerance, $"f_expiry rose between {q - 0.5} and {q}");
            previous = current;
        }
    }

    // =================================================================
    // S4.2 -- the ratio to the certificate's own window
    // =================================================================

    [Theory]
    [InlineData(0.0, 720.0, 0.0)]
    [InlineData(48.0, 720.0, 2.0 / 30.0)]   // two days into a thirty-day lifetime
    [InlineData(360.0, 720.0, 0.5)]
    [InlineData(432.0, 720.0, 0.6)]         // 60% through, which S4.2 calls out
    [InlineData(720.0, 720.0, 1.0)]
    [InlineData(1440.0, 720.0, 1.0)]        // past end of life, clipped
    public void CertAgeIsARatioToTheOwnLifetime(double age, double lifetime, double expected)
    {
        Assert.Equal(expected, _maps.CertAge(age, lifetime), precision: 10);
    }

    /// The point of the ratio: a 90-day web certificate and a 24-hour workload
    /// certificate are judged against their own designs, not against each other.
    [Fact]
    public void CertAgeIsScaleFree()
    {
        Assert.Equal(_maps.CertAge(12, 24), _maps.CertAge(1080, 2160), precision: 10);
    }

    [Fact]
    public void CertAgeRejectsANonPositiveLifetime()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _maps.CertAge(10, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => _maps.CertAge(10, -5));
    }

    // =================================================================
    // S4.3 -- the security-level deficit
    // =================================================================

    [Theory]
    [InlineData(80.0, 1.00)]    // RSA-1024: broken
    [InlineData(88.0, 0.75)]
    [InlineData(96.0, 0.50)]
    [InlineData(104.0, 0.25)]
    [InlineData(112.0, 0.00)]   // RSA-2048: minimum acceptable
    [InlineData(128.0, 0.00)]   // RSA-3072 / P-256: a strong key is not a credit
    [InlineData(256.0, 0.00)]
    [InlineData(40.0, 1.00)]    // worse than broken is still capped at 1
    public void KeyStrengthIsANormalisedDeficit(double bits, double expected)
    {
        Assert.Equal(expected, _maps.KeyStrength(bits), precision: 10);
    }

    [Theory]
    [InlineData("RSA-1024", 80)]
    [InlineData("RSA-2048", 112)]
    [InlineData("RSA-3072", 128)]
    [InlineData("ECDSA-P256", 128)]
    public void EffectiveBitsComeFromTheConfiguredTable(string algorithm, double expected)
    {
        Assert.Equal(expected, _maps.EffectiveBitsFor(algorithm), precision: 10);
    }

    [Fact]
    public void AnUnknownAlgorithmIsRejectedRatherThanGuessed()
    {
        Assert.Throws<ArgumentException>(() => _maps.EffectiveBitsFor("Kyber-768"));
    }

    // =================================================================
    // S4.4 -- the ordinal ladders
    // =================================================================

    [Theory]
    [InlineData(IssuerTrustLevel.Internal, 0.00)]
    [InlineData(IssuerTrustLevel.Public, 0.30)]
    [InlineData(IssuerTrustLevel.Unknown, 1.00)]
    public void IssuerTrustIsTheConfiguredLadder(IssuerTrustLevel level, double expected)
    {
        Assert.Equal(expected, _maps.IssuerTrust(level), precision: 10);
    }

    [Theory]
    [InlineData(NetworkClass.Corporate, 0.00)]
    [InlineData(NetworkClass.Vpn, 0.20)]
    [InlineData(NetworkClass.Remote, 0.40)]
    [InlineData(NetworkClass.Public, 0.70)]
    [InlineData(NetworkClass.Tor, 1.00)]
    public void NetworkClassIsTheConfiguredLadder(NetworkClass network, double expected)
    {
        Assert.Equal(expected, _maps.Network(network), precision: 10);
    }

    [Theory]
    [InlineData(KeyUsageCompliance.Approved, 0.00)]
    [InlineData(KeyUsageCompliance.Mismatch, 0.50)]
    [InlineData(KeyUsageCompliance.CriticalViolation, 1.00)]
    public void KeyUsageIsTheConfiguredLadder(KeyUsageCompliance compliance, double expected)
    {
        Assert.Equal(expected, _maps.KeyUsage(compliance), precision: 10);
    }

    /// The hole between 0.30 and 1.00 is load-bearing: it is what makes the issuer
    /// conjunction reachable only through `unknown`, which obligation O3 asserts.
    [Fact]
    public void TheIssuerLadderHasADeliberateHoleBelowUnknown()
    {
        var issuerTrigger = _config.Floors["issuer_conjunction_stepup_floor"].Trigger;

        Assert.True(_maps.IssuerTrust(IssuerTrustLevel.Public) < issuerTrigger);
        Assert.True(_maps.IssuerTrust(IssuerTrustLevel.Unknown) >= issuerTrigger);
    }

    [Fact]
    public void TheNetworkLadderIsSpacedAgainstItsFloorTrigger()
    {
        var trigger = _config.Floors["network_stepup_floor"].Trigger;

        Assert.True(_maps.Network(NetworkClass.Remote) < trigger, "remote must sit below the trigger");
        Assert.True(_maps.Network(NetworkClass.Public) > trigger, "public must sit above the trigger");
    }

    [Fact]
    public void EveryOrdinalLadderIsStrictlyIncreasing()
    {
        Assert.True(_maps.IssuerTrust(IssuerTrustLevel.Internal) < _maps.IssuerTrust(IssuerTrustLevel.Public));
        Assert.True(_maps.IssuerTrust(IssuerTrustLevel.Public) < _maps.IssuerTrust(IssuerTrustLevel.Unknown));

        Assert.True(_maps.Network(NetworkClass.Corporate) < _maps.Network(NetworkClass.Vpn));
        Assert.True(_maps.Network(NetworkClass.Vpn) < _maps.Network(NetworkClass.Remote));
        Assert.True(_maps.Network(NetworkClass.Remote) < _maps.Network(NetworkClass.Public));
        Assert.True(_maps.Network(NetworkClass.Public) < _maps.Network(NetworkClass.Tor));

        Assert.True(_maps.KeyUsage(KeyUsageCompliance.Approved) < _maps.KeyUsage(KeyUsageCompliance.Mismatch));
        Assert.True(_maps.KeyUsage(KeyUsageCompliance.Mismatch) < _maps.KeyUsage(KeyUsageCompliance.CriticalViolation));
    }

    // =================================================================
    // S4.5 -- the graded share
    // =================================================================

    [Theory]
    [InlineData(0, 5, 0.0)]
    [InlineData(1, 5, 0.2)]
    [InlineData(3, 4, 0.75)]
    [InlineData(5, 5, 1.0)]
    public void DeviceComplianceIsTheFailedShare(int failed, int total, double expected)
    {
        Assert.Equal(expected, _maps.DeviceCompliance(failed, total), precision: 10);
    }

    [Theory]
    [InlineData(-0.5, 0.0)]
    [InlineData(0.0, 0.0)]
    [InlineData(0.42, 0.42)]
    [InlineData(1.0, 1.0)]
    [InlineData(1.7, 1.0)]
    public void DeviceComplianceClipsToTheUnitInterval(double share, double expected)
    {
        Assert.Equal(expected, _maps.DeviceCompliance(share), precision: 10);
    }

    [Fact]
    public void DeviceComplianceRejectsAnEmptyCheckList()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => _maps.DeviceCompliance(0, 0));
    }

    // =================================================================
    // S4.6 -- circular distance
    // =================================================================

    [Theory]
    [InlineData(9, 0.0)]        // the window edges are inside
    [InlineData(12, 0.0)]
    [InlineData(17, 0.0)]
    [InlineData(18, 1.0)]
    [InlineData(20, 3.0)]
    [InlineData(3, 6.0)]        // min(6, 10) = 6
    [InlineData(1, 8.0)]        // the farthest hour
    [InlineData(23, 6.0)]
    [InlineData(0, 7.0)]
    public void HoursFromBusinessWindowIsTheShortestArc(int hour, double expected)
    {
        Assert.Equal(expected, _maps.HoursFromBusinessWindow(hour), precision: 10);
    }

    [Theory]
    [InlineData(14, 0.0)]
    [InlineData(3, 0.5)]
    [InlineData(1, 2.0 / 3.0)]
    public void TimeOfDayIsTheNormalisedArc(int hour, double expected)
    {
        Assert.Equal(expected, _maps.TimeOfDay(hour), precision: 10);
    }

    /// O7: 01:00 is the hourly-sweep maximum at 8/12, so the upper clip never engages.
    /// The normaliser stays 12 so the map's meaning survives a change of window.
    [Fact]
    public void TheTimeMapNeverEngagesItsUpperClip()
    {
        var byHour = Enumerable.Range(0, 24).ToDictionary(h => h, h => _maps.TimeOfDay(h));
        var maximum = byHour.Values.Max();

        Assert.Equal(2.0 / 3.0, maximum, precision: 10);
        Assert.True(maximum < 1.0);
        Assert.Equal(1, byHour.Single(kv => Math.Abs(kv.Value - maximum) < TestConfig.Tolerance).Key);
    }

    [Fact]
    public void TheTimeMapWrapsAroundMidnight()
    {
        Assert.Equal(_maps.TimeOfDay(1), _maps.TimeOfDay(25), precision: 10);
        Assert.Equal(_maps.TimeOfDay(23), _maps.TimeOfDay(-1), precision: 10);
    }

    // =================================================================
    // S4.7 -- the squashed Mahalanobis distance
    // =================================================================

    [Theory]
    [InlineData(0.0, 0.0)]
    [InlineData(1.0, 0.3934693402873666)]
    [InlineData(2.0, 0.8646647167633873)]
    [InlineData(3.0, 0.9888910034617577)]
    public void BehaviouralDeviationSquashesTheDistance(double distance, double expected)
    {
        Assert.Equal(expected, _maps.BehaviouralDeviationRaw(distance), precision: 12);
    }

    [Fact]
    public void BehaviouralDeviationIsZeroAtBaselineAndApproachesOne()
    {
        Assert.Equal(0.0, _maps.BehaviouralDeviationRaw(0), precision: 12);
        Assert.True(_maps.BehaviouralDeviationRaw(100) > 1.0 - 1e-12);
    }

    [Fact]
    public void BehaviouralDeviationIsStrictlyMonotone()
    {
        var previous = -1.0;

        for (var d = 0.0; d <= 6.0; d += 0.05)
        {
            var current = _maps.BehaviouralDeviationRaw(d);
            Assert.True(current > previous, $"f_behav did not increase at d = {d}");
            previous = current;
        }
    }

    [Fact]
    public void BehaviouralDeviationIgnoresTheSignOfTheDistance()
    {
        Assert.Equal(_maps.BehaviouralDeviationRaw(2.0), _maps.BehaviouralDeviationRaw(-2.0), precision: 12);
    }

    /// The Mahalanobis form itself: with an identity inverse covariance it reduces to
    /// Euclidean distance, and with a scaled one it rescales as it should. Euclidean
    /// distance alone is wrong here because units differ and the variables correlate.
    [Fact]
    public void MahalanobisDistanceReducesToEuclideanUnderIdentity()
    {
        var identity = new IReadOnlyList<double>[]
        {
            new double[] { 1, 0 },
            new double[] { 0, 1 },
        };

        var d = FeatureMaps.MahalanobisDistance(new double[] { 3, 4 }, new double[] { 0, 0 }, identity);
        Assert.Equal(5.0, d, precision: 10);
    }

    [Fact]
    public void MahalanobisDistanceRescalesWithTheInverseCovariance()
    {
        var quarter = new IReadOnlyList<double>[]
        {
            new double[] { 0.25, 0 },
            new double[] { 0, 0.25 },
        };

        var d = FeatureMaps.MahalanobisDistance(new double[] { 3, 4 }, new double[] { 0, 0 }, quarter);
        Assert.Equal(2.5, d, precision: 10);
    }

    [Fact]
    public void MahalanobisDistanceIsZeroAtTheBaselineMean()
    {
        var identity = new IReadOnlyList<double>[]
        {
            new double[] { 1, 0 },
            new double[] { 0, 1 },
        };

        Assert.Equal(0.0, FeatureMaps.MahalanobisDistance(new double[] { 2, 7 }, new double[] { 2, 7 }, identity), precision: 12);
    }

    [Fact]
    public void MahalanobisDistanceRejectsMismatchedDimensions()
    {
        var identity = new IReadOnlyList<double>[] { new double[] { 1, 0 }, new double[] { 0, 1 } };
        Assert.Throws<ArgumentException>(() =>
            FeatureMaps.MahalanobisDistance(new double[] { 1, 2, 3 }, new double[] { 0, 0 }, identity));
    }

    // =================================================================
    // S4.8 -- the fail-visible revocation encoding
    // =================================================================

    [Theory]
    [InlineData(RevocationState.Good, 0.0)]
    [InlineData(RevocationState.Unknown, 0.5)]
    [InlineData(RevocationState.Revoked, 1.0)]
    public void RevocationIsTheFailVisibleIndicator(RevocationState state, double expected)
    {
        Assert.Equal(expected, _maps.Revocation(state), precision: 10);
    }

    /// The fail-visible decision in one line: an unreachable responder must not be an
    /// invisible pass, and must not deny outright either. It contributes 0.165.
    [Fact]
    public void AnUnreachableResponderRegistersInTheCoreWithoutDenying()
    {
        var contribution = _config.WeightOf(FeatureNames.RevocationStatus) * _maps.Revocation(RevocationState.Unknown);

        Assert.Equal(0.165, contribution, precision: 10);
        Assert.True(contribution > 0.0, "silent soft-fail: the uncertainty vanished from the score");
        Assert.True(contribution < _config.Thresholds.ThetaLow, "an infrastructure hiccup must not escalate on its own");
    }

    [Fact]
    public void AnUnknownResponderAnswerDoesNotFireTheRevocationDenyFloor()
    {
        var result = TestConfig.Scorer().Score(TestConfig.Only(FeatureNames.RevocationStatus, 0.5));

        Assert.Equal(Decision.Allow, result.Decision);
        Assert.Empty(result.FiredFloors);
    }

    // =================================================================
    // S4.9 -- the replay indicator
    // =================================================================

    [Theory]
    [InlineData(false, 0.0)]
    [InlineData(true, 1.0)]
    public void TokenReplayIsABinaryIndicator(bool replayed, double expected)
    {
        Assert.Equal(expected, FeatureMaps.TokenReplay(replayed), precision: 10);
    }

    // =================================================================
    // The [0, 1] contract, across every map
    // =================================================================

    [Fact]
    public void EveryMapRespectsTheUnitIntervalContract()
    {
        for (var i = 0; i <= 400; i++)
        {
            var x = i * 2.5;

            Assert.InRange(_maps.CertExpiry(x), 0.0, 1.0);
            Assert.InRange(_maps.CertAge(x, 720), 0.0, 1.0);
            Assert.InRange(_maps.KeyStrength(x), 0.0, 1.0);
            Assert.InRange(_maps.BehaviouralDeviationRaw(x / 40.0), 0.0, 1.0);
        }

        for (var h = -48; h <= 48; h++)
        {
            Assert.InRange(_maps.TimeOfDay(h), 0.0, 1.0);
        }
    }

    [Theory]
    [InlineData(-1.0, 0.0)]
    [InlineData(0.0, 0.0)]
    [InlineData(0.5, 0.5)]
    [InlineData(1.0, 1.0)]
    [InlineData(2.0, 1.0)]
    public void ClipIsMaxZeroMinOne(double input, double expected)
    {
        Assert.Equal(expected, FeatureMaps.Clip(input), precision: 12);
    }

    [Fact]
    public void ClipRefusesNaNRatherThanPropagatingIt()
    {
        Assert.Throws<ArgumentException>(() => FeatureMaps.Clip(double.NaN));
    }

    // =================================================================
    // The extractor: raw facts to normalised features
    // =================================================================

    [Fact]
    public void TheExtractorProducesAllElevenFeatures()
    {
        var v = TestConfig.Extractor().Extract(AccessRequest.Baseline());
        Assert.Equal(11, v.Count);
        Assert.All(FeatureNames.All, f => Assert.True(v.ContainsKey(f)));
    }

    [Fact]
    public void TheExtractorReproducesTheWorkedBaseline()
    {
        var v = TestConfig.Extractor().Extract(AccessRequest.Baseline());

        Assert.Equal(0.0, v[FeatureNames.CertExpiry], precision: 10);
        Assert.Equal(0.0, v[FeatureNames.KeyStrength], precision: 10);
        Assert.Equal(2.0 / 30.0, v[FeatureNames.CertAge], precision: 10);
        Assert.Equal(0.0, v[FeatureNames.RevocationStatus], precision: 10);
        Assert.Equal(0.0, v[FeatureNames.IssuerTrust], precision: 10);
        Assert.Equal(0.0, v[FeatureNames.TimeOfDay], precision: 10);
    }

    /// The extractor emits the RAW behavioural value. The S8 fold happens in the
    /// scorer, so the audit envelope can show both the drift and the folded channel.
    [Fact]
    public void TheExtractorLeavesTheReplayFoldToTheScorer()
    {
        var request = AccessRequest.Baseline();
        request = request with { Context = request.Context with { TokenReplayed = true } };

        var v = TestConfig.Extractor().Extract(request);

        Assert.Equal(0.0, v[FeatureNames.BehaviouralDeviation], precision: 10);
        Assert.Equal(1.0, v[FeatureNames.TokenReplay], precision: 10);
    }

    // =================================================================
    // The feature vector's own contract
    // =================================================================

    [Fact]
    public void AFeatureVectorMustBeTotal()
    {
        var partial = FeatureNames.All.Take(5).ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal);
        Assert.Throws<ArgumentException>(() => FeatureVector.Create(partial));
    }

    [Fact]
    public void AFeatureVectorRejectsValuesOutsideTheUnitInterval()
    {
        var values = FeatureNames.All.ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal);
        values[FeatureNames.CertExpiry] = 1.5;

        Assert.Throws<ArgumentOutOfRangeException>(() => FeatureVector.Create(values));
    }

    [Fact]
    public void AFeatureVectorRejectsUnknownFeatures()
    {
        var values = FeatureNames.All.ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal);
        values["quantum_readiness"] = 0.1;

        Assert.Throws<ArgumentException>(() => FeatureVector.Create(values));
    }

    [Fact]
    public void AFeatureVectorRejectsNonFiniteValues()
    {
        var values = FeatureNames.All.ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal);
        values[FeatureNames.DeviceCompliance] = double.NaN;

        Assert.Throws<ArgumentException>(() => FeatureVector.Create(values));
    }

    [Fact]
    public void AFeatureVectorRoundTripsThroughItsCanonicalArray()
    {
        var original = TestConfig.Clean(
            (FeatureNames.CertExpiry, 0.375),
            (FeatureNames.DeviceCompliance, 0.65),
            (FeatureNames.NetworkClass, 0.40));

        var roundTripped = FeatureVector.FromArray(original.ToArray());

        Assert.All(FeatureNames.All, f => Assert.Equal(original[f], roundTripped[f], precision: 12));
    }

    [Fact]
    public void CoordinatewiseOrderingIsWellDefined()
    {
        var low = FeatureVector.Zero();
        var high = FeatureVector.One();

        Assert.True(low.IsCoordinatewiseAtMost(high));
        Assert.False(high.IsCoordinatewiseAtMost(low));
        Assert.True(low.IsCoordinatewiseAtMost(low));
    }
}
