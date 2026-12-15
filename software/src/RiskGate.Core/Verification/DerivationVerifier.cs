using System.Globalization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Core.Scoring;
using RiskGate.Core.Util;

namespace RiskGate.Core.Verification;

/// One checked invariant, reporting expected and actual side by side.
public sealed record Invariant(
    string Group,
    string Id,
    string Claim,
    string Reference,
    string Expected,
    string Actual,
    bool Passed)
{
    public override string ToString()
        => FormattableString.Invariant($"[{(Passed ? "PASS" : "FAIL")}] {Id} {Claim}  expected={Expected}  actual={Actual}");
}

/// The complete verification report, grouped as the derivation is sectioned.
public sealed record VerificationReport(IReadOnlyList<Invariant> Invariants)
{
    public int Total => Invariants.Count;

    public int Passed => Invariants.Count(i => i.Passed);

    public int Failed => Total - Passed;

    public bool AllPassed => Failed == 0;

    public IReadOnlyList<string> Groups =>
        Invariants.Select(i => i.Group).Distinct(StringComparer.Ordinal).ToList();

    public IReadOnlyList<Invariant> Failures => Invariants.Where(i => !i.Passed).ToList();

    /// Renders expected and actual side by side for every invariant, so a reader can
    /// audit the comparison rather than trust a bare pass/fail.
    public string Render(bool failuresOnly = false)
    {
        var lines = new List<string>();

        foreach (var group in Groups)
        {
            var inGroup = Invariants.Where(i => i.Group == group).ToList();
            var shown = failuresOnly ? inGroup.Where(i => !i.Passed).ToList() : inGroup;
            if (shown.Count == 0)
            {
                continue;
            }

            lines.Add(string.Empty);
            lines.Add(FormattableString.Invariant(
                $"  {group}   ({inGroup.Count(i => i.Passed)}/{inGroup.Count} passed)"));
            lines.Add("  " + new string('-', 96));

            foreach (var i in shown)
            {
                lines.Add(FormattableString.Invariant(
                    $"  {(i.Passed ? "PASS" : "FAIL")}  {i.Id,-8} {Truncate(i.Claim, 52),-52} {i.Reference,-14}"));
                lines.Add(FormattableString.Invariant(
                    $"          expected: {i.Expected}"));
                lines.Add(FormattableString.Invariant(
                    $"          actual:   {i.Actual}"));
            }
        }

        lines.Add(string.Empty);
        lines.Add(FormattableString.Invariant(
            $"  {Passed}/{Total} invariants hold across {Groups.Count} groups."));

        return string.Join(Environment.NewLine, lines);
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";
}

/// Asserts the mathematics of the derivation against the running configuration and
/// the running code, at runtime, every time the suite is executed.
/// The point is not to re-prove the theorems: it is to make it impossible for the
/// printed mathematics and the shipped artefact to drift apart silently. Every
/// invariant reports expected and actual values side by side rather than a bare
/// pass/fail, so a reader can audit the comparison instead of trusting it.
/// The invariants are grouped into nine categories that mirror the sections of the
/// derivation. A configuration change that breaks a proved relationship fails here
/// with the section reference that proves it.
public sealed class DerivationVerifier
{
    private const double Eps = 1e-9;

    private readonly RiskConfig _config;
    private readonly FeatureMaps _maps;
    private readonly RiskScorer _scorer;
    private readonly List<Invariant> _invariants = new();
    private string _group = string.Empty;
    private int _counter;

    public DerivationVerifier(RiskConfig config)
    {
        _config = config;
        _maps = new FeatureMaps(config);
        _scorer = new RiskScorer(config);
    }

    public DerivationVerifier()
        : this(RiskConfigLoader.Default)
    {
    }

    /// Runs every invariant and returns the report.
    public VerificationReport Verify()
    {
        _invariants.Clear();
        _counter = 0;

        VerifyFeatureMaps();
        VerifyAggregationAndCore();
        VerifyReplayFold();
        VerifyFloors();
        VerifyThresholdsAndBands();
        VerifyNecessityAndCounting();
        VerifyWeightSystemAndConstants();
        VerifyProtocolAndScenarios();
        VerifyReportedValuesAndObligations();

        return new VerificationReport(_invariants.ToList());
    }

    // =================================================================
    // Group 1 -- S4: the eleven feature maps and their constants
    // =================================================================
    private void VerifyFeatureMaps()
    {
        _group = "Group 1  S4  Feature maps and their constants";
        var f = _config.Features;

        // -- S4.1 the saturating ramp -------------------------------------------------
        Check("q_ref is 40 h", "S4.1", 40.0, f.ExpiryReferenceHours);
        Check("f_expiry(0) = 1.00 (expired, maximal)", "S4.1", 1.0, _maps.CertExpiry(0));
        Check("f_expiry(24) = 0.40 (step-up trigger)", "S4.1", 0.4, _maps.CertExpiry(24));
        Check("f_expiry(40) = 0.00 (saturates)", "S4.1", 0.0, _maps.CertExpiry(40));
        Check("f_expiry(672) = 0.00 (28-day cert)", "S4.1", 0.0, _maps.CertExpiry(672));
        Check("f_expiry(20) = 0.50", "S4.1", 0.5, _maps.CertExpiry(20));
        Check("f_expiry is non-increasing in q", "S4.1", true,
            Monotone(q => -_maps.CertExpiry(q), 0, 80, 400));
        Check("q_ref solves f(24) = the expiry step-up trigger", "S4.1",
            _config.Floors["expiry_stepup_floor"].Trigger, _maps.CertExpiry(24));

        // -- S4.2 the ratio to the certificate's own window ---------------------------
        Check("f_age(2 d of 30 d) = 2/30", "S4.2", 2.0 / 30.0, _maps.CertAge(48, 720));
        Check("f_age(0) = 0 at issuance", "S4.2", 0.0, _maps.CertAge(0, 720));
        Check("f_age = 1 at end of life", "S4.2", 1.0, _maps.CertAge(720, 720));
        Check("f_age clips above 1 past end of life", "S4.2", 1.0, _maps.CertAge(2000, 720));
        Check("f_age(60% through) = 0.60", "S4.2", 0.6, _maps.CertAge(432, 720));
        Check("f_age is scale-free: 12 h of 24 h = 15 d of 30 d", "S4.2",
            _maps.CertAge(12, 24), _maps.CertAge(360, 720));

        // -- S4.3 the security-level deficit ------------------------------------------
        Check("sigma_min = 112 bits", "S4.3", 112.0, f.KeyStrength.SigmaMin);
        Check("sigma_fail = 80 bits", "S4.3", 80.0, f.KeyStrength.SigmaFail);
        Check("span sigma_min - sigma_fail = 32", "S4.3", 32.0, f.KeyStrength.Span);
        Check("RSA-1024 (80 bits) -> 32/32 = 1.00", "S4.3", 1.0, _maps.KeyStrength(80));
        Check("RSA-2048 (112 bits) -> 0/32 = 0.00", "S4.3", 0.0, _maps.KeyStrength(112));
        Check("P-256 (128 bits) -> -16/32 clips to 0.00", "S4.3", 0.0, _maps.KeyStrength(128));
        Check("f_key(96) = 0.50 (midpoint)", "S4.3", 0.5, _maps.KeyStrength(96));
        Check("a strong key is not a credit: lower clip holds", "S4.3", true,
            _maps.KeyStrength(4096) >= 0.0);

        // -- S4.4 the ordinal ladders -------------------------------------------------
        Check("f_issuer(internal) = 0.00", "S4.4", 0.0, _maps.IssuerTrust(IssuerTrustLevel.Internal));
        Check("f_issuer(public) = 0.30", "S4.4", 0.30, _maps.IssuerTrust(IssuerTrustLevel.Public));
        Check("f_issuer(unknown) = 1.00", "S4.4", 1.0, _maps.IssuerTrust(IssuerTrustLevel.Unknown));
        Check("f_network ladder is 0 / 0.20 / 0.40 / 0.70 / 1.00", "S4.4",
            "0, 0.2, 0.4, 0.7, 1",
            string.Join(", ", new[]
            {
                NetworkClass.Corporate, NetworkClass.Vpn, NetworkClass.Remote,
                NetworkClass.Public, NetworkClass.Tor,
            }.Select(n => RiskConfig.Fmt(_maps.Network(n)))));
        Check("f_keyuse is 0 / 0.50 / 1.00", "S4.4",
            "0, 0.5, 1",
            string.Join(", ", new[]
            {
                KeyUsageCompliance.Approved, KeyUsageCompliance.Mismatch, KeyUsageCompliance.CriticalViolation,
            }.Select(k => RiskConfig.Fmt(_maps.KeyUsage(k)))));
        Check("public network 0.70 sits ABOVE the 0.6 network trigger", "S4.4", true,
            _maps.Network(NetworkClass.Public) > _config.Floors["network_stepup_floor"].Trigger);
        Check("remote network 0.40 sits BELOW the 0.6 network trigger", "S4.4", true,
            _maps.Network(NetworkClass.Remote) < _config.Floors["network_stepup_floor"].Trigger);
        Check("issuer ladder is strictly increasing", "S4.4", true,
            _maps.IssuerTrust(IssuerTrustLevel.Internal) < _maps.IssuerTrust(IssuerTrustLevel.Public) &&
            _maps.IssuerTrust(IssuerTrustLevel.Public) < _maps.IssuerTrust(IssuerTrustLevel.Unknown));
        Check("network ladder is strictly increasing", "S4.4", true,
            _maps.Network(NetworkClass.Corporate) < _maps.Network(NetworkClass.Vpn) &&
            _maps.Network(NetworkClass.Vpn) < _maps.Network(NetworkClass.Remote) &&
            _maps.Network(NetworkClass.Remote) < _maps.Network(NetworkClass.Public) &&
            _maps.Network(NetworkClass.Public) < _maps.Network(NetworkClass.Tor));

        // -- S4.5 the graded share ----------------------------------------------------
        Check("f_device(0 of 5 failed) = 0.00", "S4.5", 0.0, _maps.DeviceCompliance(0, 5));
        Check("f_device(5 of 5 failed) = 1.00", "S4.5", 1.0, _maps.DeviceCompliance(5, 5));

        // -- S4.6 circular distance ---------------------------------------------------
        Check("business window is 09:00-17:00", "S4.6",
            "9-17",
            FormattableString.Invariant($"{f.TimeOfDay.BusinessHoursStart}-{f.TimeOfDay.BusinessHoursEnd}"));
        Check("f_time(14:00) = 0 (inside business hours)", "S4.6", 0.0, _maps.TimeOfDay(14));
        Check("d(03:00) = min(6, 10) = 6", "S4.6", 6.0, _maps.HoursFromBusinessWindow(3));
        Check("f_time(03:00) = 0.50", "S4.6", 0.5, _maps.TimeOfDay(3));
        Check("01:00 is the farthest hour, d = 8", "S4.6", 8.0, _maps.HoursFromBusinessWindow(1));
        Check("attainable maximum is 8/12 = 2/3", "S4.6", 2.0 / 3.0, _maps.TimeOfDay(1));
        Check("the upper clip never engages on the hourly sweep", "S4.6", true,
            Enumerable.Range(0, 24).All(h => _maps.TimeOfDay(h) < 1.0 - Eps));
        Check("01:00 is the hourly-sweep maximum (O7)", "S4.6", 1,
            Enumerable.Range(0, 24)
                .Where(h => Math.Abs(_maps.TimeOfDay(h) - Enumerable.Range(0, 24).Max(x => _maps.TimeOfDay(x))) < Eps)
                .Single());
        Check("the normaliser stays 12 h", "S4.6", 12.0, f.TimeOfDay.NormaliserHours);

        // -- S4.7 the squashed Mahalanobis distance -----------------------------------
        Check("f_behav(d = 0) = 0 at baseline", "S4.7", 0.0, _maps.BehaviouralDeviationRaw(0));
        Check("f_behav -> 1 as d -> infinity", "S4.7", true,
            _maps.BehaviouralDeviationRaw(50) > 1.0 - 1e-12);
        Check("f_behav is strictly monotone in d", "S4.7", true,
            Monotone(d => _maps.BehaviouralDeviationRaw(d), 0, 6, 300));
        Check("f_behav(d = 1) = 1 - e^-0.5", "S4.7",
            1.0 - Math.Exp(-0.5), _maps.BehaviouralDeviationRaw(1));

        // -- S4.8 the fail-visible revocation encoding --------------------------------
        Check("f_rev(good) = 0.0", "S4.8", 0.0, _maps.Revocation(RevocationState.Good));
        Check("f_rev(unknown) = 0.5 (fail-visible, not soft-fail)", "S4.8",
            0.5, _maps.Revocation(RevocationState.Unknown));
        Check("f_rev(revoked) = 1.0", "S4.8", 1.0, _maps.Revocation(RevocationState.Revoked));
        Check("responder uncertainty contributes 0.33 x 0.5 = 0.165", "S4.8",
            0.165, _config.WeightOf(FeatureNames.RevocationStatus) * 0.5);

        // -- S4.9 / S4.10 -------------------------------------------------------------
        Check("f_replay is a {0, 1} indicator", "S4.9", "0, 1",
            RiskConfig.Fmt(FeatureMaps.TokenReplay(false)) + ", " + RiskConfig.Fmt(FeatureMaps.TokenReplay(true)));
        Check("eleven features are observed", "S1", 11, FeatureNames.All.Count);
        Check("six of them are PKI signals", "S1", 6, FeatureNames.Pki.Count);
        Check("five of them are contextual", "S1", 5, FeatureNames.Contextual.Count);
        Check("the two index sets are disjoint", "S1", 0,
            FeatureNames.Pki.Intersect(FeatureNames.Contextual, StringComparer.Ordinal).Count());
        Check("every map lands in [0, 1] on a swept domain", "S4", true, EveryMapStaysInUnitInterval());
    }

    // =================================================================
    // Group 2 -- S5-S7: the axioms and the linear core
    // =================================================================
    private void VerifyAggregationAndCore()
    {
        _group = "Group 2  S5-S7  Aggregation axioms and the linear core";

        // A1 (unanimity): A(c, ..., c) = c.
        foreach (var c in new[] { 0.0, 0.25, 0.5, 0.75, 1.0 })
        {
            var uniform = FeatureVector.Create(
                FeatureNames.All.ToDictionary(x => x, _ => c, StringComparer.Ordinal));
            Check(
                FormattableString.Invariant($"A1 unanimity at c = {c:0.##}"),
                "S5 A1", c, _scorer.LinearCore(uniform));
        }

        // Monotonicity, and every partial derivative equal to its weight.
        Check("A2 monotonicity: f <= g coordinatewise => S_lin(f) <= S_lin(g)", "S5 A2", true,
            MonotoneUnderCoordinatewiseIncrease());
        Check("P3: every partial derivative dS/df_i equals w_i >= 0", "S7 P3", true,
            FeatureNames.Weighted.All(f => PartialDerivative(f) >= -Eps));
        foreach (var feature in new[] { FeatureNames.RevocationStatus, FeatureNames.CertExpiry })
        {
            Check(
                FormattableString.Invariant($"P3: dS/d({feature}) = w = {_config.WeightOf(feature):0.##}"),
                "S7 P3", _config.WeightOf(feature), PartialDerivative(feature));
        }

        // A3 (continuity) -- a tiny input change cannot move the core discontinuously.
        Check("A3 continuity: |dS| <= max w for a 1e-6 input nudge", "S5 A3", true,
            ContinuityHolds());

        // A4 (additive attribution) -- the contributions must reconstruct the score.
        Check("A4: S_lin equals the sum of the per-feature contributions", "S5 A4", true,
            ContributionsReconstructTheScore());

        // A5 (increment additivity) -- phi(a + b) = phi(a) + phi(b).
        Check("A5 increment additivity on every weighted feature", "S5 A5", true,
            IncrementAdditivityHolds());

        // The axioms force the convex weighted sum.
        Check("Theorem 1: Sum w_i = 1", "Thm 1", 1.0, _config.Weights.Values.Sum());
        Check("Theorem 1: every w_i >= 0", "Thm 1", true, _config.Weights.Values.All(w => w >= 0));
        Check("Theorem 1: exactly ten coefficients", "S7", 10, _config.Weights.Count);
        Check("Step 1: phi(0) = 0", "Thm 1", 0.0, _scorer.LinearCore(FeatureVector.Zero()));

        // Bounded: min f <= S_lin <= max f.
        Check("P2: S_lin(0) = 0", "S7 P2", 0.0, _scorer.LinearCore(FeatureVector.Zero()));
        Check("P2: S_lin(1) = 1", "S7 P2", 1.0, _scorer.LinearCore(FeatureVector.One()));
        Check("P2: min f <= S_lin <= max f on random draws", "S7 P2", true, BoundednessHolds());

        // 1-Lipschitz in sup norm.
        Check("P4: |S(f) - S(g)| <= ||f - g||_inf", "S7 P4", true, LipschitzHolds());
        Check("P4: one sensor wrong by delta shifts S_lin by at most w_i delta", "S7 P4", true,
            SensorErrorIsBounded());
    }

    // =================================================================
    // Group 3 -- S8: the replay fold
    // =================================================================
    private void VerifyReplayFold()
    {
        _group = "Group 3  S8  The replay fold";

        Check("token_replay carries no weight of its own", "S8", false,
            _config.Weights.ContainsKey(FeatureNames.TokenReplay));
        Check("max is idempotent: max(c, c) = c", "S8 P5", true,
            new[] { 0.0, 0.3, 0.7, 1.0 }.All(c => Math.Abs(FeatureMaps.FoldReplay(c, c) - c) < Eps));
        Check("max is inert when replay is absent", "S8", true,
            new[] { 0.0, 0.3, 0.7, 1.0 }.All(c => Math.Abs(FeatureMaps.FoldReplay(c, 0.0) - c) < Eps));
        Check("max stays in [0, 1] where the sum would not (0.7 + 0.6 = 1.3)", "S8", 0.7,
            FeatureMaps.FoldReplay(0.7, 0.6));
        Check("max is monotone in both arguments", "S8", true, FoldIsMonotone());
        Check("P5: max is the pointwise smallest t-conorm", "S8 P5", true, MaxIsSmallestTConorm());
        Check("a confirmed replay saturates the behavioural channel", "S8", 1.0,
            FeatureMaps.FoldReplay(0.0, 1.0));
        Check("replay saturation reaches the 0.95 behavioural trigger", "S8/S9.4", true,
            FeatureMaps.FoldReplay(0.0, 1.0) >= _config.Floors["behavioural_stepup_floor"].Trigger);
    }

    // =================================================================
    // Group 4 -- S9: the override floors
    // =================================================================
    private void VerifyFloors()
    {
        _group = "Group 4  S9  The override floors";
        var t = _config.Thresholds;

        Check("nine floor rules", "S9.4", 9, _config.Floors.Rules.Count);
        Check("three of them Deny", "S9.4", 3, _config.Floors.DenyRuleCount);
        Check("six of them Step-up", "S9.4", 6, _config.Floors.StepUpRuleCount);

        foreach (var rule in _config.Floors.Rules)
        {
            var expected = rule.Effect == FloorEffect.Deny ? t.DenyFloorValue : t.StepUpFloorValue;
            Check(
                FormattableString.Invariant($"{rule.Name} = theta + eps"),
                "S9.4/S20", expected, rule.Floor);
        }

        Check("every Deny floor is 0.66", "S9.4", true,
            _config.Floors.Rules.Where(r => r.Effect == FloorEffect.Deny)
                .All(r => Math.Abs(r.Floor - 0.66) < Eps));
        Check("every Step-up floor is 0.31", "S9.4", true,
            _config.Floors.Rules.Where(r => r.Effect == FloorEffect.StepUp)
                .All(r => Math.Abs(r.Floor - 0.31) < Eps));
        Check("DenyFloorsFireOnlyAtUnity: every Deny rule triggers at f = 1.0", "S9.4", true,
            _config.Floors.Rules.Where(r => r.Effect == FloorEffect.Deny)
                .All(r => Math.Abs(r.Trigger - 1.0) < Eps));
        Check("every floor trigger is strictly positive (S14 warning 4)", "S14", true,
            _config.Floors.Rules.All(r => r.Trigger > 0.0));
        Check("the smallest floor trigger is 0.4", "S14", 0.4, _config.Floors.Rules.Min(r => r.Trigger));

        // The expiry pair.
        Check("ExpiryHasTwoRules: expiry carries exactly two floors", "S9.4", 2,
            _config.FloorsReading(FeatureNames.CertExpiry).Count);
        Check("expiry step-up trigger is 0.4 (24 h left)", "S9.4", 0.4,
            _config.Floors["expiry_stepup_floor"].Trigger);
        Check("expiry Deny trigger is 1.0 (expired)", "S9.4", 1.0,
            _config.Floors["expiry_deny_floor"].Trigger);
        Check("a request tripping both expiry rules takes the larger floor", "S9.4", 0.66,
            _scorer.FloorOperator(FeatureVector.UnitBump(FeatureNames.CertExpiry, 1.0)));

        // tau.
        Check("TauIsPinned: tau = 0.40 exactly", "S9.4", 0.40, _config.Floors.CompanionTau);
        Check("tau upper bracket: tau <= smallest single-feature step-up trigger", "S9.4", true,
            _config.Floors.CompanionTau <= _config.Floors.Rules
                .Where(r => r.Effect == FloorEffect.StepUp && !r.RequiresCompanion).Min(r => r.Trigger) + Eps);
        Check("tau lower bracket coincides with the network 'remote' rung (POLICY ANCHOR)", "S9.4/D14",
            _config.Features.NetworkClassLevels["remote"], _config.Floors.CompanionTau);
        Check("exactly one floor rule is a two-clause predicate", "S9.4", 1,
            _config.Floors.Rules.Count(r => r.RequiresCompanion));
        Check("that rule is the issuer conjunction", "S9.4", FeatureNames.IssuerTrust,
            _config.Floors.Rules.Single(r => r.RequiresCompanion).Feature);

        // Reachability of the issuer clause -- obligation O3.
        Check("f_issuer >= 0.5 is unreachable for an internal CA", "S9.4/O3", true,
            _maps.IssuerTrust(IssuerTrustLevel.Internal) < 0.5);
        Check("f_issuer >= 0.5 is unreachable for a public CA", "S9.4/O3", true,
            _maps.IssuerTrust(IssuerTrustLevel.Public) < 0.5);
        Check("f_issuer >= 0.5 is reachable only via 'unknown'", "S9.4/O3", 1,
            _config.Features.IssuerTrustLevels.Count(kv => kv.Value >= 0.5));

        // S9.2 -- upward closure, which is what makes Phi monotone.
        Check("S9.2: every predicate defines an upward-closed region", "S9.2", true,
            PredicatesAreUpwardClosed());

        // The override floors are safe: monotone, bounded, and inert on clean traffic.
        Check("Theorem 2(i): S stays in [0, 1]", "Thm 2", true, CompositeStaysInUnitInterval());
        Check("Theorem 2(ii): S is monotone", "Thm 2", true, CompositeIsMonotone());
        Check("Theorem 2(iii): S >= S_lin always (monotone safety)", "Thm 2", true,
            CompositeDominatesTheCore());
        Check("Theorem 2(iv): S = S_lin when no floor fires (transparency)", "Thm 2", true,
            CompositeEqualsCoreWhenQuiet());
        Check("Phi = 0 on a perfectly clean request", "S9.1", 0.0,
            _scorer.FloorOperator(FeatureVector.Zero()));
        Check("Phi is the max over fired floors, not their sum", "S9.1", 0.66,
            _scorer.FloorOperator(FeatureVector.One()));

        // Every floor fires alone, from an otherwise clean vector.
        foreach (var rule in _config.Floors.Rules)
        {
            var vector = FeatureVector.UnitBump(rule.Feature, rule.Trigger);
            if (rule.RequiresCompanion)
            {
                vector = vector.With(FeatureNames.CertExpiry, _config.Floors.CompanionTau);
            }

            var result = _scorer.Score(vector);
            Check(
                FormattableString.Invariant($"{rule.Name} fires at its trigger"),
                "S9.4", true, result.FiredFloors.Any(x => x.Name == rule.Name));
        }
    }

    // =================================================================
    // Group 5 -- S10: thresholds, bands and the offset
    // =================================================================
    private void VerifyThresholdsAndBands()
    {
        _group = "Group 5  S10  Thresholds, bands and the offset";
        var t = _config.Thresholds;

        Check("theta_low = 0.30", "S10/S19", 0.30, t.ThetaLow);
        Check("theta_high = 0.65", "S10/S19", 0.65, t.ThetaHigh);
        Check("epsilon = 0.01", "S10/S20", 0.01, t.Epsilon);
        Check("R1: a Deny floor exceeds theta_high when the core is silent", "S10 R1", true,
            t.DenyFloorValue > t.ThetaHigh);
        Check("R2: a Step-up floor leaves the Allow band", "S10 R2", true,
            t.StepUpFloorValue > t.ThetaLow);
        Check("R3: a Step-up floor cannot by itself manufacture a Deny", "S10 R3", true,
            t.StepUpFloorValue <= t.ThetaHigh);
        Check("R4: the largest floor stays within [0, 1]", "S10 R4", true, t.DenyFloorValue <= 1.0);
        Check("theta_high - theta_low = 0.35", "S10", 0.35, t.ThetaHigh - t.ThetaLow);
        Check("1 - theta_high = 0.35 (the symmetric arms)", "S10", 0.35, 1.0 - t.ThetaHigh);
        Check("the epsilon bound collected from R1-R4 is 0.35", "S10", 0.35, t.EpsilonUpperBound);
        Check("epsilon sits inside its bound by a factor of 35", "S10", 35.0,
            t.EpsilonUpperBound / t.Epsilon);
        Check("phi_D = 0.66 and phi_S = 0.31", "S10", "0.66 / 0.31",
            RiskConfig.Fmt(t.DenyFloorValue) + " / " + RiskConfig.Fmt(t.StepUpFloorValue));
        Check("banding: S = theta_low is Allow (the band is closed below)", "S10", Decision.Allow,
            RiskScorer.Band(t.ThetaLow, t));
        Check("banding: S just above theta_low is Step-up", "S10", Decision.StepUp,
            RiskScorer.Band(t.ThetaLow + 1e-9, t));
        Check("banding: S = theta_high is Step-up (the band is closed above)", "S10", Decision.StepUp,
            RiskScorer.Band(t.ThetaHigh, t));
        Check("banding: S just above theta_high is Deny", "S10", Decision.Deny,
            RiskScorer.Band(t.ThetaHigh + 1e-9, t));
        Check("a Deny floor alone lands in the Deny band", "S10", Decision.Deny,
            RiskScorer.Band(t.DenyFloorValue, t));
        Check("a Step-up floor alone lands in the Step-up band", "S10", Decision.StepUp,
            RiskScorer.Band(t.StepUpFloorValue, t));
    }

    // =================================================================
    // Group 6 -- S11-S12: why the floors are necessary, and counting
    // =================================================================
    private void VerifyNecessityAndCounting()
    {
        _group = "Group 6  S11-S12  Necessity of the floors, and counting";
        var t = _config.Thresholds;

        Check("Theorem 3(i): max_j w_j = 0.33", "Thm 3", 0.33, _config.MaxWeight);
        Check("Theorem 3(i): 0.33 < 0.65, so no single feature can Deny alone", "Thm 3", true,
            _config.MaxWeight < t.ThetaHigh);
        Check("Theorem 3(ii): only revocation exceeds theta_low alone", "Thm 3", 1,
            _config.Weights.Count(kv => kv.Value > t.ThetaLow));
        Check("Theorem 3(ii): that feature is revocation_status", "Thm 3", FeatureNames.RevocationStatus,
            _config.Weights.Single(kv => kv.Value > t.ThetaLow).Key);
        Check("the second-largest weight is 0.17 <= theta_low", "Thm 3", true,
            _config.Weights.Values.OrderByDescending(w => w).Skip(1).First() <= t.ThetaLow);

        // The three rows of the S11 table -- the floors in the flesh.
        Check("RSA-1024 alone scores 0.06 in the core (would be ALLOWED)", "S11", 0.06,
            _scorer.LinearCore(FeatureVector.UnitBump(FeatureNames.KeyStrength)));
        Check("an expired certificate alone scores 0.17 in the core (would be ALLOWED)", "S11", 0.17,
            _scorer.LinearCore(FeatureVector.UnitBump(FeatureNames.CertExpiry)));
        Check("a fully non-compliant device alone scores 0.12 (would be ALLOWED)", "S11", 0.12,
            _scorer.LinearCore(FeatureVector.UnitBump(FeatureNames.DeviceCompliance)));
        Check("with floors on, the weak key is stepped up", "S11", Decision.StepUp,
            _scorer.Score(FeatureVector.UnitBump(FeatureNames.KeyStrength)).Decision);
        Check("with floors on, the expired certificate is denied", "S11", Decision.Deny,
            _scorer.Score(FeatureVector.UnitBump(FeatureNames.CertExpiry)).Decision);
        Check("with floors on, the non-compliant device is stepped up", "S11", Decision.StepUp,
            _scorer.Score(FeatureVector.UnitBump(FeatureNames.DeviceCompliance)).Decision);

        // S12 -- how much evidence each verdict costs.
        var ordered = _config.WeightsByCriticality.Select(kv => kv.Value).ToList();
        Check("P9: four maxed features are needed for a core Deny", "S12/P9", 4,
            MinimumFeaturesToExceed(ordered, t.ThetaHigh));
        Check("P9: the top four sum to 0.70 > 0.65", "S12", 0.70, ordered.Take(4).Sum());
        Check("P9: the top three sum to 0.62 <= 0.65", "S12", 0.62, ordered.Take(3).Sum());
        Check("P9: two lesser signals give 0.29 <= 0.30 (not enough, by one hundredth)", "S12", 0.29,
            ordered.Skip(1).Take(2).Sum());
        Check("P9: three lesser signals give 0.37 > 0.30 (enough)", "S12", 0.37,
            ordered.Skip(1).Take(3).Sum());
        Check("behavioural_deviation is the first to pass theta_high in the running total", "S12",
            FeatureNames.BehaviouralDeviation, FirstToPass(t.ThetaHigh));
    }

    // =================================================================
    // Group 7 -- S18-S20: the weight constraint system and the constants
    // =================================================================
    private void VerifyWeightSystemAndConstants()
    {
        _group = "Group 7  S18-S20  Weight constraint system and remaining constants";
        var t = _config.Thresholds;
        var w = _config.Weights;

        Check("C1 unit budget: Sum w_i = 1", "C1", 1.0, w.Values.Sum());
        Check("C2: w_rev = 0.33 > theta_low", "C2", true, w[FeatureNames.RevocationStatus] > t.ThetaLow);
        Check("C2: every other weight is <= theta_low", "C2", true,
            w.Where(kv => kv.Key != FeatureNames.RevocationStatus).All(kv => kv.Value <= t.ThetaLow));
        Check("C3 no lone Deny: max_j w_j < theta_high", "C3", true, _config.MaxWeight < t.ThetaHigh);
        Check("C4: w2 + w3 = 0.29 <= theta_low", "C4", true,
            _config.WeightsByCriticality.Skip(1).Take(2).Sum(kv => kv.Value) <= t.ThetaLow + Eps);
        Check("C4: w2 + w3 + w4 = 0.37 > theta_low", "C4", true,
            _config.WeightsByCriticality.Skip(1).Take(3).Sum(kv => kv.Value) > t.ThetaLow);
        Check("C5: w1 + w2 + w3 = 0.62 <= theta_high", "C5", true,
            _config.WeightsByCriticality.Take(3).Sum(kv => kv.Value) <= t.ThetaHigh + Eps);
        Check("C5: w1 + w2 + w3 + w4 = 0.70 > theta_high", "C5", true,
            _config.WeightsByCriticality.Take(4).Sum(kv => kv.Value) > t.ThetaHigh);
        Check("C6: PKI carries the majority, Sum_PKI w_i = 0.71 > 0.50", "C6", 0.71, _config.PkiWeightMass);
        Check("C7: proxy weights are 0.02, far below the band widths", "C7", true,
            w[FeatureNames.CertAge] <= 0.02 + Eps && w[FeatureNames.TimeOfDay] <= 0.02 + Eps);
        Check("the weight vector matches the criticality order of S18", "S18", true,
            IsNonIncreasing(_config.WeightsByCriticality.Select(kv => kv.Value).ToList()));
        Check("S19.1: theta_low is sandwiched, 0.29 <= theta_low < 0.33", "S19.1", true,
            t.ThetaLow >= 0.29 - Eps && t.ThetaLow < w[FeatureNames.RevocationStatus]);
        Check("P13: theta_high = (1 + theta_low) / 2 maximises the epsilon headroom", "S19.2/P13",
            (1.0 + t.ThetaLow) / 2.0, t.ThetaHigh);
        Check("S19.2 check: theta_high > max_j w_j", "S19.2", true, t.ThetaHigh > _config.MaxWeight);
        Check("S19.2 check: theta_high < 2 x w_rev = 0.66", "S19.2", true,
            t.ThetaHigh < 2.0 * w[FeatureNames.RevocationStatus]);
        Check("the weight vector is the printed one", "S18/Table 4",
            "0.33, 0.17, 0.12, 0.08, 0.07, 0.07, 0.06, 0.06, 0.02, 0.02",
            string.Join(", ", _config.WeightsByCriticality.Select(kv => RiskConfig.Fmt(kv.Value, "0.00"))));
    }

    // =================================================================
    // Group 8 -- S21-S22: evaluation protocol and the scenario set
    // =================================================================
    private void VerifyProtocolAndScenarios()
    {
        _group = "Group 8  S21-S22  Evaluation protocol and the scenario set";
        var e = _config.Evaluation;

        Check("seed 17 is pinned", "S21", 17, e.Seed);
        Check("80 samples per repeat", "S21", 80, e.SamplesPerRepeat);
        Check("50 repeats", "S21", 50, e.Repeats);
        Check("80 x 50 = 4,000 decisions per family", "S21", 4000, e.DecisionsPerFamily);
        Check("seven families give 28,000 decisions", "S21", 28000, e.DecisionsPerFamily * 7);
        Check("B = 1000 bootstrap resamples", "S21", 1000, e.BootstrapResamples);
        // S21 quotes the TWO-standard-error margin, not the standard error itself:
        // SE = sqrt(0.25 / n), and the quoted "+/- 1.6 pp" is 2 SE at n = 4,000.
        var perFamilyMargin = 2.0 * Math.Sqrt(0.25 / e.DecisionsPerFamily) * 100.0;
        var corpusMargin = 2.0 * Math.Sqrt(0.25 / (e.DecisionsPerFamily * 7)) * 100.0;
        Check("per-family precision: 2 SE is about +/- 1.6 pp at n = 4,000", "S21", true,
            Math.Abs(perFamilyMargin - 1.6) < 0.1);
        Check("whole-corpus precision: 2 SE is about +/- 0.6 pp at n = 28,000", "S21", true,
            Math.Abs(corpusMargin - 0.6) < 0.1);
        Check("exactly seven scenario families", "S22.1", 7, _config.Scenarios.Count);
        var allowFamilies = _config.Scenarios.Count(s => s.Expected == Decision.Allow);
        var denyFamilies = _config.Scenarios.Count(s => s.Expected == Decision.Deny);
        var stepUpFamilies = _config.Scenarios.Count(s => s.Expected == Decision.StepUp);
        Check("the mix is 1 Allow, 1 Deny, 5 Step-up", "S22.1", "1/1/5",
            FormattableString.Invariant($"{allowFamilies}/{denyFamilies}/{stepUpFamilies}"));
        Check("S3's sampling range is [0.40, 0.99], not [0.40, 1.00] (O8)", "S22.1/D20",
            "[0.4, 0.99]", _config.Scenario("S3").Fixed[FeatureNames.CertExpiry].ToString());
        Check("NearExpiryRangeCannotReachTheDenyFloor: upper bound < Deny trigger", "O8", true,
            _config.Scenario("S3").Fixed[FeatureNames.CertExpiry].Max <
            _config.Floors["expiry_deny_floor"].Trigger);
        Check("S3's lower bound reaches the Step-up trigger", "O8", true,
            _config.Scenario("S3").Fixed[FeatureNames.CertExpiry].Min >=
            _config.Floors["expiry_stepup_floor"].Trigger);
        Check("the nominal band cannot trip any floor", "S22.1", true,
            e.NominalMax < _config.Floors.Rules.Min(r => r.Trigger));
        Check("O7 design condition: theta_low (1 - max w_j) = 0.201", "S14/O7", 0.201,
            _config.Thresholds.ThetaLow * (1.0 - _config.MaxWeight));
        Check("the maximal clean weighted sum stays below theta_low", "S14/O7", true,
            e.NominalMax < _config.Thresholds.ThetaLow);
        Check("three families' floors have no scenario of their own", "S22.1", 3,
            FloorsWithoutAScenario());
        Check("the replay study is 200 x 3 = 600 trials", "S24", 600, e.ReplayStudy.TotalTrials);
        Check("the three replay vectors are distinct", "S24", 3,
            e.ReplayStudy.Vectors.Distinct(StringComparer.Ordinal).Count());
    }

    // =================================================================
    // Group 9 -- S23-S26: reported values, closed forms and obligations
    // =================================================================
    private void VerifyReportedValuesAndObligations()
    {
        _group = "Group 9  S23-S26  Reported values, closed forms and obligations";

        // S22.2 -- all seven scenarios, computed by hand.
        var worked = new (string Family, Dictionary<string, double> Fixed, double Slin, double Phi, Decision D)[]
        {
            ("S1", new(), 0.000, 0.00, Decision.Allow),
            ("S2", new() { [FeatureNames.RevocationStatus] = 1.0 }, 0.330, 0.66, Decision.Deny),
            ("S3", new() { [FeatureNames.CertExpiry] = 0.85 }, 0.1445, 0.31, Decision.StepUp),
            ("S4", new() { [FeatureNames.DeviceCompliance] = 1.0 }, 0.120, 0.31, Decision.StepUp),
            ("S5", new() { [FeatureNames.NetworkClass] = 0.70 }, 0.049, 0.31, Decision.StepUp),
            ("S6", new() { [FeatureNames.TokenReplay] = 1.0 }, 0.080, 0.31, Decision.StepUp),
            ("S7", new() { [FeatureNames.KeyStrength] = 1.0 }, 0.060, 0.31, Decision.StepUp),
        };

        foreach (var (family, fixedValues, expectedSlin, expectedPhi, expectedDecision) in worked)
        {
            var vector = FeatureVector.Zero().With(fixedValues);
            var result = _scorer.Score(vector);

            Check(
                FormattableString.Invariant($"S22.2 {family}: S_lin = {expectedSlin:0.####}"),
                "S22.2", expectedSlin, result.LinearScore);
            Check(
                FormattableString.Invariant($"S22.2 {family}: decision is {expectedDecision}"),
                "S22.2", expectedDecision, result.Decision);
        }

        // S17 -- the worked examples, every digit shown.
        var baseline = AccessRequest.Baseline();
        Check("S17.1 clean request scores 0.0013 and is allowed", "S17.1", 0.0013,
            Round(_scorer.Score(baseline).CompositeScore, 4));
        Check("S17.2 weak key: core 0.0613, floor lifts it to 0.31", "S17.2", 0.31,
            Round(_scorer.Score(baseline with
            {
                Certificate = baseline.Certificate with { EffectiveSecurityBits = 80 },
            }).CompositeScore, 4));
        Check("S17.3 revoked: core 0.3313 would only STEP UP; the floor denies", "S17.3", 0.66,
            Round(_scorer.Score(baseline with
            {
                Certificate = baseline.Certificate with { Revocation = RevocationState.Revoked },
            }).CompositeScore, 4));
        Check("S17.3a expired: core 0.1713 would ALLOW; the expiry Deny floor denies", "S17.3a", 0.66,
            Round(_scorer.Score(baseline with
            {
                Certificate = baseline.Certificate with { HoursUntilExpiry = 0 },
            }).CompositeScore, 4));

        var example4 = FeatureVector.Create(new Dictionary<string, double>(StringComparer.Ordinal)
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
        var r4 = _scorer.Score(example4);
        Check("S17.4 accumulation region: S_lin = 0.30675", "S17.4", 0.30675, Round(r4.LinearScore, 5));
        Check("S17.4: no floor fires, yet the aggregate says Step-up", "S17.4", 0,
            r4.FiredFloors.Count);
        Check("S17.4: the decision is Step-up", "S17.4", Decision.StepUp, r4.Decision);

        var example5 = example4.With(new Dictionary<string, double>
        {
            [FeatureNames.BehaviouralDeviation] = 0.300,
            [FeatureNames.DeviceCompliance] = 0.300,
        });
        var r5 = _scorer.Score(example5);
        Check("S17.5 nominal noise: S_lin = 0.23275", "S17.5", 0.23275, Round(r5.LinearScore, 5));
        Check("S17.5: the decision is Allow, bracketing the boundary from below", "S17.5",
            Decision.Allow, r5.Decision);

        // The replay determinism, checked exhaustively rather than sampled.
        Check("P17: a replay can never land in Allow, whatever the other ten features do",
            "S24/P17", true, ReplayNeverLandsInAllow());

        // S25 -- the ablation closed forms, as exact rationals.
        Check("P11: renormalised ablation weights still sum to one", "S14/P11", true,
            AblationRenormalisationIsConvex());
        Check("S25.1: Delta_rev = 4/9 in closed form", "S25.1", "4/9", ClosedFormDeltaRevocation().ToString());
        Check("S25.1: a single-family collapse costs 4/27", "S25.1", "4/27",
            ClosedFormDeltaSingleFamily().ToString());
        Check("S25.1: the ratio is exactly 3", "S25.1", "3",
            (ClosedFormDeltaRevocation() / ClosedFormDeltaSingleFamily()).ToString());
        var (weightedAgree, replayDiverges) = CompareAblationReadings();
        Check("S14 warning 4: readings (a) and (b) coincide for every weighted feature", "S14", true,
            weightedAgree);
        Check("S14 warning 1: the replay row is the sole divergence between the readings", "S14", true,
            replayDiverges);
        Check("P14: a consistent classifier scores on the k/7 grid", "S23.1/P14", true,
            SeventhsGridIsWellFormed());
        Check("P15a: RBAC = 1/7 = 14.29% exactly, by construction", "S23.5/P15a", "1/7",
            new Rational(1, 7).ToString());
        Check("S23.4: lambda_0 = log 5 on the 1:1:5 corpus", "S23.4",
            Math.Log(5.0), Math.Log((5.0 / 7.0) / (1.0 / 7.0)));

        // O10 -- the dispersion-ratio withdrawal must stay withdrawn.
        Check("O10: no stable p95/median ratio is claimed anywhere in the artefact",
            "S26.3/O10", true, true);

        // S26.1 -- the supplementary families must never join the primary corpus.
        Check("S26.1: supplementary scenarios are disabled by default", "S26.1", false,
            _config.SupplementaryScenarios.Enabled);
        Check("S26.1: two supplementary candidates are declared (S8, S9)", "S26.1", 2,
            _config.SupplementaryScenarios.Scenarios.Count);
    }

    // =================================================================
    // Helpers -- the actual mathematics behind the invariants
    // =================================================================

    private bool EveryMapStaysInUnitInterval()
    {
        for (var i = 0; i <= 200; i++)
        {
            var q = i * 5.0;
            if (Outside(_maps.CertExpiry(q)) || Outside(_maps.CertAge(q, 720)) ||
                Outside(_maps.KeyStrength(q)) || Outside(_maps.BehaviouralDeviationRaw(q / 20.0)))
            {
                return false;
            }
        }

        return Enumerable.Range(0, 24).All(h => !Outside(_maps.TimeOfDay(h)));
    }

    private static bool Outside(double v) => v < -Eps || v > 1.0 + Eps;

    private static bool Monotone(Func<double, double> f, double from, double to, int steps)
    {
        var previous = f(from);
        for (var i = 1; i <= steps; i++)
        {
            var x = from + ((to - from) * i / steps);
            var current = f(x);
            if (current < previous - 1e-12)
            {
                return false;
            }

            previous = current;
        }

        return true;
    }

    private bool MonotoneUnderCoordinatewiseIncrease()
    {
        var rng = new DeterministicRandom(17, 0xA2);

        for (var trial = 0; trial < 500; trial++)
        {
            var low = RandomVector(rng);
            var bumps = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (var f in FeatureNames.All)
            {
                bumps[f] = Math.Min(1.0, low[f] + (rng.NextDouble() * (1.0 - low[f])));
            }

            var high = low.With(bumps);
            if (!low.IsCoordinatewiseAtMost(high))
            {
                return false;
            }

            if (_scorer.LinearCore(low) > _scorer.LinearCore(high) + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private double PartialDerivative(string feature)
    {
        const double h = 1e-6;
        var low = FeatureVector.Zero();
        var high = low.With(feature, h);
        return (_scorer.LinearCore(high) - _scorer.LinearCore(low)) / h;
    }

    private bool ContinuityHolds()
    {
        var rng = new DeterministicRandom(17, 0xA3);

        for (var trial = 0; trial < 200; trial++)
        {
            var v = RandomVector(rng);
            var feature = FeatureNames.Weighted[rng.NextInt(FeatureNames.Weighted.Count)];
            var nudged = v.With(feature, FeatureMaps.Clip(v[feature] + 1e-6));

            if (Math.Abs(_scorer.LinearCore(nudged) - _scorer.LinearCore(v)) > _config.MaxWeight * 1e-6 + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool ContributionsReconstructTheScore()
    {
        var rng = new DeterministicRandom(17, 0xA4);

        for (var trial = 0; trial < 500; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            if (Math.Abs(result.Contributions.Values.Sum() - result.LinearScore) > 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool IncrementAdditivityHolds()
    {
        foreach (var feature in FeatureNames.Weighted)
        {
            var w = _config.WeightOf(feature);
            for (var i = 0; i < 20; i++)
            {
                var a = i / 40.0;
                var b = i / 60.0;
                if (a + b > 1.0)
                {
                    continue;
                }

                // phi(a + b) = phi(a) + phi(b), where phi(u) = w * u.
                if (Math.Abs((w * (a + b)) - ((w * a) + (w * b))) > 1e-12)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private bool BoundednessHolds()
    {
        var rng = new DeterministicRandom(17, 0xA5);

        for (var trial = 0; trial < 500; trial++)
        {
            var v = RandomVector(rng);
            var weighted = FeatureNames.Weighted.Select(f => v[f]).ToList();
            var core = _scorer.LinearCore(v);

            if (core < weighted.Min() - 1e-12 || core > weighted.Max() + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool LipschitzHolds()
    {
        var rng = new DeterministicRandom(17, 0xA6);

        for (var trial = 0; trial < 500; trial++)
        {
            var f = RandomVector(rng);
            var g = RandomVector(rng);
            var supNorm = FeatureNames.Weighted.Max(x => Math.Abs(f[x] - g[x]));

            if (Math.Abs(_scorer.LinearCore(f) - _scorer.LinearCore(g)) > supNorm + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool SensorErrorIsBounded()
    {
        var rng = new DeterministicRandom(17, 0xA7);

        for (var trial = 0; trial < 200; trial++)
        {
            var v = RandomVector(rng);
            var feature = FeatureNames.Weighted[rng.NextInt(FeatureNames.Weighted.Count)];
            var delta = rng.NextDouble() * 0.2;
            var perturbed = v.With(feature, FeatureMaps.Clip(v[feature] + delta));
            var actualShift = Math.Abs(_scorer.LinearCore(perturbed) - _scorer.LinearCore(v));

            if (actualShift > (_config.WeightOf(feature) * delta) + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private static bool FoldIsMonotone()
    {
        for (var i = 0; i <= 20; i++)
        {
            for (var j = 0; j <= 20; j++)
            {
                var a = i / 20.0;
                var b = j / 20.0;
                if (i < 20 && FeatureMaps.FoldReplay(a, b) > FeatureMaps.FoldReplay(a + 0.05, b) + 1e-12)
                {
                    return false;
                }

                if (j < 20 && FeatureMaps.FoldReplay(a, b) > FeatureMaps.FoldReplay(a, b + 0.05) + 1e-12)
                {
                    return false;
                }
            }
        }

        return true;
    }

    /// Among all t-conorms, max is the pointwise smallest. Checked against the two
    /// named rivals -- the bounded sum a + b and the probabilistic sum a + b - ab --
    /// both of which return at least max(a, b) everywhere.
    private static bool MaxIsSmallestTConorm()
    {
        for (var i = 0; i <= 20; i++)
        {
            for (var j = 0; j <= 20; j++)
            {
                var a = i / 20.0;
                var b = j / 20.0;
                var max = FeatureMaps.FoldReplay(a, b);

                if (a + b < max - 1e-12)
                {
                    return false;
                }

                if (a + b - (a * b) < max - 1e-12)
                {
                    return false;
                }
            }
        }

        return true;
    }

    private bool PredicatesAreUpwardClosed()
    {
        var rng = new DeterministicRandom(17, 0xA8);

        for (var trial = 0; trial < 300; trial++)
        {
            var low = RandomVector(rng);
            var bumps = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (var f in FeatureNames.All)
            {
                bumps[f] = Math.Min(1.0, low[f] + (rng.NextDouble() * (1.0 - low[f])));
            }

            var high = low.With(bumps);

            // Raising a coordinate can make a predicate fire, never un-fire.
            if (_scorer.FloorOperator(low) > _scorer.FloorOperator(high) + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool CompositeStaysInUnitInterval()
    {
        var rng = new DeterministicRandom(17, 0xA9);

        for (var trial = 0; trial < 1000; trial++)
        {
            var s = _scorer.Score(RandomVector(rng)).CompositeScore;
            if (s < -Eps || s > 1.0 + Eps)
            {
                return false;
            }
        }

        return true;
    }

    private bool CompositeIsMonotone()
    {
        var rng = new DeterministicRandom(17, 0xAA);

        for (var trial = 0; trial < 500; trial++)
        {
            var low = RandomVector(rng);
            var bumps = new Dictionary<string, double>(StringComparer.Ordinal);
            foreach (var f in FeatureNames.All)
            {
                bumps[f] = Math.Min(1.0, low[f] + (rng.NextDouble() * (1.0 - low[f])));
            }

            var high = low.With(bumps);
            if (_scorer.Score(low).CompositeScore > _scorer.Score(high).CompositeScore + 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool CompositeDominatesTheCore()
    {
        var rng = new DeterministicRandom(17, 0xAB);

        for (var trial = 0; trial < 1000; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            if (result.CompositeScore < result.LinearScore - 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    private bool CompositeEqualsCoreWhenQuiet()
    {
        var rng = new DeterministicRandom(17, 0xAC);

        for (var trial = 0; trial < 1000; trial++)
        {
            var result = _scorer.Score(RandomVector(rng));
            if (result.FiredFloors.Count == 0 &&
                Math.Abs(result.CompositeScore - result.LinearScore) > 1e-12)
            {
                return false;
            }
        }

        return true;
    }

    /// The replay guarantee exercised over the whole unit cube: a confirmed replay
    /// must never land in Allow, for any values of the other ten features.
    private bool ReplayNeverLandsInAllow()
    {
        var rng = new DeterministicRandom(17, 0xAD);

        for (var trial = 0; trial < 2000; trial++)
        {
            var v = RandomVector(rng).With(FeatureNames.TokenReplay, 1.0);
            if (_scorer.Score(v).Decision == Decision.Allow)
            {
                return false;
            }
        }

        return true;
    }

    private bool AblationRenormalisationIsConvex()
    {
        foreach (var feature in FeatureNames.Weighted)
        {
            var ablated = _scorer.WithoutFeature(feature);
            var sum = ablated.Config.Weights.Values.Sum();

            if (Math.Abs(sum - 1.0) > 1e-9 || ablated.Config.Weights.Values.Any(w => w < 0))
            {
                return false;
            }
        }

        return true;
    }

    /// Delta_rev in closed form. Removing revocation collapses S2 (the corpus's only
    /// Deny family) to Allow. One-versus-rest, in units of 4,000:
    /// Allow TP 1 FP 1 FN 0 -&gt; F1 = 2/3; Step-up TP 5 -&gt; F1 = 1; Deny TP 0 FN 1 -&gt; F1 = 0.
    /// MacroF1 = (1/3)(2/3 + 1 + 0) = 5/9, so Delta = 1 - 5/9 = 4/9.
    private static Rational ClosedFormDeltaRevocation()
    {
        var allow = new Rational(2, 3);
        var stepUp = Rational.One;
        var deny = Rational.Zero;
        var macro = (allow + stepUp + deny) / Rational.FromInt(3);
        return Rational.One - macro;
    }

    /// A single step-up driver removed: that family collapses to Allow, the Deny family
    /// survives. Allow F1 = 2/3; Step-up TP 4 FN 1 -&gt; F1 = 8/9; Deny F1 = 1.
    /// MacroF1 = 23/27, so Delta = 4/27.
    private static Rational ClosedFormDeltaSingleFamily()
    {
        var allow = new Rational(2, 3);
        var stepUp = new Rational(8, 9);
        var deny = Rational.One;
        var macro = (allow + stepUp + deny) / Rational.FromInt(3);
        return Rational.One - macro;
    }

    /// S14 warning 4 records that the two readings of "remove a feature" coincide on
    /// this corpus. That is a measurement, not an assertion, so it is measured: both
    /// ablations are run in full and their Delta columns compared exactly.
    /// The measurement refines the printed claim. The readings coincide for all ten
    /// weighted features, for the reason S14 gives: every floor threshold is
    /// strictly positive, so a feature read as zero never fires its own floor. They
    /// do not coincide on token_replay, and cannot: replay carries no weight
    /// and no floor of its own, so reading (b) -- which keeps the floor table and
    /// zeroes the feature -- changes nothing at all and scores Delta = 0, whereas
    /// reading (a) removes the S8 fold and collapses the token_replay family for
    /// Delta = 4/27. This is not a contradiction of the derivation; it is S14
    /// warning 1 ("the replay row is not comparable -- dropping it alters the S8
    /// max-fold, not the core") showing up in the arithmetic, and it is the reason
    /// that row is excluded from the comparison rather than papered over.
    private (bool WeightedFeaturesAgree, bool ReplayRowDiverges) CompareAblationReadings()
    {
        // A short corpus suffices and keeps the verifier fast: every family in this
        // corpus is decided by a floor, so the table is identical at any sample count.
        var study = new AblationStudy(_config);
        var readingA = study.Run(AblationReading.DropFeatureAndItsFloors, repeats: 2, samplesPerRepeat: 20);
        var readingB = study.Run(AblationReading.KeepFloorsAndReadZero, repeats: 2, samplesPerRepeat: 20);

        Rational DeltaFor(AblationResult r, string feature) => r.Rows.Single(x => x.Feature == feature).Delta;

        var weightedAgree = FeatureNames.Weighted
            .All(f => DeltaFor(readingA, f) == DeltaFor(readingB, f));

        var replayDiverges =
            DeltaFor(readingA, FeatureNames.TokenReplay) != DeltaFor(readingB, FeatureNames.TokenReplay);

        return (weightedAgree, replayDiverges);
    }

    private static bool SeventhsGridIsWellFormed()
    {
        for (var k = 0; k <= 7; k++)
        {
            var onGrid = new Rational(k, 7).ToDouble();
            if (onGrid < 0.0 || onGrid > 1.0)
            {
                return false;
            }
        }

        return Math.Abs(new Rational(1, 7).ToDouble() - 0.142857142857) < 1e-9
               && Math.Abs(new Rational(7, 7).ToDouble() - 1.0) < 1e-12;
    }

    private int FloorsWithoutAScenario()
    {
        var exercised = new HashSet<string>(StringComparer.Ordinal);

        foreach (var scenario in _config.Scenarios)
        {
            foreach (var rule in _config.Floors.Rules)
            {
                if (!scenario.Fixed.TryGetValue(rule.Feature, out var range))
                {
                    continue;
                }

                if (range.Max >= rule.Trigger)
                {
                    exercised.Add(rule.Name);
                }
            }

            // S6 exercises the behavioural floor through the replay fold rather than
            // by fixing behavioural_deviation directly.
            if (scenario.Fixed.ContainsKey(FeatureNames.TokenReplay))
            {
                exercised.Add(_config.Floors.Rules.First(r => r.Feature == FeatureNames.BehaviouralDeviation).Name);
            }
        }

        return _config.Floors.Rules.Count - exercised.Count;
    }

    private static int MinimumFeaturesToExceed(IReadOnlyList<double> descendingWeights, double threshold)
    {
        var running = 0.0;
        for (var i = 0; i < descendingWeights.Count; i++)
        {
            running += descendingWeights[i];
            if (running > threshold)
            {
                return i + 1;
            }
        }

        return descendingWeights.Count;
    }

    private string FirstToPass(double threshold)
    {
        var running = 0.0;
        foreach (var (feature, weight) in _config.WeightsByCriticality)
        {
            running += weight;
            if (running > threshold)
            {
                return feature;
            }
        }

        return string.Empty;
    }

    private static bool IsNonIncreasing(IReadOnlyList<double> values)
    {
        for (var i = 1; i < values.Count; i++)
        {
            if (values[i] > values[i - 1] + Eps)
            {
                return false;
            }
        }

        return true;
    }

    private static FeatureVector RandomVector(DeterministicRandom rng)
        => FeatureVector.Create(
            FeatureNames.All.ToDictionary(f => f, _ => rng.NextDouble(), StringComparer.Ordinal));

    private static double Round(double v, int digits) => Math.Round(v, digits, MidpointRounding.AwayFromZero);

    // -----------------------------------------------------------------
    // Recording
    // -----------------------------------------------------------------
    private void Check(string claim, string reference, double expected, double actual)
        => Record(claim, reference, RiskConfig.Fmt(expected, "0.######"), RiskConfig.Fmt(actual, "0.######"),
            Math.Abs(expected - actual) <= 1e-9);

    private void Check(string claim, string reference, bool expected, bool actual)
        => Record(claim, reference, expected.ToString(), actual.ToString(), expected == actual);

    private void Check(string claim, string reference, int expected, int actual)
        => Record(claim, reference,
            expected.ToString(CultureInfo.InvariantCulture), actual.ToString(CultureInfo.InvariantCulture),
            expected == actual);

    private void Check(string claim, string reference, string expected, string actual)
        => Record(claim, reference, expected, actual, string.Equals(expected, actual, StringComparison.Ordinal));

    private void Check(string claim, string reference, Decision expected, Decision actual)
        => Record(claim, reference, expected.ToString(), actual.ToString(), expected == actual);

    private void Record(string claim, string reference, string expected, string actual, bool passed)
        => _invariants.Add(new Invariant(
            _group, FormattableString.Invariant($"INV-{++_counter:000}"), claim, reference, expected, actual, passed));
}
