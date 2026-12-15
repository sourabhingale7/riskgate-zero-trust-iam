using System.Collections.ObjectModel;
using System.Globalization;

namespace RiskGate.Core.Configuration;

/// The three outcomes a risk decision can resolve to, ranked by the assurance they require.
public enum Decision
{
    /// S &lt;= theta_low.
    Allow = 0,

    /// theta_low &lt; S &lt;= theta_high  "not sure, prove it".
    StepUp = 1,

    /// S &gt; theta_high.
    Deny = 2,
}

/// Effect a floor rule imposes when its predicate fires.
public enum FloorEffect
{
    StepUp = 0,
    Deny = 1,
}

/// Canonical feature identifiers: the eleven observable signals the engine consumes,
/// split into six PKI signals and five contextual ones.
public static class FeatureNames
{
    public const string RevocationStatus = "revocation_status";
    public const string CertExpiry = "cert_expiry";
    public const string IssuerTrust = "issuer_trust";
    public const string KeyStrength = "key_strength";
    public const string KeyUsageCompliance = "key_usage_compliance";
    public const string CertAge = "cert_age";
    public const string DeviceCompliance = "device_compliance";
    public const string NetworkClass = "network_class";
    public const string TimeOfDay = "time_of_day";
    public const string BehaviouralDeviation = "behavioural_deviation";
    public const string TokenReplay = "token_replay";

    /// All eleven features, in canonical order.
    public static readonly ReadOnlyCollection<string> All = new(new[]
    {
        RevocationStatus, CertExpiry, IssuerTrust, KeyStrength, KeyUsageCompliance, CertAge,
        DeviceCompliance, NetworkClass, TimeOfDay, BehaviouralDeviation, TokenReplay,
    });

    /// The six PKI-derived signals.
    public static readonly ReadOnlyCollection<string> Pki = new(new[]
    {
        RevocationStatus, CertExpiry, IssuerTrust, KeyStrength, KeyUsageCompliance, CertAge,
    });

    /// The five contextual signals.
    public static readonly ReadOnlyCollection<string> Contextual = new(new[]
    {
        DeviceCompliance, NetworkClass, TimeOfDay, BehaviouralDeviation, TokenReplay,
    });

    /// The ten weighted features. Token replay is absent here: it carries no independent
    /// weight and is folded into behavioural deviation instead. Ordered by criticality.
    public static readonly ReadOnlyCollection<string> Weighted = new(new[]
    {
        RevocationStatus, CertExpiry, DeviceCompliance, BehaviouralDeviation, IssuerTrust,
        NetworkClass, KeyStrength, KeyUsageCompliance, CertAge, TimeOfDay,
    });

    public static bool IsKnown(string name) => All.Contains(name);

    public static bool IsPki(string name) => Pki.Contains(name);
}

/// Decision thresholds and the floor offset.
public sealed record ThresholdConfig(double AllowMax, double StepUpMax, double Epsilon)
{
    /// theta_low.
    public double ThetaLow => AllowMax;

    /// theta_high.
    public double ThetaHigh => StepUpMax;

    /// phi_S = theta_low + epsilon = 0.31.
    public double StepUpFloorValue => ThetaLow + Epsilon;

    /// phi_D = theta_high + epsilon = 0.66.
    public double DenyFloorValue => ThetaHigh + Epsilon;

    /// The admissible range for epsilon, so that a floor value always lands strictly
    /// inside its intended band: 0 &lt; epsilon &lt;= min(theta_high - theta_low, 1 - theta_high).
    public double EpsilonUpperBound => Math.Min(ThetaHigh - ThetaLow, 1.0 - ThetaHigh);
}

/// A single Stage-2 override floor rule.
public sealed record FloorRule(
    string Name,
    string Feature,
    double Trigger,
    double Floor,
    FloorEffect Effect,
    bool RequiresCompanion,
    string Derivation)
{
    /// Every predicate has the form f_i(x) &gt;= t_i, defining an upward-closed region:
    /// raising a coordinate can make it fire, never un-fire. That monotonicity is what
    /// keeps the floor operator safe -- more evidence of risk can only raise the score,
    /// never lower it.
    public bool FiresOn(double featureValue) => featureValue >= Trigger;
}

/// The floor operator's configuration -- nine rules plus the companion constant tau.
public sealed record FloorConfig(double CompanionTau, ReadOnlyCollection<FloorRule> Rules)
{
    public int DenyRuleCount => Rules.Count(r => r.Effect == FloorEffect.Deny);

    public int StepUpRuleCount => Rules.Count(r => r.Effect == FloorEffect.StepUp);

    public FloorRule this[string name] =>
        Rules.FirstOrDefault(r => r.Name == name)
        ?? throw new RiskConfigException($"No floor rule named '{name}'.");
}

/// Key-strength map constants.
public sealed record KeyStrengthConfig(
    double SigmaMin,
    double SigmaFail,
    ReadOnlyDictionary<string, double> AlgorithmBits)
{
    /// sigma_min - sigma_fail = 32 bits.
    public double Span => SigmaMin - SigmaFail;
}

/// Time-of-day map constants.
public sealed record TimeOfDayConfig(
    int BusinessHoursStart,
    int BusinessHoursEnd,
    double NormaliserHours,
    double AttainableMax);

/// All feature-map constants and ordinal ladders.
public sealed record FeatureConfig(
    double ExpiryReferenceHours,
    KeyStrengthConfig KeyStrength,
    TimeOfDayConfig TimeOfDay,
    ReadOnlyDictionary<string, double> IssuerTrustLevels,
    ReadOnlyDictionary<string, double> NetworkClassLevels,
    ReadOnlyDictionary<string, double> KeyUsageLevels,
    ReadOnlyDictionary<string, double> RevocationLevels);

/// Which feature space the probabilistic comparator consumes.
/// "Fitted on the same features" admits two readings, and the difference is real
/// rather than cosmetic:
///   - ElevenRaw -- the eleven signals the engine observes, with
///   behavioural drift and token replay as separate inputs. This is the comparator
///   seeing everything the Policy Engine sees.
///   - TenFolded -- the ten features the RiskGate core actually
///   weights, with replay already folded into behavioural deviation. This is the
///   reading the core-versus-comparator equivalence result compares against, since
///   that result is a statement about the core.
public enum NaiveBayesFeatureSpace
{
    /// All eleven signals, replay carried separately.
    ElevenRaw = 0,

    /// The ten weighted features, replay folded into behavioural deviation.
    TenFolded = 1,
}

/// Naive-Bayes comparator fitting parameters.
public sealed record NaiveBayesConfig(
    int TrainingSeed,
    int TrainingSamplesPerFamily,
    double VarianceFloor,
    NaiveBayesFeatureSpace FeatureSpace);

/// Replay-study protocol.
public sealed record ReplayStudyConfig(int TrialsPerVector, ReadOnlyCollection<string> Vectors)
{
    public int TotalTrials => TrialsPerVector * Vectors.Count;
}

/// Latency-study protocol.
public sealed record LatencyStudyConfig(int Iterations, int WarmupIterations);

/// Evaluation protocol constants.
public sealed record EvaluationConfig(
    int Seed,
    int SamplesPerRepeat,
    int Repeats,
    int BootstrapResamples,
    double ConfidenceLevel,
    double NominalMin,
    double NominalMax,
    double NominalDesignBound,
    ReplayStudyConfig ReplayStudy,
    LatencyStudyConfig LatencyStudy,
    NaiveBayesConfig NaiveBayes)
{
    /// 80 x 50 = 4,000 decisions per scenario family.
    public int DecisionsPerFamily => SamplesPerRepeat * Repeats;
}

/// An inclusive sampling range for one feature within a scenario.
public sealed record SamplingRange(double Min, double Max)
{
    public bool IsPoint => Math.Abs(Max - Min) < 1e-12;

    public override string ToString() =>
        FormattableString.Invariant($"[{Min:0.####}, {Max:0.####}]");
}

/// One scenario family.
public sealed record ScenarioDefinition(
    string Id,
    string Name,
    Decision Expected,
    string Exercises,
    ReadOnlyDictionary<string, SamplingRange> Fixed);

/// Supplementary (never-merged) scenario candidates.
public sealed record SupplementaryScenarioConfig(
    bool Enabled,
    ReadOnlyCollection<ScenarioDefinition> Scenarios);

/// Static RBAC comparator configuration.
public sealed record RbacConfig(string RequiredRole, bool RolePresentInEveryScenario);

/// CAEP audit envelope configuration.
public sealed record AuditConfig(
    string Format,
    string HashAlgorithm,
    bool Chain,
    bool EmitContributions,
    bool EmitFiredFloors,
    string LogPath);

/// The complete, validated RiskGate configuration: the in-memory image of
/// config/risk_config.yaml. Immutable once constructed.
public sealed class RiskConfig
{
    internal RiskConfig(
        int schemaVersion,
        int derivationVersion,
        int thesisVersion,
        ThresholdConfig thresholds,
        ReadOnlyDictionary<string, double> weights,
        FeatureConfig features,
        FloorConfig floors,
        EvaluationConfig evaluation,
        ReadOnlyCollection<ScenarioDefinition> scenarios,
        SupplementaryScenarioConfig supplementaryScenarios,
        RbacConfig rbac,
        AuditConfig audit,
        string source)
    {
        SchemaVersion = schemaVersion;
        DerivationVersion = derivationVersion;
        ThesisVersion = thesisVersion;
        Thresholds = thresholds;
        Weights = weights;
        Features = features;
        Floors = floors;
        Evaluation = evaluation;
        Scenarios = scenarios;
        SupplementaryScenarios = supplementaryScenarios;
        Rbac = rbac;
        Audit = audit;
        Source = source;
    }

    public int SchemaVersion { get; }

    public int DerivationVersion { get; }

    public int ThesisVersion { get; }

    public ThresholdConfig Thresholds { get; }

    /// The ten weights w_i: non-negative and summing to 1, so the linear core is a
    /// convex combination of per-feature risk.
    public ReadOnlyDictionary<string, double> Weights { get; }

    public FeatureConfig Features { get; }

    public FloorConfig Floors { get; }

    public EvaluationConfig Evaluation { get; }

    public ReadOnlyCollection<ScenarioDefinition> Scenarios { get; }

    public SupplementaryScenarioConfig SupplementaryScenarios { get; }

    public RbacConfig Rbac { get; }

    public AuditConfig Audit { get; }

    /// Where this configuration was loaded from (path, or the embedded resource marker).
    public string Source { get; }

    /// Weight of a feature, or 0 for token_replay, which carries no independent weight.
    public double WeightOf(string feature) =>
        Weights.TryGetValue(feature, out var w) ? w : 0.0;

    /// max_j w_j -- 0.33, the revocation weight. The largest single weight in the
    /// model, and the reason a convex combination alone cannot give any one feature
    /// deny authority on its own.
    public double MaxWeight => Weights.Values.Max();

    /// Sum over the six PKI features. Expected to exceed 0.50, reflecting that
    /// certificate lifecycle state should dominate the score.
    public double PkiWeightMass =>
        Weights.Where(kv => FeatureNames.IsPki(kv.Key)).Sum(kv => kv.Value);

    /// Weights in descending order of criticality.
    public IReadOnlyList<KeyValuePair<string, double>> WeightsByCriticality =>
        FeatureNames.Weighted.Select(f => new KeyValuePair<string, double>(f, Weights[f])).ToList();

    public ScenarioDefinition Scenario(string idOrName) =>
        Scenarios.FirstOrDefault(s =>
            string.Equals(s.Id, idOrName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(s.Name, idOrName, StringComparison.OrdinalIgnoreCase))
        ?? throw new RiskConfigException($"No scenario '{idOrName}'.");

    /// Floor rules that read feature. Expiry returns two -- a
    /// step-up floor for near-expiry and a deny floor for outright expiry; every
    /// other feature returns at most one.
    public IReadOnlyList<FloorRule> FloorsReading(string feature) =>
        Floors.Rules.Where(r => r.Feature == feature).ToList();

    public override string ToString()
    {
        var versions = FormattableString.Invariant(
            $"schema {SchemaVersion}, derivation v{DerivationVersion}, thesis v{ThesisVersion}");
        var bands = FormattableString.Invariant(
            $"theta=({Thresholds.ThetaLow}, {Thresholds.ThetaHigh}), eps={Thresholds.Epsilon}");
        var shape = FormattableString.Invariant(
            $"{Weights.Count} weights, {Floors.Rules.Count} floors, {Scenarios.Count} scenarios");
        return $"RiskConfig({versions}, {bands}, {shape}, src={Source})";
    }

    /// Formats a double for display: invariant culture, no locale-specific thousands separators.
    public static string Fmt(double value, string format = "0.####") =>
        value.ToString(format, CultureInfo.InvariantCulture);
}

/// Raised when the configuration is missing, malformed, or violates a proved invariant.
public sealed class RiskConfigException : Exception
{
    public RiskConfigException(string message)
        : base(message)
    {
    }

    public RiskConfigException(string message, Exception inner)
        : base(message, inner)
    {
    }
}
