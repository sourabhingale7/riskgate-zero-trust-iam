using System.Collections.ObjectModel;
using System.Globalization;

namespace RiskGate.Core.Configuration;

/// <summary>
/// The three treatments of ISO 31000 as realised by RiskGate (Derivation §2, §3).
/// </summary>
public enum Decision
{
    /// <summary>S &lt;= theta_low.</summary>
    Allow = 0,

    /// <summary>theta_low &lt; S &lt;= theta_high  "not sure, prove it".</summary>
    StepUp = 1,

    /// <summary>S &gt; theta_high.</summary>
    Deny = 2,
}

/// <summary>Effect a floor rule imposes when its predicate fires.</summary>
public enum FloorEffect
{
    StepUp = 0,
    Deny = 1,
}

/// <summary>
/// Canonical feature identifiers. The eleven observable signals of Derivation §1,
/// split into six PKI signals and five contextual ones.
/// </summary>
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

    /// <summary>All eleven features, in the canonical order of Derivation §4.10.</summary>
    public static readonly ReadOnlyCollection<string> All = new(new[]
    {
        RevocationStatus, CertExpiry, IssuerTrust, KeyStrength, KeyUsageCompliance, CertAge,
        DeviceCompliance, NetworkClass, TimeOfDay, BehaviouralDeviation, TokenReplay,
    });

    /// <summary>The six PKI signals  I_PKI, |I_PKI| = 6 (Derivation §1).</summary>
    public static readonly ReadOnlyCollection<string> Pki = new(new[]
    {
        RevocationStatus, CertExpiry, IssuerTrust, KeyStrength, KeyUsageCompliance, CertAge,
    });

    /// <summary>The five contextual signals  I_ctx, |I_ctx| = 5 (Derivation §1).</summary>
    public static readonly ReadOnlyCollection<string> Contextual = new(new[]
    {
        DeviceCompliance, NetworkClass, TimeOfDay, BehaviouralDeviation, TokenReplay,
    });

    /// <summary>
    /// The ten weighted features  replay is absent, folded into behaviour by §8.
    /// Ordered by criticality (Derivation §18), which is also the order of Table 4.
    /// </summary>
    public static readonly ReadOnlyCollection<string> Weighted = new(new[]
    {
        RevocationStatus, CertExpiry, DeviceCompliance, BehaviouralDeviation, IssuerTrust,
        NetworkClass, KeyStrength, KeyUsageCompliance, CertAge, TimeOfDay,
    });

    public static bool IsKnown(string name) => All.Contains(name);

    public static bool IsPki(string name) => Pki.Contains(name);
}

/// <summary>Decision thresholds and the floor offset  Derivation §10, §19.</summary>
public sealed record ThresholdConfig(double AllowMax, double StepUpMax, double Epsilon)
{
    /// <summary>theta_low.</summary>
    public double ThetaLow => AllowMax;

    /// <summary>theta_high.</summary>
    public double ThetaHigh => StepUpMax;

    /// <summary>phi_S = theta_low + epsilon = 0.31.</summary>
    public double StepUpFloorValue => ThetaLow + Epsilon;

    /// <summary>phi_D = theta_high + epsilon = 0.66.</summary>
    public double DenyFloorValue => ThetaHigh + Epsilon;

    /// <summary>
    /// The admissible range for epsilon collected from R1–R4 (Derivation §10):
    /// 0 &lt; epsilon &lt;= min(theta_high - theta_low, 1 - theta_high).
    /// </summary>
    public double EpsilonUpperBound => Math.Min(ThetaHigh - ThetaLow, 1.0 - ThetaHigh);
}

/// <summary>A single Stage-2 override floor rule  Derivation §9.4.</summary>
public sealed record FloorRule(
    string Name,
    string Feature,
    double Trigger,
    double Floor,
    FloorEffect Effect,
    bool RequiresCompanion,
    string Derivation)
{
    /// <summary>
    /// Every predicate has the form f_i(x) &gt;= t_i, defining an upward-closed
    /// region (Derivation §9.2). Raising a coordinate can make a predicate fire,
    /// never un-fire  which is what makes Phi monotone (Theorem 2(ii)).
    /// </summary>
    public bool FiresOn(double featureValue) => featureValue >= Trigger;
}

/// <summary>The floor operator's configuration  nine rules plus the companion constant tau.</summary>
public sealed record FloorConfig(double CompanionTau, ReadOnlyCollection<FloorRule> Rules)
{
    public int DenyRuleCount => Rules.Count(r => r.Effect == FloorEffect.Deny);

    public int StepUpRuleCount => Rules.Count(r => r.Effect == FloorEffect.StepUp);

    public FloorRule this[string name] =>
        Rules.FirstOrDefault(r => r.Name == name)
        ?? throw new RiskConfigException($"No floor rule named '{name}'.");
}

/// <summary>Key-strength map constants  Derivation §4.3.</summary>
public sealed record KeyStrengthConfig(
    double SigmaMin,
    double SigmaFail,
    ReadOnlyDictionary<string, double> AlgorithmBits)
{
    /// <summary>sigma_min - sigma_fail = 32 bits.</summary>
    public double Span => SigmaMin - SigmaFail;
}

/// <summary>Time-of-day map constants  Derivation §4.6.</summary>
public sealed record TimeOfDayConfig(
    int BusinessHoursStart,
    int BusinessHoursEnd,
    double NormaliserHours,
    double AttainableMax);

/// <summary>All feature-map constants and ordinal ladders.</summary>
public sealed record FeatureConfig(
    double ExpiryReferenceHours,
    KeyStrengthConfig KeyStrength,
    TimeOfDayConfig TimeOfDay,
    ReadOnlyDictionary<string, double> IssuerTrustLevels,
    ReadOnlyDictionary<string, double> NetworkClassLevels,
    ReadOnlyDictionary<string, double> KeyUsageLevels,
    ReadOnlyDictionary<string, double> RevocationLevels);

/// <summary>
/// Which feature space the probabilistic comparator consumes.
/// <para>
/// The thesis says Naive Bayes is fitted "on the same features" (§5.5, §6.3). That
/// admits two readings, and the difference is real rather than cosmetic:
/// </para>
/// <list type="bullet">
///   <item><b>ElevenRaw</b>  the eleven signals the engine observes, with
///   behavioural drift and token replay as separate inputs. This is the comparator
///   seeing everything the Policy Engine sees.</item>
///   <item><b>TenFolded</b>  the ten features the RiskGate <i>core</i> actually
///   weights, with replay already folded into behaviour by §8. This is the reading
///   Theorem 4 compares against, since Theorem 4 is a statement about the core.</item>
/// </list>
/// </summary>
public enum NaiveBayesFeatureSpace
{
    /// <summary>All eleven signals of §1, replay carried separately.</summary>
    ElevenRaw = 0,

    /// <summary>The ten weighted features of §7, replay folded into behaviour by §8.</summary>
    TenFolded = 1,
}

/// <summary>Naive-Bayes comparator fitting parameters  Derivation §13, §23.4.</summary>
public sealed record NaiveBayesConfig(
    int TrainingSeed,
    int TrainingSamplesPerFamily,
    double VarianceFloor,
    NaiveBayesFeatureSpace FeatureSpace);

/// <summary>Replay-study protocol  Derivation §24.</summary>
public sealed record ReplayStudyConfig(int TrialsPerVector, ReadOnlyCollection<string> Vectors)
{
    public int TotalTrials => TrialsPerVector * Vectors.Count;
}

/// <summary>Latency-study protocol  Derivation §26.3.</summary>
public sealed record LatencyStudyConfig(int Iterations, int WarmupIterations);

/// <summary>Evaluation protocol constants  Derivation §21; Thesis §3.6.</summary>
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
    /// <summary>80 x 50 = 4,000 decisions per scenario family.</summary>
    public int DecisionsPerFamily => SamplesPerRepeat * Repeats;
}

/// <summary>An inclusive sampling range for one feature within a scenario.</summary>
public sealed record SamplingRange(double Min, double Max)
{
    public bool IsPoint => Math.Abs(Max - Min) < 1e-12;

    public override string ToString() =>
        FormattableString.Invariant($"[{Min:0.####}, {Max:0.####}]");
}

/// <summary>One scenario family  Derivation §22.1; Thesis §3.3, Scenario Specifications appendix.</summary>
public sealed record ScenarioDefinition(
    string Id,
    string Name,
    Decision Expected,
    string Exercises,
    ReadOnlyDictionary<string, SamplingRange> Fixed);

/// <summary>Supplementary (never-merged) scenario candidates  Derivation §26.1.</summary>
public sealed record SupplementaryScenarioConfig(
    bool Enabled,
    ReadOnlyCollection<ScenarioDefinition> Scenarios);

/// <summary>Static RBAC comparator configuration  Derivation §23.5.</summary>
public sealed record RbacConfig(string RequiredRole, bool RolePresentInEveryScenario);

/// <summary>CAEP audit envelope configuration  Thesis §5.7.</summary>
public sealed record AuditConfig(
    string Format,
    string HashAlgorithm,
    bool Chain,
    bool EmitContributions,
    bool EmitFiredFloors,
    string LogPath);

/// <summary>
/// The complete, validated RiskGate configuration: the in-memory image of
/// config/risk_config.yaml. Immutable once constructed.
/// </summary>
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

    /// <summary>The ten weights w_i, Sum w_i = 1, w_i &gt;= 0 (Theorem 1).</summary>
    public ReadOnlyDictionary<string, double> Weights { get; }

    public FeatureConfig Features { get; }

    public FloorConfig Floors { get; }

    public EvaluationConfig Evaluation { get; }

    public ReadOnlyCollection<ScenarioDefinition> Scenarios { get; }

    public SupplementaryScenarioConfig SupplementaryScenarios { get; }

    public RbacConfig Rbac { get; }

    public AuditConfig Audit { get; }

    /// <summary>Where this configuration was loaded from (path, or the embedded resource marker).</summary>
    public string Source { get; }

    /// <summary>Weight of a feature, or 0 for token_replay which carries none (§8).</summary>
    public double WeightOf(string feature) =>
        Weights.TryGetValue(feature, out var w) ? w : 0.0;

    /// <summary>max_j w_j  0.33, the revocation weight (Theorem 3).</summary>
    public double MaxWeight => Weights.Values.Max();

    /// <summary>Sum over the six PKI features  C6 requires this to exceed 0.50.</summary>
    public double PkiWeightMass =>
        Weights.Where(kv => FeatureNames.IsPki(kv.Key)).Sum(kv => kv.Value);

    /// <summary>Weights in descending order  the criticality ladder of §12.</summary>
    public IReadOnlyList<KeyValuePair<string, double>> WeightsByCriticality =>
        FeatureNames.Weighted.Select(f => new KeyValuePair<string, double>(f, Weights[f])).ToList();

    public ScenarioDefinition Scenario(string idOrName) =>
        Scenarios.FirstOrDefault(s =>
            string.Equals(s.Id, idOrName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(s.Name, idOrName, StringComparison.OrdinalIgnoreCase))
        ?? throw new RiskConfigException($"No scenario '{idOrName}'.");

    /// <summary>
    /// Floor rules that read <paramref name="feature"/>. Expiry returns two
    /// (§9.4 "the expiry pair"); every other feature returns at most one.
    /// </summary>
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

    /// <summary>Formats a double the way the derivation prints it  invariant culture, no locale commas.</summary>
    public static string Fmt(double value, string format = "0.####") =>
        value.ToString(format, CultureInfo.InvariantCulture);
}

/// <summary>Raised when the configuration is missing, malformed, or violates a proved invariant.</summary>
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
