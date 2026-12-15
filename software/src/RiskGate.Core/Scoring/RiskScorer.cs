using System.Collections.ObjectModel;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;

namespace RiskGate.Core.Scoring;

/// The RiskGate scoring model: a convex linear core (Stage 1) followed by a
/// monotone override layer (Stage 2), banded into three answers.
/// Stage 1 is forced, not chosen. Five aggregation axioms -- unanimity,
/// monotonicity, continuity, additive attribution and increment additivity -- admit
/// exactly one aggregator: A(f) = Sum w_i f_i with Sum w_i = 1 and w_i &gt;= 0.
/// Anything else -- a product, a max, a kernel machine -- abandons one of those
/// requirements.
/// Stage 2 is necessary, not decorative. With this weight vector no single
/// feature can Deny alone through the core (max_j w_j = 0.33 &lt; 0.65 = theta_high),
/// and only revocation can even escape the Allow band alone. A weak RSA-1024 key
/// scores 0.06 and would be waved through; an expired certificate scores 0.17 and
/// would be waved through. The floors repair exactly that, and are provably safe:
/// they can only raise the score, they preserve monotonicity, and they are inert on
/// nominal traffic so the audit record is the plain weighted sum.
/// This class is immutable and thread-safe.
public sealed class RiskScorer
{
    private readonly RiskConfig _config;
    private readonly FeatureExtractor _extractor;
    private readonly string[] _weightedFeatures;
    private readonly double[] _weights;
    private readonly string? _ablatedFeature;
    private readonly bool _foldReplay;

    private RiskScorer(RiskConfig config, FeatureExtractor extractor, string? ablatedFeature)
    {
        _config = config;
        _extractor = extractor;
        _ablatedFeature = ablatedFeature;

        // Ablating token_replay does not remove a weight -- it removes the replay fold.
        // That is precisely why its ablation row is not directly comparable with the rest.
        _foldReplay = !string.Equals(ablatedFeature, FeatureNames.TokenReplay, StringComparison.Ordinal);

        // Only the features that still carry weight participate in the core. After an
        // ablation the surviving weights have already been renormalised to sum to one.
        _weightedFeatures = FeatureNames.Weighted.Where(config.Weights.ContainsKey).ToArray();
        _weights = _weightedFeatures.Select(config.WeightOf).ToArray();
    }

    public RiskScorer(RiskConfig config, FeatureExtractor extractor)
        : this(config, extractor, ablatedFeature: null)
    {
    }

    public RiskScorer(RiskConfig config)
        : this(config, new FeatureExtractor(config))
    {
    }

    public RiskScorer()
        : this(RiskConfigLoader.Default)
    {
    }

    public RiskConfig Config => _config;

    public FeatureExtractor Extractor => _extractor;

    // -----------------------------------------------------------------
    // Entry points
    // -----------------------------------------------------------------

    /// Scores a raw access request: extract, fold, score, floor, band.
    public ScoreResult Score(AccessRequest request) => Score(_extractor.Extract(request));

    /// Scores an already-normalised observation.
    /// The supplied vector carries behavioural_deviation as the raw
    /// drift value and token_replay separately; the replay fold is applied
    /// here so that a caller cannot accidentally bypass it.
    public ScoreResult Score(FeatureVector raw) => Score(raw, readAsZero: null);

    /// Scores an observation while treating one feature as zero after the
    /// replay fold has already been applied.
    /// The "after" matters and is easy to get wrong. Zeroing behavioural_deviation
    /// before the fold achieves nothing: a confirmed replay immediately folds
    /// the channel back up to 1 and the behavioural floor fires anyway, so the
    /// token_replay family would survive an ablation that was supposed to remove it.
    /// Zeroing after the fold is a statement about the value the core and the floors
    /// actually consume, which is the post-fold value.
    public ScoreResult ScoreWithFeatureReadAsZero(FeatureVector raw, string feature)
    {
        if (!FeatureNames.IsKnown(feature))
        {
            throw new ArgumentException($"Unknown feature '{feature}'.", nameof(feature));
        }

        return Score(raw, feature);
    }

    private ScoreResult Score(FeatureVector raw, string? readAsZero)
    {
        // -------- Fold replay into behaviour --------
        var folded = _foldReplay
            ? raw.With(
                FeatureNames.BehaviouralDeviation,
                FeatureMaps.FoldReplay(raw[FeatureNames.BehaviouralDeviation], raw[FeatureNames.TokenReplay]))
            : raw;

        if (readAsZero is not null)
        {
            folded = folded.With(readAsZero, 0.0);
        }

        // -------- Per-feature contributions and the linear core --------
        var contributions = new Dictionary<string, double>(StringComparer.Ordinal);
        var linear = 0.0;
        for (var i = 0; i < _weightedFeatures.Length; i++)
        {
            var c = _weights[i] * folded[_weightedFeatures[i]];
            contributions[_weightedFeatures[i]] = c;
            linear += c;
        }

        // S_lin is a convex combination of values in [0, 1], so it is in [0, 1].
        // Floating-point summation can leave dust outside the interval; remove it
        // without hiding a real violation, which the verifier checks separately.
        linear = FeatureMaps.Clip(linear);

        // -------- Evaluate the override floors --------
        var fired = EvaluateFloors(folded);
        var phi = fired.Count == 0 ? 0.0 : fired.Max(f => f.Floor);

        // -------- Composite score: the greater of the core and the floor --------
        var composite = FeatureMaps.Clip(Math.Max(linear, phi));

        // -------- Band the composite score into Allow / Step-up / Deny --------
        var decision = Band(composite, _config.Thresholds);

        return new ScoreResult(
            raw,
            folded,
            new ReadOnlyDictionary<string, double>(contributions),
            linear,
            phi,
            new ReadOnlyCollection<FiredFloor>(fired),
            composite,
            decision,
            _config.Thresholds);
    }

    /// S_lin(x) = Sum_{i=1..10} w_i f_i(x_i), evaluated on an already-folded vector.
    /// Exposed for the ablation and for the latency study's bare-arithmetic path.
    public double LinearCore(FeatureVector folded)
    {
        var linear = 0.0;
        for (var i = 0; i < _weightedFeatures.Length; i++)
        {
            linear += _weights[i] * folded[_weightedFeatures[i]];
        }

        return FeatureMaps.Clip(linear);
    }

    /// Phi(x) = max{phi_k : predicate c_k fires on x}, and 0 when none fire.
    public double FloorOperator(FeatureVector folded)
    {
        var fired = EvaluateFloors(folded);
        return fired.Count == 0 ? 0.0 : fired.Max(f => f.Floor);
    }

    private List<FiredFloor> EvaluateFloors(FeatureVector folded)
    {
        var fired = new List<FiredFloor>(capacity: 2);

        foreach (var rule in _config.Floors.Rules)
        {
            var value = folded[rule.Feature];
            if (!rule.FiresOn(value))
            {
                continue;
            }

            if (rule.RequiresCompanion && !HasCompanionSignal(folded, rule.Feature))
            {
                continue;
            }

            fired.Add(new FiredFloor(rule.Name, rule.Feature, rule.Trigger, value, rule.Floor, rule.Effect));
        }

        return fired;
    }

    /// The second clause of the issuer conjunction: exists j != issuer with f_j &gt;= tau.
    /// Evaluated over the ten weighted features. token_replay is excluded because
    /// it has already been folded into behavioural_deviation; counting it again would
    /// let one signal satisfy the companion clause twice.
    private bool HasCompanionSignal(FeatureVector folded, string self)
    {
        var tau = _config.Floors.CompanionTau;

        foreach (var feature in FeatureNames.Weighted)
        {
            if (string.Equals(feature, self, StringComparison.Ordinal))
            {
                continue;
            }

            if (folded[feature] >= tau)
            {
                return true;
            }
        }

        return false;
    }

    // -----------------------------------------------------------------
    // Banding the composite score
    // -----------------------------------------------------------------

    /// delta(x) = Allow if S &lt;= theta_low; Step-up if theta_low &lt; S &lt;= theta_high;
    /// Deny if S &gt; theta_high.
    public static Decision Band(double score, ThresholdConfig thresholds)
    {
        if (score <= thresholds.ThetaLow)
        {
            return Decision.Allow;
        }

        return score <= thresholds.ThetaHigh ? Decision.StepUp : Decision.Deny;
    }

    /// Bands a score using this scorer's configured thresholds.
    public Decision Band(double score) => Band(score, _config.Thresholds);

    // -----------------------------------------------------------------
    // Ablation support
    // -----------------------------------------------------------------

    /// Builds a scorer with feature feature removed: the feature
    /// and every floor predicate that reads it are dropped together, and the
    /// surviving weights are renormalised by dividing by (1 - w_j) so they sum to
    /// one again.
    /// Removing token_replay is a special case: it carries no weight, so nothing
    /// is renormalised; what changes is the replay max-fold, which is why its ablation
    /// row is not comparable with the others.
    public RiskScorer WithoutFeature(string feature)
    {
        if (!FeatureNames.IsKnown(feature))
        {
            throw new ArgumentException($"Unknown feature '{feature}'.", nameof(feature));
        }

        var removedWeight = _config.WeightOf(feature);
        if (removedWeight >= 1.0)
        {
            throw new InvalidOperationException(
                $"Cannot ablate '{feature}': it carries the entire weight budget, so renormalisation is undefined.");
        }

        var newWeights = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var (name, w) in _config.Weights)
        {
            if (string.Equals(name, feature, StringComparison.Ordinal))
            {
                continue;
            }

            // w_i^(-j) = w_i / (1 - w_j). Non-negativity survives division by a positive number.
            newWeights[name] = w / (1.0 - removedWeight);
        }

        var survivingFloors = _config.Floors.Rules.Where(r => r.Feature != feature).ToList();
        var ablatedConfig = BuildAblatedConfig(_config, newWeights, survivingFloors, feature);

        return new RiskScorer(ablatedConfig, _extractor, feature);
    }

    /// The feature this scorer has had removed, or null for the full model.
    public string? AblatedFeature => _ablatedFeature;

    /// Produces a configuration identical to baseline except that one
    /// feature's weight is gone, the remainder are renormalised, and the floor rules
    /// reading the removed feature are dropped.
    private static RiskConfig BuildAblatedConfig(
        RiskConfig baseline,
        Dictionary<string, double> weights,
        List<FloorRule> floors,
        string removed)
    {
        var evaluation = baseline.Evaluation;

        return new RiskConfig(
            baseline.SchemaVersion,
            baseline.DerivationVersion,
            baseline.ThesisVersion,
            baseline.Thresholds,
            new ReadOnlyDictionary<string, double>(weights),
            baseline.Features,
            new FloorConfig(baseline.Floors.CompanionTau, new ReadOnlyCollection<FloorRule>(floors)),
            evaluation,
            baseline.Scenarios,
            baseline.SupplementaryScenarios,
            baseline.Rbac,
            baseline.Audit,
            $"{baseline.Source} [ablated: -{removed}]");
    }
}
