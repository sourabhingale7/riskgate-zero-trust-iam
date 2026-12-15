using System.Collections.ObjectModel;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;

namespace RiskGate.Core.Scoring;

/// <summary>
/// The RiskGate scoring model: a convex linear core (Stage 1) followed by a
/// monotone override layer (Stage 2), banded into three answers.
/// <para>
/// Stage 1 is <i>forced</i>, not chosen. Theorem 1 shows that the five aggregation
/// axioms A1–A5 (unanimity, monotonicity, continuity, additive attribution and
/// increment additivity) admit exactly one aggregator: A(f) = Sum w_i f_i with
/// Sum w_i = 1 and w_i &gt;= 0. Anything else  a product, a max, a kernel machine 
/// abandons a named requirement.
/// </para>
/// <para>
/// Stage 2 is <i>necessary</i>, not decorative. Theorem 3 shows that with this
/// weight vector no single feature can Deny alone through the core
/// (max_j w_j = 0.33 &lt; 0.65 = theta_high), and only revocation can even escape
/// the Allow band alone. A weak RSA-1024 key scores 0.06 and would be waved
/// through; an expired certificate scores 0.17 and would be waved through. The
/// floors repair exactly that, and Theorem 2 proves they are safe: they can only
/// raise the score, they preserve monotonicity, and they are inert on nominal
/// traffic so the audit record is the plain weighted sum.
/// </para>
/// <para>This class is immutable and thread-safe.</para>
/// </summary>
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

        // Ablating token_replay does not remove a weight  it removes the §8 fold.
        // That is precisely why §14 warning 1 records its row as not comparable.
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

    /// <summary>Scores a raw access request: extract, fold, score, floor, band.</summary>
    public ScoreResult Score(AccessRequest request) => Score(_extractor.Extract(request));

    /// <summary>
    /// Scores an already-normalised observation.
    /// <para>
    /// The supplied vector carries <c>behavioural_deviation</c> as the <b>raw</b>
    /// drift value and <c>token_replay</c> separately; the §8 fold is applied here
    /// so that a caller cannot accidentally bypass it.
    /// </para>
    /// </summary>
    public ScoreResult Score(FeatureVector raw) => Score(raw, readAsZero: null);

    /// <summary>
    /// Scores an observation while treating one feature as zero <b>after</b> the §8
    /// fold  reading (b) of Derivation §14 warning 4.
    /// <para>
    /// The "after" matters and is easy to get wrong. Zeroing behavioural_deviation
    /// <i>before</i> the fold achieves nothing: a confirmed replay immediately folds
    /// the channel back up to 1 and the behavioural floor fires anyway, so the
    /// token_replay family would survive an ablation that was supposed to remove it.
    /// Reading (b) is a statement about the value the core and the floors actually
    /// consume, which is the post-fold value.
    /// </para>
    /// </summary>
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
        // -------- Step 2  fold replay into behaviour (§8; Eq. 4.3) --------
        var folded = _foldReplay
            ? raw.With(
                FeatureNames.BehaviouralDeviation,
                FeatureMaps.FoldReplay(raw[FeatureNames.BehaviouralDeviation], raw[FeatureNames.TokenReplay]))
            : raw;

        if (readAsZero is not null)
        {
            folded = folded.With(readAsZero, 0.0);
        }

        // -------- Steps 3 & 4  contributions and the linear core (§7) --------
        var contributions = new Dictionary<string, double>(StringComparer.Ordinal);
        var linear = 0.0;
        for (var i = 0; i < _weightedFeatures.Length; i++)
        {
            var c = _weights[i] * folded[_weightedFeatures[i]];
            contributions[_weightedFeatures[i]] = c;
            linear += c;
        }

        // P2: S_lin is a convex combination of values in [0, 1], so it is in [0, 1].
        // Floating-point summation can leave dust outside the interval; remove it
        // without hiding a real violation, which the verifier checks separately.
        linear = FeatureMaps.Clip(linear);

        // -------- Step 5  evaluate the floors (§9) --------
        var fired = EvaluateFloors(folded);
        var phi = fired.Count == 0 ? 0.0 : fired.Max(f => f.Floor);

        // -------- Step 6  composite (§9.1; Eq. 4.4) --------
        var composite = FeatureMaps.Clip(Math.Max(linear, phi));

        // -------- Step 7  banding (§10; Eqs. 4.5–4.7) --------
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

    /// <summary>
    /// S_lin(x) = Sum_{i=1..10} w_i f_i(x_i), evaluated on an already-folded vector.
    /// Exposed for the ablation and for the latency study's bare-arithmetic path.
    /// </summary>
    public double LinearCore(FeatureVector folded)
    {
        var linear = 0.0;
        for (var i = 0; i < _weightedFeatures.Length; i++)
        {
            linear += _weights[i] * folded[_weightedFeatures[i]];
        }

        return FeatureMaps.Clip(linear);
    }

    /// <summary>
    /// Phi(x) = max{phi_k : predicate c_k fires on x}, and 0 when none fire (§9.1).
    /// </summary>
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

    /// <summary>
    /// The second clause of the issuer conjunction: exists j != issuer with f_j &gt;= tau.
    /// <para>
    /// Evaluated over the ten <i>weighted</i> features. token_replay is excluded because
    /// it has already been folded into behavioural_deviation by §8; counting it again
    /// would let one signal satisfy the companion clause twice.
    /// </para>
    /// </summary>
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
    // Banding  §10, Eqs. (4.5)–(4.7)
    // -----------------------------------------------------------------

    /// <summary>
    /// delta(x) = Allow if S &lt;= theta_low; Step-up if theta_low &lt; S &lt;= theta_high;
    /// Deny if S &gt; theta_high.
    /// </summary>
    public static Decision Band(double score, ThresholdConfig thresholds)
    {
        if (score <= thresholds.ThetaLow)
        {
            return Decision.Allow;
        }

        return score <= thresholds.ThetaHigh ? Decision.StepUp : Decision.Deny;
    }

    /// <summary>Bands a score using this scorer's configured thresholds.</summary>
    public Decision Band(double score) => Band(score, _config.Thresholds);

    // -----------------------------------------------------------------
    // Ablation support  §14
    // -----------------------------------------------------------------

    /// <summary>
    /// Builds a scorer with feature <paramref name="feature"/> removed, per reading (a)
    /// of Derivation §14 warning 4: the feature <b>and every floor predicate that reads
    /// it</b> are dropped together, and the surviving weights are renormalised by
    /// dividing by (1 - w_j) so they sum to one again (P11).
    /// <para>
    /// Removing <c>token_replay</c> is a special case: it carries no weight, so nothing
    /// is renormalised; what changes is the §8 max-fold, which is why §14 warning 1
    /// records that its ablation row is not comparable with the others.
    /// </para>
    /// </summary>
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

    /// <summary>The feature this scorer has had removed, or null for the full model.</summary>
    public string? AblatedFeature => _ablatedFeature;

    /// <summary>
    /// Produces a configuration identical to <paramref name="baseline"/> except that one
    /// feature's weight is gone, the remainder are renormalised, and the floor rules
    /// reading the removed feature are dropped.
    /// </summary>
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
