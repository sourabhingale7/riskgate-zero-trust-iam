using System.Collections.ObjectModel;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;

namespace RiskGate.Core.Evaluation;

/// <summary>
/// A decision model under evaluation. All three comparators are driven from one
/// seeded corpus under identical conditions, which is what makes the comparison
/// exact rather than merely contemporaneous (Thesis §3.2, §5.3).
/// </summary>
public interface IDecisionModel
{
    string Name { get; }

    Decision Decide(CorpusSample sample);

    /// <summary>
    /// A continuous risk score for ROC analysis, or NaN when the model does not emit
    /// one. RBAC has no score  it cannot see risk at all  and reports NaN honestly
    /// rather than manufacturing a constant.
    /// </summary>
    double Score(CorpusSample sample);
}

/// <summary>The proposed model: the two-stage weighted scorer of Chapter 4.</summary>
public sealed class WeightedRiskModel : IDecisionModel
{
    private readonly RiskScorer _scorer;

    public WeightedRiskModel(RiskScorer scorer) => _scorer = scorer;

    public WeightedRiskModel(RiskConfig config)
        : this(new RiskScorer(config))
    {
    }

    public string Name => _scorer.AblatedFeature is null
        ? "Weighted (proposed)"
        : $"Weighted (proposed) [-{_scorer.AblatedFeature}]";

    public RiskScorer Scorer => _scorer;

    public Decision Decide(CorpusSample sample) => _scorer.Score(sample.Features).Decision;

    public double Score(CorpusSample sample) => _scorer.Score(sample.Features).CompositeScore;

    public ScoreResult Evaluate(CorpusSample sample) => _scorer.Score(sample.Features);
}

/// <summary>
/// The static role-based access control baseline (Derivation §23.5; Thesis §5.6).
/// <para>
/// It consults the role and nothing else, disregarding every PKI and contextual
/// feature. Because the required role is present in every scenario it necessarily
/// returns Allow throughout, so its accuracy of 4000/28000 = 1/7 = 14.29% is the
/// arithmetic ceiling of a model that cannot see risk  P15a. It measures
/// insensitivity, not error, and it is included as a representation of incumbent
/// practice rather than as a weak comparator.
/// </para>
/// </summary>
public sealed class RbacBaseline : IDecisionModel
{
    private readonly RbacConfig _config;

    public RbacBaseline(RbacConfig config) => _config = config;

    public RbacBaseline(RiskConfig config)
        : this(config.Rbac)
    {
    }

    public string Name => "RBAC (static)";

    public string RequiredRole => _config.RequiredRole;

    /// <summary>
    /// Grants access to any subject presenting the required role. The corpus asserts
    /// the role on every sample, so this returns Allow seven times out of seven.
    /// </summary>
    public Decision Decide(CorpusSample sample)
        => _config.RolePresentInEveryScenario ? Decision.Allow : Decision.Deny;

    /// <summary>RBAC emits no risk score; NaN is the honest answer, not 0.0.</summary>
    public double Score(CorpusSample sample) => double.NaN;
}

/// <summary>
/// Gaussian Naive Bayes with per-class means and a single pooled per-feature variance
/// shared across classes (Derivation §13; Thesis §5.5).
/// <para>
/// <b>Theorem 4.</b> Under shared variances this classifier <i>is</i> a normalised
/// linear scorer  the same family as the RiskGate core. Taking the class-conditional
/// log-ratio, the normalisation term cancels (which is why shared variance is
/// required) and so do the quadratic f_i^2 terms, leaving
/// lambda_i = a_i f_i + b_i with a_i = (mu_i1 - mu_i0) / sigma_i^2. Dividing through by
/// W = Sum a_i gives weights that sum to one and are non-negative. <b>The prior went
/// into the threshold, not the weights.</b> The two models differ in where they cut,
/// not in what they compute.
/// </para>
/// <para>
/// Consequently the comparison is a comparison <i>within</i> one model family. What
/// separates them is not functional form but where the coefficients come from 
/// domain knowledge pinned against a published criticality ordering, versus a
/// maximum-likelihood fit whose operating point is an artefact of the training mix.
/// </para>
/// </summary>
public sealed class GaussianNaiveBayes : IDecisionModel
{
    private readonly Decision[] _classes = { Decision.Allow, Decision.StepUp, Decision.Deny };
    private readonly double _varianceFloor;
    private readonly NaiveBayesFeatureSpace _featureSpace;
    private readonly string[] _featureNames;
    private readonly int _featureCount;

    private double[] _logPriors = Array.Empty<double>();
    private double[] _priors = Array.Empty<double>();
    private double[][] _means = Array.Empty<double[]>();
    private double[] _pooledVariance = Array.Empty<double>();
    private long[] _classCounts = Array.Empty<long>();
    private bool _uniformPrior;

    public GaussianNaiveBayes(NaiveBayesConfig config)
    {
        _varianceFloor = config.VarianceFloor;
        _featureSpace = config.FeatureSpace;
        _featureNames = _featureSpace == NaiveBayesFeatureSpace.TenFolded
            ? FeatureNames.Weighted.ToArray()
            : FeatureNames.All.ToArray();
        _featureCount = _featureNames.Length;
    }

    public GaussianNaiveBayes(RiskConfig config)
        : this(config.Evaluation.NaiveBayes)
    {
    }

    public string Name => _uniformPrior ? "Naive Bayes (uniform prior)" : "Naive Bayes";

    public bool IsFitted { get; private set; }

    /// <summary>Which reading of "the same features" this comparator was fitted on.</summary>
    public NaiveBayesFeatureSpace FeatureSpace => _featureSpace;

    /// <summary>The feature names this comparator consumes, in the order its arrays are indexed.</summary>
    public IReadOnlyList<string> FeatureNamesInOrder => _featureNames;

    /// <summary>
    /// Projects an observation onto the comparator's feature space. Under
    /// <see cref="NaiveBayesFeatureSpace.TenFolded"/> the §8 replay fold is applied
    /// first, so the comparator sees exactly what the RiskGate core weights.
    /// </summary>
    private double[] Project(FeatureVector features)
    {
        if (_featureSpace == NaiveBayesFeatureSpace.ElevenRaw)
        {
            return features.ToArray();
        }

        var behav = FeatureMaps.FoldReplay(
            features[FeatureNames.BehaviouralDeviation], features[FeatureNames.TokenReplay]);

        var projected = new double[_featureCount];
        for (var i = 0; i < _featureCount; i++)
        {
            projected[i] = string.Equals(_featureNames[i], FeatureNames.BehaviouralDeviation, StringComparison.Ordinal)
                ? behav
                : features[_featureNames[i]];
        }

        return projected;
    }

    // -----------------------------------------------------------------
    // Obligation O4  the fit must expose its priors
    // -----------------------------------------------------------------

    /// <summary>Fitted class priors P(C = c), in Allow / Step-up / Deny order.</summary>
    public ReadOnlyDictionary<Decision, double> FittedPriors
        => new(_classes.Select((c, i) => (c, p: _priors.Length > i ? _priors[i] : 0.0))
            .ToDictionary(t => t.c, t => t.p));

    /// <summary>Fitted log priors  the additive constants of §13.1.</summary>
    public ReadOnlyDictionary<Decision, double> FittedLogPriors
        => new(_classes.Select((c, i) => (c, p: _logPriors.Length > i ? _logPriors[i] : 0.0))
            .ToDictionary(t => t.c, t => t.p));

    /// <summary>
    /// lambda_0 = log[P(Step-up) / P(Allow)]  the single term that decides the
    /// comparator's measured accuracy (§13.1, §23.4). On the 1:1:5 corpus this is
    /// log 5 ~= 1.61 nats: every request starts 1.61 nats in favour of Step-up before
    /// a feature is read.
    /// </summary>
    public double LambdaZero
    {
        get
        {
            EnsureFitted();
            var pStepUp = _priors[(int)Decision.StepUp];
            var pAllow = _priors[(int)Decision.Allow];
            return Math.Log(pStepUp / pAllow);
        }
    }

    /// <summary>Fitted per-class means mu_ic, indexed [class][feature] in canonical §4.10 order.</summary>
    public IReadOnlyList<IReadOnlyList<double>> FittedMeans => _means;

    /// <summary>The pooled per-feature variance sigma_i^2 shared across classes.</summary>
    public IReadOnlyList<double> PooledVariance => _pooledVariance;

    /// <summary>
    /// Whether the prior has been neutralised. Refitting with a uniform prior removes
    /// lambda_0 entirely and isolates what the features alone can do (§23.4).
    /// </summary>
    public bool UsesUniformPrior => _uniformPrior;

    // -----------------------------------------------------------------
    // Fitting
    // -----------------------------------------------------------------

    /// <summary>
    /// Fits per-class means and one pooled per-feature variance on a training corpus
    /// that must be disjoint from the evaluation corpus (Thesis §5.5).
    /// </summary>
    public void Fit(IEnumerable<CorpusSample> trainingSamples)
    {
        var sums = new double[3][];
        var counts = new long[3];
        for (var c = 0; c < 3; c++)
        {
            sums[c] = new double[_featureCount];
        }

        var materialised = trainingSamples as IReadOnlyList<CorpusSample> ?? trainingSamples.ToList();
        if (materialised.Count == 0)
        {
            throw new ArgumentException("Naive Bayes requires a non-empty training corpus.", nameof(trainingSamples));
        }

        foreach (var sample in materialised)
        {
            var c = (int)sample.Expected;
            counts[c]++;
            var v = Project(sample.Features);
            for (var i = 0; i < _featureCount; i++)
            {
                sums[c][i] += v[i];
            }
        }

        _means = new double[3][];
        for (var c = 0; c < 3; c++)
        {
            _means[c] = new double[_featureCount];
            for (var i = 0; i < _featureCount; i++)
            {
                _means[c][i] = counts[c] == 0 ? 0.0 : sums[c][i] / counts[c];
            }
        }

        // Pooled (shared) variance: the within-class squared deviations summed across
        // all classes and divided by the total. This is the condition under which the
        // log-normalisation term cancels and Theorem 4 applies.
        var squaredDeviation = new double[_featureCount];
        foreach (var sample in materialised)
        {
            var c = (int)sample.Expected;
            var v = Project(sample.Features);
            for (var i = 0; i < _featureCount; i++)
            {
                var d = v[i] - _means[c][i];
                squaredDeviation[i] += d * d;
            }
        }

        _pooledVariance = new double[_featureCount];
        for (var i = 0; i < _featureCount; i++)
        {
            _pooledVariance[i] = Math.Max(_varianceFloor, squaredDeviation[i] / materialised.Count);
        }

        _classCounts = counts;
        SetPriorsFromCounts(counts, materialised.Count);
        _uniformPrior = false;
        IsFitted = true;
    }

    private void SetPriorsFromCounts(long[] counts, long total)
    {
        _priors = new double[3];
        _logPriors = new double[3];
        for (var c = 0; c < 3; c++)
        {
            // Laplace-free: every class is represented in this corpus by construction,
            // and a zero prior would be a real signal, not a smoothing problem.
            _priors[c] = counts[c] / (double)total;
            _logPriors[c] = _priors[c] <= 0.0 ? double.NegativeInfinity : Math.Log(_priors[c]);
        }
    }

    /// <summary>
    /// Replaces the fitted prior with a uniform one, neutralising lambda_0 without
    /// refitting the likelihood. This isolates what the features alone can do and is
    /// the measurement obligation O4 requires alongside the prior-weighted run.
    /// </summary>
    public GaussianNaiveBayes WithUniformPrior()
    {
        EnsureFitted();

        var clone = (GaussianNaiveBayes)MemberwiseClone();
        clone._priors = new[] { 1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0 };
        clone._logPriors = new[] { Math.Log(1.0 / 3.0), Math.Log(1.0 / 3.0), Math.Log(1.0 / 3.0) };
        clone._uniformPrior = true;
        return clone;
    }

    // -----------------------------------------------------------------
    // Classification
    // -----------------------------------------------------------------

    /// <summary>
    /// The maximum a posteriori rule over the three classes. With shared variances
    /// every pairwise log-odds is affine in f, so the three-class boundary is an
    /// intersection of half-spaces  linear boundaries (§13.4(b)).
    /// </summary>
    public Decision Decide(CorpusSample sample) => Decide(sample.Features);

    public Decision Decide(FeatureVector features)
    {
        EnsureFitted();

        var v = Project(features);
        var best = Decision.Allow;
        var bestScore = double.NegativeInfinity;

        for (var c = 0; c < 3; c++)
        {
            var score = LogPosterior(v, c);
            if (score > bestScore)
            {
                bestScore = score;
                best = (Decision)c;
            }
        }

        return best;
    }

    /// <summary>
    /// Unnormalised log posterior for one class:
    /// log P(C) - Sum_i (f_i - mu_ic)^2 / (2 sigma_i^2).
    /// The log-normalisation term is identical across classes under the shared-variance
    /// assumption and is therefore omitted  that cancellation is the entire trick.
    /// </summary>
    public double LogPosterior(IReadOnlyList<double> features, int classIndex)
    {
        var score = _logPriors[classIndex];
        for (var i = 0; i < _featureCount; i++)
        {
            var d = features[i] - _means[classIndex][i];
            score -= (d * d) / (2.0 * _pooledVariance[i]);
        }

        return score;
    }

    /// <summary>
    /// A continuous escalation score in [0, 1]: the posterior probability that the
    /// request is NOT an unconditional Allow. This is what the ROC curve consumes,
    /// and it is a genuine probability rather than a re-scaled decision.
    /// </summary>
    public double Score(CorpusSample sample)
    {
        EnsureFitted();

        var v = sample.Features.ToArray();
        var logits = new double[3];
        for (var c = 0; c < 3; c++)
        {
            logits[c] = LogPosterior(v, c);
        }

        // Softmax in log space, shifted by the maximum for numerical stability.
        var max = logits.Max();
        var exps = logits.Select(l => Math.Exp(l - max)).ToArray();
        var total = exps.Sum();

        return (exps[(int)Decision.StepUp] + exps[(int)Decision.Deny]) / total;
    }

    // -----------------------------------------------------------------
    // Theorem 4  the induced normalised linear scorer
    // -----------------------------------------------------------------

    /// <summary>
    /// The induced weights w_i^NB = a_i / W of Theorem 4, for the Allow-versus-escalate
    /// contrast. Verifies the theorem numerically: these sum to one and are
    /// non-negative whenever the fitted means respect the feature orientation
    /// mu_i1 &gt; mu_i0 (assumption §13.4(a), which the harness checks).
    /// </summary>
    public IReadOnlyDictionary<string, double> InducedLinearWeights()
    {
        EnsureFitted();

        var a = new double[_featureCount];
        for (var i = 0; i < _featureCount; i++)
        {
            // Positive class = escalation, pooled over Step-up and Deny by their priors.
            var escalationMass = _priors[(int)Decision.StepUp] + _priors[(int)Decision.Deny];
            var muPositive = escalationMass <= 0.0
                ? 0.0
                : ((_priors[(int)Decision.StepUp] * _means[(int)Decision.StepUp][i]) +
                   (_priors[(int)Decision.Deny] * _means[(int)Decision.Deny][i])) / escalationMass;

            var muNegative = _means[(int)Decision.Allow][i];
            a[i] = (muPositive - muNegative) / _pooledVariance[i];
        }

        var w = a.Sum();
        var result = new Dictionary<string, double>(StringComparer.Ordinal);
        for (var i = 0; i < _featureCount; i++)
        {
            result[_featureNames[i]] = Math.Abs(w) < 1e-15 ? 0.0 : a[i] / w;
        }

        return result;
    }

    /// <summary>
    /// The fitted mean separation mu_i,escalate - mu_i,allow for every feature.
    /// <para>
    /// This is the quantity assumption §13.4(a) is about: a_i = (mu_i1 - mu_i0) / sigma_i^2
    /// is positive exactly when the separation is, which is what the feature
    /// orientation of §4 is built to produce.
    /// </para>
    /// </summary>
    public IReadOnlyDictionary<string, double> FittedMeanSeparations()
    {
        EnsureFitted();

        var escalationMass = _priors[(int)Decision.StepUp] + _priors[(int)Decision.Deny];
        var separations = new Dictionary<string, double>(StringComparer.Ordinal);

        for (var i = 0; i < _featureCount; i++)
        {
            var muPositive = escalationMass <= 0.0
                ? 0.0
                : ((_priors[(int)Decision.StepUp] * _means[(int)Decision.StepUp][i]) +
                   (_priors[(int)Decision.Deny] * _means[(int)Decision.Deny][i])) / escalationMass;

            separations[_featureNames[i]] = muPositive - _means[(int)Decision.Allow][i];
        }

        return separations;
    }

    /// <summary>
    /// Assumption §13.4(a): the fitted means must respect the feature orientation of
    /// §4, mu_i,escalate &gt; mu_i,allow, or the induced coefficient a_i is not positive
    /// and Theorem 4's non-negativity conclusion does not hold for that feature.
    /// <para>
    /// <paramref name="minimumSeparation"/> exists because the assumption is
    /// <b>vacuous</b> for a feature the corpus never varies adversarially. Four
    /// features -- issuer trust, key-usage compliance, certificate age and time of day
    /// -- are drawn from the nominal band in every one of the seven families, so all
    /// three class means sit on top of each other and the sign of their separation is
    /// decided by sampling noise rather than by orientation. That is not a violation
    /// of §13.4(a); it is the very same fact as the four-member null set of §25.2(iii),
    /// seen from the comparator's side. Passing a small positive threshold restricts
    /// the check to the features that actually carry signal, which is where the
    /// assumption has content.
    /// </para>
    /// </summary>
    public IReadOnlyList<string> FeaturesViolatingOrientation(double minimumSeparation = 0.0)
    {
        return FittedMeanSeparations()
            .Where(kv => Math.Abs(kv.Value) > minimumSeparation && kv.Value <= 0.0)
            .Select(kv => kv.Key)
            .ToList();
    }

    /// <summary>
    /// Features whose class means are indistinguishable, so the corpus carries no
    /// evidence about their orientation at all.
    /// </summary>
    public IReadOnlyList<string> FeaturesWithoutDiscriminativeSignal(double minimumSeparation = 0.01)
        => FittedMeanSeparations()
            .Where(kv => Math.Abs(kv.Value) <= minimumSeparation)
            .Select(kv => kv.Key)
            .ToList();

    /// <summary>Training-corpus class counts, for the fit report.</summary>
    public IReadOnlyDictionary<Decision, long> TrainingClassCounts
        => _classes.Select((c, i) => (c, n: _classCounts.Length > i ? _classCounts[i] : 0L))
            .ToDictionary(t => t.c, t => t.n);

    private void EnsureFitted()
    {
        if (!IsFitted)
        {
            throw new InvalidOperationException(
                "GaussianNaiveBayes must be fitted before use. Call Fit() with the training corpus.");
        }
    }
}
