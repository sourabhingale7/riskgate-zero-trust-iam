using System.Globalization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Scoring;
using RiskGate.Core.Util;

namespace RiskGate.Core.Evaluation;

/// <summary>Per-family decision quality for one model.</summary>
public sealed record FamilyResult(
    string ScenarioId,
    string ScenarioName,
    Decision Expected,
    long Samples,
    long Correct,
    Decision ModalDecision)
{
    public Rational AccuracyExact => Samples == 0 ? Rational.Zero : new Rational(Correct, Samples);

    public double Accuracy => AccuracyExact.ToDouble();
}

/// <summary>The complete result for one model over the corpus.</summary>
public sealed record ModelResult(
    string ModelName,
    ConfusionMatrix Confusion,
    IReadOnlyList<FamilyResult> Families,
    IReadOnlyList<double> PerRepeatAccuracy,
    ConfidenceInterval AccuracyInterval,
    double RocAuc,
    double OperatingPointTpr,
    double OperatingPointFpr,
    IReadOnlyList<(double Fpr, double Tpr, double Threshold)> RocCurve)
{
    public double Accuracy => Confusion.Accuracy;

    public Rational AccuracyExact => Confusion.AccuracyExact;

    public double MacroF1 => Confusion.MacroF1;

    public Rational MacroF1Exact => Confusion.MacroF1Exact;

    public double TruePositiveRate => Confusion.TruePositiveRate;

    public double FalsePositiveRate => Confusion.FalsePositiveRate;

    /// <summary>
    /// P14: on a balanced seven-family corpus, any classifier that treats each family
    /// consistently scores on the grid k/7. Returns the k when the accuracy sits on a
    /// gridline, and null when it does not  which is exactly the hypothesis that
    /// fails for Naive Bayes, whose 6.007/7 sits strictly between two gridlines.
    /// </summary>
    public int? SeventhsGridPosition(int familyCount = 7)
    {
        for (var k = 0; k <= familyCount; k++)
        {
            if (Math.Abs(Accuracy - ((double)k / familyCount)) < 1e-9)
            {
                return k;
            }
        }

        return null;
    }

    /// <summary>The off-grid position expressed in sevenths, e.g. 6.007 for NB.</summary>
    public double SeventhsPosition(int familyCount = 7) => Accuracy * familyCount;
}

/// <summary>The three-way comparison reported in Chapter 6.</summary>
public sealed record EvaluationReport(
    int Seed,
    int Repeats,
    int SamplesPerRepeat,
    int TotalDecisions,
    ModelResult Weighted,
    ModelResult NaiveBayes,
    ModelResult NaiveBayesUniformPrior,
    ModelResult Rbac,
    double NaiveBayesLambdaZero,
    IReadOnlyDictionary<Decision, double> NaiveBayesFittedPriors,
    DateTimeOffset CompletedUtc)
{
    public IReadOnlyList<ModelResult> PrimaryModels => new[] { Weighted, NaiveBayes, Rbac };
}

/// <summary>
/// Runs the seven-scenario evaluation of Chapter 6.
/// <para>
/// All three comparators are driven from one materialised corpus, so a difference in
/// the reported numbers is attributable to decision logic alone and to nothing else 
/// not to a different draw, a different order, or a different machine.
/// </para>
/// </summary>
public sealed class EvaluationHarness
{
    private readonly RiskConfig _config;
    private readonly ScenarioCorpus _corpus;

    public EvaluationHarness(RiskConfig config)
    {
        _config = config;
        _corpus = new ScenarioCorpus(config);
    }

    public EvaluationHarness()
        : this(RiskConfigLoader.Default)
    {
    }

    public RiskConfig Config => _config;

    public ScenarioCorpus Corpus => _corpus;

    /// <summary>
    /// Builds the Naive-Bayes training corpus: independently seeded and disjoint from
    /// the evaluation corpus (Thesis §5.5). The class mix is the corpus mix  one
    /// Allow family, five Step-up, one Deny  which is exactly what gives the fitted
    /// model its log 5 prior against Allow.
    /// </summary>
    public IReadOnlyList<CorpusSample> BuildTrainingCorpus()
    {
        var nb = _config.Evaluation.NaiveBayes;
        var perFamily = nb.TrainingSamplesPerFamily;

        // One "repeat" of `perFamily` samples per family, under the training seed.
        return _corpus.Draw(seed: nb.TrainingSeed, repeats: 1, samplesPerRepeat: perFamily).ToList();
    }

    /// <summary>Fits the probabilistic comparator on the disjoint training corpus.</summary>
    public GaussianNaiveBayes FitNaiveBayes()
    {
        var nb = new GaussianNaiveBayes(_config);
        nb.Fit(BuildTrainingCorpus());
        return nb;
    }

    /// <summary>Runs the full three-way comparison.</summary>
    public EvaluationReport Run(int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var effectiveSeed = seed ?? _config.Evaluation.Seed;
        var effectiveRepeats = repeats ?? _config.Evaluation.Repeats;
        var effectiveSamples = samplesPerRepeat ?? _config.Evaluation.SamplesPerRepeat;

        var corpus = _corpus.Materialise(effectiveSeed, effectiveRepeats, effectiveSamples);

        var weighted = new WeightedRiskModel(new RiskScorer(_config));
        var naiveBayes = FitNaiveBayes();
        var naiveBayesUniform = naiveBayes.WithUniformPrior();
        var rbac = new RbacBaseline(_config);

        var weightedResult = Evaluate(weighted, corpus, effectiveRepeats, effectiveSeed);
        var nbResult = Evaluate(naiveBayes, corpus, effectiveRepeats, effectiveSeed);
        var nbUniformResult = Evaluate(naiveBayesUniform, corpus, effectiveRepeats, effectiveSeed);
        var rbacResult = Evaluate(rbac, corpus, effectiveRepeats, effectiveSeed);

        var total = corpus.Values.Sum(v => v.Count);

        return new EvaluationReport(
            effectiveSeed,
            effectiveRepeats,
            effectiveSamples,
            total,
            weightedResult,
            nbResult,
            nbUniformResult,
            rbacResult,
            naiveBayes.LambdaZero,
            naiveBayes.FittedPriors,
            DateTimeOffset.UtcNow);
    }

    /// <summary>Evaluates one model over an already-materialised corpus.</summary>
    public ModelResult Evaluate(
        IDecisionModel model,
        IReadOnlyDictionary<string, IReadOnlyList<CorpusSample>> corpus,
        int repeats,
        int seed)
    {
        var confusion = new ConfusionMatrix();
        var families = new List<FamilyResult>();

        var positiveScores = new List<double>();
        var negativeScores = new List<double>();

        // Per-repeat accuracy across the whole corpus  the 50 estimates the bootstrap
        // resamples. Note it summarises repeats, not individual decisions (Thesis §3.6).
        var repeatCorrect = new long[repeats];
        var repeatTotal = new long[repeats];

        foreach (var family in _config.Scenarios)
        {
            var samples = corpus[family.Id];
            long correct = 0;
            var decisionTally = new long[3];

            foreach (var sample in samples)
            {
                var decision = model.Decide(sample);
                confusion.Record(sample.Expected, decision);
                decisionTally[(int)decision]++;

                if (decision == sample.Expected)
                {
                    correct++;
                    repeatCorrect[sample.Repeat]++;
                }

                repeatTotal[sample.Repeat]++;

                var score = model.Score(sample);
                if (!double.IsNaN(score))
                {
                    if (ConfusionMatrix.IsEscalation(sample.Expected))
                    {
                        positiveScores.Add(score);
                    }
                    else
                    {
                        negativeScores.Add(score);
                    }
                }
            }

            var modal = (Decision)Array.IndexOf(decisionTally, decisionTally.Max());
            families.Add(new FamilyResult(
                family.Id, family.Name, family.Expected, samples.Count, correct, modal));
        }

        var perRepeat = new double[repeats];
        for (var r = 0; r < repeats; r++)
        {
            perRepeat[r] = repeatTotal[r] == 0 ? 0.0 : (double)repeatCorrect[r] / repeatTotal[r];
        }

        var interval = Bootstrap.PercentileInterval(
            perRepeat,
            _config.Evaluation.BootstrapResamples,
            _config.Evaluation.ConfidenceLevel,
            seed);

        var auc = positiveScores.Count > 0 && negativeScores.Count > 0
            ? RocAnalysis.AreaUnderCurve(positiveScores, negativeScores)
            : double.NaN;

        var (_, tprAtOperatingPoint, fprAtOperatingPoint) =
            positiveScores.Count > 0 && negativeScores.Count > 0
                ? RocAnalysis.OperatingPoint(positiveScores, negativeScores)
                : (double.NaN, double.NaN, double.NaN);

        // The curve behind Figure 2, computed from the same scores as the AUC above.
        var curve = positiveScores.Count > 0 && negativeScores.Count > 0
            ? RocAnalysis.Curve(positiveScores, negativeScores)
            : Array.Empty<(double, double, double)>();

        return new ModelResult(
            model.Name, confusion, families, perRepeat, interval, auc,
            tprAtOperatingPoint, fprAtOperatingPoint, curve);
    }

    /// <summary>
    /// Per-family accuracy for one model  the breakdown that shows Naive Bayes
    /// splitting the clean family while resolving the other six (§23.4).
    /// </summary>
    public IReadOnlyList<FamilyResult> PerFamily(
        IDecisionModel model, int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var corpus = _corpus.Materialise(seed, repeats, samplesPerRepeat);
        return Evaluate(model, corpus, repeats ?? _config.Evaluation.Repeats, seed ?? _config.Evaluation.Seed).Families;
    }

    /// <summary>Renders the Chapter 6 headline table (Table 7) as plain text.</summary>
    public static string RenderHeadlineTable(EvaluationReport report)
    {
        var lines = new List<string>
        {
            FormattableString.Invariant(
                $"Seed {report.Seed}, {report.Repeats} repeats x {report.SamplesPerRepeat} samples per scenario = {report.TotalDecisions:N0} decisions"),
            string.Empty,
            "  Model                  Accuracy   95% interval        TPR    FPR   MacroF1   ROC AUC",
            "  ---------------------------------------------------------------------------------------",
        };

        foreach (var m in report.PrimaryModels)
        {
            lines.Add(FormattableString.Invariant(
                $"  {m.ModelName,-21} {m.Accuracy * 100.0,7:F2}%   {m.AccuracyInterval.ToPercentString(),-18} {m.TruePositiveRate,5:F2}  {m.FalsePositiveRate,5:F2}   {m.MacroF1,7:F3}   {FormatAuc(m.RocAuc)}"));
        }

        lines.Add(string.Empty);
        lines.Add(FormattableString.Invariant(
            $"  Naive Bayes lambda_0 = log(P(Step-up)/P(Allow)) = {report.NaiveBayesLambdaZero:F4} nats"));
        lines.Add(FormattableString.Invariant(
            $"  Prior-neutralised Naive Bayes accuracy: {report.NaiveBayesUniformPrior.Accuracy * 100.0:F2}%"));

        return string.Join(Environment.NewLine, lines);
    }

    private static string FormatAuc(double auc)
        => double.IsNaN(auc) ? "     n/a" : auc.ToString("F4", CultureInfo.InvariantCulture).PadLeft(8);

    /// <summary>Renders the per-scenario decision table (Table 6).</summary>
    public static string RenderPerScenarioTable(EvaluationReport report)
    {
        var lines = new List<string>
        {
            "  Scenario                Expected   Weighted    Naive Bayes   RBAC",
            "  ------------------------------------------------------------------",
        };

        for (var i = 0; i < report.Weighted.Families.Count; i++)
        {
            var w = report.Weighted.Families[i];
            var n = report.NaiveBayes.Families[i];
            var r = report.Rbac.Families[i];

            lines.Add(FormattableString.Invariant(
                $"  {w.ScenarioName,-22}  {Label(w.Expected),-9}  {Label(w.ModalDecision),-10}  {Label(n.ModalDecision),-12}  {Label(r.ModalDecision)}"));
        }

        return string.Join(Environment.NewLine, lines);
    }

    private static string Label(Decision d) => d switch
    {
        Decision.Allow => "allow",
        Decision.StepUp => "step-up",
        Decision.Deny => "deny",
        _ => d.ToString(),
    };
}
