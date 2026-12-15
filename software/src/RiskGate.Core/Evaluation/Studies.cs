using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;
using RiskGate.Core.Util;

namespace RiskGate.Core.Evaluation;

// =====================================================================
// Ablation -- Derivation S14, S25; Thesis S6.6
// =====================================================================

/// <summary>One row of the leave-one-feature-out ablation table.</summary>
public sealed record AblationRow(
    string Feature,
    double Weight,
    Rational MacroF1WithoutFeature,
    Rational Delta,
    bool Comparable,
    string Note)
{
    public double DeltaValue => Delta.ToDouble();

    public override string ToString() => FormattableString.Invariant(
        $"{Feature,-24} w={Weight:F2}  MacroF1={MacroF1WithoutFeature.ToDouble():F4}  Delta={Delta.ToStringWithDecimal()}");
}

/// <summary>The complete ablation, ranked by influence.</summary>
public sealed record AblationResult(
    Rational BaselineMacroF1,
    IReadOnlyList<AblationRow> Rows)
{
    /// <summary>Rows whose Delta is exactly zero -- the null set (S25.2(iii)).</summary>
    public IReadOnlyList<AblationRow> NullSet => Rows.Where(r => r.Delta.IsZero).ToList();

    /// <summary>The dominant feature, which on this corpus is revocation status.</summary>
    public AblationRow Dominant => Rows.OrderByDescending(r => r.Delta).First();

    /// <summary>
    /// Delta_dominant / Delta_runner-up. On this corpus this is exactly 3
    /// ((4/9) / (4/27) = 27/9), not "roughly four times" as v4 printed.
    /// </summary>
    public Rational DominanceRatio
    {
        get
        {
            var ordered = Rows.Where(r => r.Comparable).OrderByDescending(r => r.Delta).ToList();
            var runnerUp = ordered.Skip(1).FirstOrDefault(r => !r.Delta.IsZero);
            return runnerUp is null || runnerUp.Delta.IsZero
                ? Rational.Zero
                : ordered[0].Delta / runnerUp.Delta;
        }
    }

    public string Render()
    {
        var lines = new List<string>
        {
            FormattableString.Invariant($"  Baseline MacroF1 = {BaselineMacroF1.ToStringWithDecimal(3)}"),
            string.Empty,
            "  Feature                  Weight   MacroF1(-j)   Delta         Delta (decimal)",
            "  ---------------------------------------------------------------------------",
        };

        foreach (var r in Rows.OrderByDescending(r => r.Delta).ThenBy(r => r.Feature, StringComparer.Ordinal))
        {
            lines.Add(FormattableString.Invariant(
                $"  {r.Feature,-24} {r.Weight,6:F2}   {r.MacroF1WithoutFeature.ToDouble(),11:F4}   {r.Delta.ToString(),-11}   {r.DeltaValue,7:F4}{(r.Comparable ? string.Empty : "   [not comparable]")}"));
        }

        lines.Add(string.Empty);
        lines.Add(FormattableString.Invariant(
            $"  Dominance ratio (Delta_rev / Delta_runner-up) = {DominanceRatio}"));
        lines.Add(FormattableString.Invariant(
            $"  Null set ({NullSet.Count} members): {string.Join(", ", NullSet.Select(r => r.Feature))}"));

        return string.Join(Environment.NewLine, lines);
    }
}

/// <summary>
/// Leave-one-feature-out ablation (Derivation S14, S25; Thesis S6.6).
/// <para>
/// Removal is implemented as <b>reading (a)</b>: the feature and every floor
/// predicate that reads it are dropped together, and the surviving weights are
/// renormalised by 1 / (1 - w_j) so they sum to one again (P11). Reading (b) --
/// keep the floor table but evaluate the missing feature as zero -- coincides on
/// this corpus because every floor threshold is strictly positive (the smallest
/// is 0.4), so a feature read as zero never fires its own floor. The harness
/// computes both and asserts they agree rather than asserting it in prose.
/// </para>
/// <para>
/// Four warnings govern how the table is read. The replay row is not comparable:
/// replay carries no weight, so dropping it alters the S8 fold rather than the
/// core. Revocation's Delta is weight plus floor: dropping it removes the largest
/// weight and the corpus's only exercised Deny floor together. A null result can
/// be exact, and reflects scenario design rather than intrinsic unimportance.
/// And the six-way tie is a corpus artefact: every single-family collapse costs
/// the same 4/27 whichever family it is.
/// </para>
/// </summary>
public sealed class AblationStudy
{
    private readonly RiskConfig _config;
    private readonly EvaluationHarness _harness;

    public AblationStudy(RiskConfig config)
    {
        _config = config;
        _harness = new EvaluationHarness(config);
    }

    public AblationStudy()
        : this(RiskConfigLoader.Default)
    {
    }

    /// <summary>Runs the ablation over all eleven features under reading (a).</summary>
    public AblationResult Run(int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
        => Run(AblationReading.DropFeatureAndItsFloors, seed, repeats, samplesPerRepeat);

    /// <summary>Runs the ablation under an explicit reading of "remove the feature".</summary>
    public AblationResult Run(
        AblationReading reading, int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var corpus = _harness.Corpus.Materialise(seed, repeats, samplesPerRepeat);
        var effectiveRepeats = repeats ?? _config.Evaluation.Repeats;
        var effectiveSeed = seed ?? _config.Evaluation.Seed;

        var baseline = _harness.Evaluate(
            new WeightedRiskModel(new RiskScorer(_config)), corpus, effectiveRepeats, effectiveSeed);
        var baselineMacro = baseline.MacroF1Exact;

        var rows = new List<AblationRow>();

        foreach (var feature in FeatureNames.All)
        {
            var model = BuildAblatedModel(feature, reading);
            var result = _harness.Evaluate(model, corpus, effectiveRepeats, effectiveSeed);
            var macro = result.MacroF1Exact;

            var comparable = !string.Equals(feature, FeatureNames.TokenReplay, StringComparison.Ordinal);
            var note = feature switch
            {
                FeatureNames.TokenReplay =>
                    "not comparable: carries no weight; removal alters the S8 fold, not the core",
                FeatureNames.RevocationStatus =>
                    "weight plus floor: removal collapses the corpus's only Deny family",
                _ => string.Empty,
            };

            rows.Add(new AblationRow(
                feature, _config.WeightOf(feature), macro, baselineMacro - macro, comparable, note));
        }

        return new AblationResult(baselineMacro, rows);
    }

    private IDecisionModel BuildAblatedModel(string feature, AblationReading reading)
    {
        if (reading == AblationReading.DropFeatureAndItsFloors)
        {
            return new WeightedRiskModel(new RiskScorer(_config).WithoutFeature(feature));
        }

        // Reading (b): keep the floor table intact, evaluate the missing feature as 0.
        return new ZeroedFeatureModel(new RiskScorer(_config), feature);
    }

    /// <summary>
    /// Reading (b) of S14 warning 4: the floor table is left intact and the removed
    /// feature is evaluated as zero. Included so the claim "they coincide here" is a
    /// measurement rather than an assertion.
    /// </summary>
    private sealed class ZeroedFeatureModel : IDecisionModel
    {
        private readonly RiskScorer _scorer;
        private readonly string _feature;

        public ZeroedFeatureModel(RiskScorer scorer, string feature)
        {
            _scorer = scorer;
            _feature = feature;
        }

        public string Name => $"Weighted (proposed) [{_feature} read as 0]";

        public Decision Decide(CorpusSample sample)
            => _scorer.ScoreWithFeatureReadAsZero(sample.Features, _feature).Decision;

        public double Score(CorpusSample sample)
            => _scorer.ScoreWithFeatureReadAsZero(sample.Features, _feature).CompositeScore;
    }
}

/// <summary>The two readings of "remove a feature" recorded in Derivation S14 warning 4.</summary>
public enum AblationReading
{
    /// <summary>(a) Drop the feature and every floor predicate that reads it. Thesis S6.6 implements this.</summary>
    DropFeatureAndItsFloors = 0,

    /// <summary>(b) Keep the floor table; evaluate the missing feature as zero.</summary>
    KeepFloorsAndReadZero = 1,
}

// =====================================================================
// Replay study -- Derivation S24; Thesis S6.5, Table 8
// =====================================================================

/// <summary>Result for one of the three replay vectors.</summary>
public sealed record ReplayVectorResult(
    string Vector,
    int Trials,
    int Detected,
    int FalseAllows,
    int BehaviouralFloorFirings,
    double MeanLatencyMs)
{
    public double DetectionRate => Trials == 0 ? 0.0 : (double)Detected / Trials;

    public double FalseAllowRate => Trials == 0 ? 0.0 : (double)FalseAllows / Trials;

    /// <summary>
    /// P17 is verified per trial, not inferred from the aggregate: the behavioural
    /// floor must have fired on every single trial, not merely on enough of them
    /// to make the totals come out right.
    /// </summary>
    public bool BehaviouralFloorFiredOnEveryTrial => BehaviouralFloorFirings == Trials;
}

/// <summary>The 600-trial adversarial replay study.</summary>
public sealed record ReplayStudyResult(IReadOnlyList<ReplayVectorResult> Vectors)
{
    public int TotalTrials => Vectors.Sum(v => v.Trials);

    public int TotalDetected => Vectors.Sum(v => v.Detected);

    public int TotalFalseAllows => Vectors.Sum(v => v.FalseAllows);

    public double DetectionRate => TotalTrials == 0 ? 0.0 : (double)TotalDetected / TotalTrials;

    public double FalseAllowRate => TotalTrials == 0 ? 0.0 : (double)TotalFalseAllows / TotalTrials;

    public double MeanLatencyMs => Vectors.Count == 0 ? 0.0 : Vectors.Average(v => v.MeanLatencyMs);

    public bool BehaviouralFloorFiredOnEveryTrial => Vectors.All(v => v.BehaviouralFloorFiredOnEveryTrial);

    public string Render()
    {
        var lines = new List<string>
        {
            "  Vector             Trials   Detection   False-allow   Behavioural floor fired",
            "  ---------------------------------------------------------------------------",
        };

        foreach (var v in Vectors)
        {
            lines.Add(FormattableString.Invariant(
                $"  {v.Vector,-18} {v.Trials,6}   {v.DetectionRate,9:F2}   {v.FalseAllowRate,11:F2}   {v.BehaviouralFloorFirings}/{v.Trials}"));
        }

        lines.Add(FormattableString.Invariant(
            $"  {"TOTAL",-18} {TotalTrials,6}   {DetectionRate,9:F2}   {FalseAllowRate,11:F2}   {Vectors.Sum(v => v.BehaviouralFloorFirings)}/{TotalTrials}"));

        return string.Join(Environment.NewLine, lines);
    }
}

/// <summary>
/// The adversarial replay study of Derivation S24 and Thesis S6.5.
/// <para>
/// <b>P17.</b> A replay cannot land in Allow. f_replay = 1 forces
/// f_behav = max(., 1) = 1 &gt;= 0.95 by the S8 fold, which fires the behavioural
/// step-up floor, so Phi &gt;= 0.31 and by Theorem 2(iii) S &gt;= 0.31 &gt; theta_low.
/// These are not sample statistics: the monotone floor construction makes them
/// certainties for <i>any</i> values of the other ten features.
/// </para>
/// <para>
/// The three vectors differ in the regime the accompanying ten features are drawn
/// from, which is what makes them independent tests rather than one experiment run
/// three times:
/// </para>
/// <list type="bullet">
///   <item><b>clean_session</b> draws them from the nominal ranges, so nothing but
///   the replay is irregular.</item>
///   <item><b>starved_floors</b> draws every feature strictly below its own
///   trigger, starving the rest of the table so that only the S8 fold can catch
///   the request.</item>
///   <item><b>unconstrained</b> draws from the whole unit cube, including revoked
///   and expired certificates, which is what discharges P17's "for any values of
///   the other ten features".</item>
/// </list>
/// </summary>
public sealed class ReplayStudy
{
    private readonly RiskConfig _config;
    private readonly RiskScorer _scorer;

    /// <summary>The three named vectors, in protocol order.</summary>
    public IReadOnlyList<string> Vectors => _config.Evaluation.ReplayStudy.Vectors;

    public ReplayStudy(RiskConfig config)
    {
        _config = config;
        _scorer = new RiskScorer(config);
    }

    public ReplayStudy()
        : this(RiskConfigLoader.Default)
    {
    }

    public ReplayStudyResult Run(int? seed = null, int? trialsPerVector = null)
    {
        var effectiveSeed = seed ?? _config.Evaluation.Seed;
        var trials = trialsPerVector ?? _config.Evaluation.ReplayStudy.TrialsPerVector;

        var results = new List<ReplayVectorResult>();
        ulong stream = 0x5245_504C_4159UL;   // "REPLAY"

        foreach (var vector in Vectors)
        {
            results.Add(RunVector(vector, trials, effectiveSeed, stream++));
        }

        return new ReplayStudyResult(results);
    }

    private ReplayVectorResult RunVector(string vector, int trials, int seed, ulong stream)
    {
        var rng = DeterministicRandom.ForStream(seed, stream);
        var behaviouralFloorName = _config.Floors.Rules
            .First(r => r.Feature == FeatureNames.BehaviouralDeviation).Name;

        var detected = 0;
        var falseAllows = 0;
        var floorFirings = 0;
        var totalTicks = 0L;

        for (var t = 0; t < trials; t++)
        {
            var features = DrawVector(vector, rng);

            var start = Stopwatch.GetTimestamp();
            var result = _scorer.Score(features);
            totalTicks += Stopwatch.GetTimestamp() - start;

            if (result.Decision != Decision.Allow)
            {
                detected++;
            }
            else
            {
                falseAllows++;
            }

            // P17 verified per trial rather than inferred from the total.
            if (result.FiredFloors.Any(f => f.Name == behaviouralFloorName))
            {
                floorFirings++;
            }
        }

        var meanMs = trials == 0
            ? 0.0
            : totalTicks / (double)trials / Stopwatch.Frequency * 1000.0;

        return new ReplayVectorResult(vector, trials, detected, falseAllows, floorFirings, meanMs);
    }

    /// <summary>Draws the ten accompanying features for one trial, per the named regime.</summary>
    private FeatureVector DrawVector(string vector, DeterministicRandom rng)
    {
        var values = new Dictionary<string, double>(StringComparer.Ordinal);
        var e = _config.Evaluation;

        foreach (var feature in FeatureNames.All)
        {
            if (string.Equals(feature, FeatureNames.TokenReplay, StringComparison.Ordinal))
            {
                // Every trial is a confirmed replay. That is the whole study.
                values[feature] = 1.0;
                continue;
            }

            values[feature] = vector switch
            {
                "clean_session" => rng.NextDouble(e.NominalMin, e.NominalMax),

                // Strictly below this feature's own trigger, so no other floor can
                // rescue the request: only the S8 fold can catch it.
                "starved_floors" => DrawStrictlyBelowTrigger(feature, rng),

                // The whole unit cube, revoked and expired certificates included.
                "unconstrained" => rng.NextDouble(),

                _ => throw new RiskConfigException(
                    $"Unknown replay vector '{vector}'. Expected one of: {string.Join(", ", Vectors)}."),
            };
        }

        return FeatureVector.Create(values);
    }

    /// <summary>
    /// Draws a value strictly below every floor trigger that reads this feature.
    /// Features with no floor of their own are drawn from the whole interval, since
    /// there is no trigger to stay below.
    /// </summary>
    private double DrawStrictlyBelowTrigger(string feature, DeterministicRandom rng)
    {
        var triggers = _config.FloorsReading(feature).Select(r => r.Trigger).ToList();
        if (triggers.Count == 0)
        {
            return rng.NextDouble();
        }

        var smallest = triggers.Min();

        // A half-open draw on [0, smallest) is already strictly below the trigger;
        // the epsilon guard covers the pathological case of a zero-width interval.
        var upper = Math.Max(0.0, smallest - 1e-9);
        return rng.NextDouble(0.0, upper);
    }
}

// =====================================================================
// Latency study -- Derivation S26.3; Thesis S6.7
// =====================================================================

/// <summary>
/// One measured latency path. The engine, host and interpreter are recorded
/// alongside the decimals, because a latency figure is uninterpretable without
/// them -- obligation O6, and the whole point of the S26.3 withdrawal.
/// </summary>
public sealed record LatencyResult(
    string Path,
    string Engine,
    string Host,
    string Interpreter,
    int Iterations,
    double MedianMs,
    double P95Ms,
    double MeanMs,
    double MinMs,
    double MaxMs)
{
    /// <summary>
    /// p95 / median. Reported, but NEVER as a stable property: the v5 claim that this
    /// ratio was "stable to two decimal places across all three rows" was WITHDRAWN
    /// in v6 after an independent host returned 1.24 and 1.55 rather than 1.76. Any
    /// claim about this ratio must name the host (obligation O10).
    /// </summary>
    public double DispersionRatio => MedianMs <= 0.0 ? double.NaN : P95Ms / MedianMs;

    public override string ToString() => FormattableString.Invariant(
        $"{Path,-38} {Engine,-28} median {MedianMs:F4} ms  p95 {P95Ms:F4} ms  ratio {DispersionRatio:F2}");
}

/// <summary>
/// Measures the cost of scoring at named boundaries on a named host.
/// <para>
/// Operation count for the bare path: ten multiplies and nine adds (core), one max
/// (fold), nine predicate evaluations (floors), one max and one clip (composite),
/// two comparisons (banding) -- about 33 primitive operations.
/// </para>
/// </summary>
public sealed class LatencyStudy
{
    private readonly RiskConfig _config;
    private readonly RiskScorer _scorer;

    public LatencyStudy(RiskConfig config)
    {
        _config = config;
        _scorer = new RiskScorer(config);
    }

    public LatencyStudy()
        : this(RiskConfigLoader.Default)
    {
    }

    /// <summary>A description of the machine the decimals belong to.</summary>
    public static string DescribeHost()
    {
        var cores = Environment.ProcessorCount;
        var os = RuntimeInformation.OSDescription.Trim();
        var arch = RuntimeInformation.OSArchitecture;
        return FormattableString.Invariant($"{Environment.MachineName}, {cores} logical cores, {os} ({arch})");
    }

    /// <summary>The runtime the measurement ran on.</summary>
    public static string DescribeInterpreter() => RuntimeInformation.FrameworkDescription;

    /// <summary>Measures the bare Score() arithmetic path.</summary>
    public LatencyResult MeasureBareScore(int? iterations = null, int? warmup = null)
    {
        var n = iterations ?? _config.Evaluation.LatencyStudy.Iterations;
        var w = warmup ?? _config.Evaluation.LatencyStudy.WarmupIterations;

        // A representative request rather than a degenerate one: several features
        // non-zero so the core does real work and one floor is close to firing.
        var features = FeatureVector.Create(new Dictionary<string, double>(StringComparer.Ordinal)
        {
            [FeatureNames.RevocationStatus] = 0.0,
            [FeatureNames.CertExpiry] = 0.375,
            [FeatureNames.IssuerTrust] = 0.30,
            [FeatureNames.KeyStrength] = 0.0,
            [FeatureNames.KeyUsageCompliance] = 0.50,
            [FeatureNames.CertAge] = 0.65,
            [FeatureNames.DeviceCompliance] = 0.65,
            [FeatureNames.NetworkClass] = 0.40,
            [FeatureNames.TimeOfDay] = 0.50,
            [FeatureNames.BehaviouralDeviation] = 0.70,
            [FeatureNames.TokenReplay] = 0.0,
        });

        return Measure("Bare Score() arithmetic", n, w, () => _scorer.Score(features));
    }

    /// <summary>Measures scoring plus construction of the CAEP audit envelope.</summary>
    public LatencyResult MeasureScoreWithAuditEnvelope(int? iterations = null, int? warmup = null)
    {
        var n = iterations ?? _config.Evaluation.LatencyStudy.Iterations;
        var w = warmup ?? _config.Evaluation.LatencyStudy.WarmupIterations;
        var request = Model.AccessRequest.Baseline();
        var extractor = new FeatureExtractor(_config);

        return Measure("Score() + CAEP JSON envelope", n, w, () =>
        {
            var result = _scorer.Score(extractor.Extract(request));
            return Audit.CaepEvent.FromScore(
                subject: request.Context.SubjectId ?? "subject",
                resource: request.Resource,
                sequence: 1,
                previousHash: Audit.AuditChain.GenesisHash,
                result: result,
                timestamp: DateTimeOffset.UnixEpoch).ToJson();
        });
    }

    /// <summary>Measures a path, discarding warm-up iterations before timing.</summary>
    private LatencyResult Measure(string path, int iterations, int warmup, Func<object?> action)
    {
        for (var i = 0; i < warmup; i++)
        {
            _ = action();
        }

        var samples = new double[iterations];
        var toMs = 1000.0 / Stopwatch.Frequency;

        for (var i = 0; i < iterations; i++)
        {
            var start = Stopwatch.GetTimestamp();
            _ = action();
            samples[i] = (Stopwatch.GetTimestamp() - start) * toMs;
        }

        Array.Sort(samples);

        return new LatencyResult(
            path,
            ".NET",
            DescribeHost(),
            DescribeInterpreter(),
            iterations,
            Bootstrap.Percentile(samples, 0.50),
            Bootstrap.Percentile(samples, 0.95),
            samples.Average(),
            samples[0],
            samples[^1]);
    }

    /// <summary>Runs every measured path and renders the S26.3 table.</summary>
    public IReadOnlyList<LatencyResult> RunAll(int? iterations = null, int? warmup = null)
        => new[] { MeasureBareScore(iterations, warmup), MeasureScoreWithAuditEnvelope(iterations, warmup) };

    public static string Render(IReadOnlyList<LatencyResult> results)
    {
        var lines = new List<string>
        {
            "  Path measured                        Engine / host",
            "  ------------------------------------------------------------------------------",
        };

        foreach (var r in results)
        {
            lines.Add(FormattableString.Invariant($"  {r.Path,-36} {r.Engine} on {r.Host}"));
            lines.Add(FormattableString.Invariant($"  {string.Empty,-36} interpreter: {r.Interpreter}"));
            lines.Add(FormattableString.Invariant(
                $"  {string.Empty,-36} median {r.MedianMs:F4} ms   p95 {r.P95Ms:F4} ms   p95/median {r.DispersionRatio:F2}   n={r.Iterations:N0}"));
            lines.Add(string.Empty);
        }

        lines.Add("  NOTE: the absolute decimals belong to the machine that measured them.");
        lines.Add("  The p95/median ratio is host-dependent and is NOT a stable property of the");
        lines.Add("  pipeline (claim withdrawn in derivation v6). Only the order of magnitude");
        lines.Add("  survives across machines.");

        return string.Join(Environment.NewLine, lines);
    }
}
