using System.Globalization;
using System.Text;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;
using RiskGate.Core.Verification;

namespace RiskGate.Core.Evaluation;

/// Writes every reported figure to disk in a form that can be pasted into a written
/// report without being retyped.
/// Transcription is where reported values go wrong. Every number below is generated
/// from the artefact at the moment of export, so a reported table and the behaviour
/// of the software cannot disagree without someone deliberately editing one of them.
public sealed class ResultsExporter
{
    private readonly RiskConfig _config;

    public ResultsExporter(RiskConfig config) => _config = config;

    public ResultsExporter()
        : this(RiskConfigLoader.Default)
    {
    }

    /// Runs every study and writes the full result set to outputDirectory.
    /// Returns the paths written.
    public IReadOnlyList<string> ExportAll(string outputDirectory, int? seed = null)
    {
        Directory.CreateDirectory(outputDirectory);

        var effectiveSeed = seed ?? _config.Evaluation.Seed;
        var harness = new EvaluationHarness(_config);

        var evaluation = harness.Run(effectiveSeed);
        var ablation = new AblationStudy(_config).Run(effectiveSeed);
        var replay = new ReplayStudy(_config).Run(effectiveSeed);
        var latency = new LatencyStudy(_config).RunAll();
        var verification = new DerivationVerifier(_config).Verify();

        var written = new List<string>
        {
            Write(outputDirectory, "table-6-1-per-scenario-decisions.csv", PerScenarioCsv(evaluation)),
            Write(outputDirectory, "table-6-2-headline-accuracy.csv", HeadlineCsv(evaluation)),
            Write(outputDirectory, "table-6-3-replay-study.csv", ReplayCsv(replay)),
            Write(outputDirectory, "figure-6-1-roc.csv", RocCsv(evaluation)),
            Write(outputDirectory, "figure-6-2-ablation.csv", AblationCsv(ablation)),
            Write(outputDirectory, "per-family-accuracy.csv", PerFamilyCsv(evaluation)),
            Write(outputDirectory, "latency.csv", LatencyCsv(latency)),
            Write(outputDirectory, "derivation-invariants.csv", InvariantsCsv(verification)),
            Write(outputDirectory, "RESULTS.md", Markdown(evaluation, ablation, replay, latency, verification)),
        };

        return written;
    }

    private static string Write(string directory, string name, string content)
    {
        var path = Path.Combine(directory, name);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    // -----------------------------------------------------------------
    // CSV
    // -----------------------------------------------------------------

    private static string PerScenarioCsv(EvaluationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("scenario,expected,weighted,naive_bayes,rbac");

        for (var i = 0; i < report.Weighted.Families.Count; i++)
        {
            var w = report.Weighted.Families[i];
            sb.AppendLine(string.Join(",", new[]
            {
                w.ScenarioName,
                Label(w.Expected),
                Label(w.ModalDecision),
                Label(report.NaiveBayes.Families[i].ModalDecision),
                Label(report.Rbac.Families[i].ModalDecision),
            }));
        }

        return sb.ToString();
    }

    private static string HeadlineCsv(EvaluationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("model,accuracy_percent,ci_lower_percent,ci_upper_percent,tpr,fpr,macro_f1,roc_auc,accuracy_exact");

        foreach (var m in report.PrimaryModels)
        {
            sb.AppendLine(string.Join(",", new[]
            {
                Quote(m.ModelName),
                Num(m.Accuracy * 100.0, 2),
                Num(m.AccuracyInterval.Lower * 100.0, 2),
                Num(m.AccuracyInterval.Upper * 100.0, 2),
                Num(m.TruePositiveRate, 2),
                Num(m.FalsePositiveRate, 4),
                Num(m.MacroF1, 3),
                double.IsNaN(m.RocAuc) ? "n/a" : Num(m.RocAuc, 4),
                m.AccuracyExact.ToString(),
            }));
        }

        return sb.ToString();
    }

    /// The (FPR, TPR) points behind the ROC curve, one row per threshold per model.
    /// Exported so the figure is drawn from measured data rather than sketched from
    /// the AUC. A reader can replot it, or check any single point by hand against the
    /// scores -- which is the whole reason the results directory exists.
    private static string RocCsv(EvaluationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("model,fpr,tpr,threshold");

        foreach (var m in report.PrimaryModels)
        {
            foreach (var (fpr, tpr, threshold) in m.RocCurve)
            {
                sb.AppendLine(string.Join(",", new[]
                {
                    Quote(m.ModelName),
                    Num(fpr, 6),
                    Num(tpr, 6),
                    double.IsInfinity(threshold)
                        ? (threshold > 0 ? "+inf" : "-inf")
                        : Num(threshold, 6),
                }));
            }
        }

        return sb.ToString();
    }

    private static string PerFamilyCsv(EvaluationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("scenario,expected,weighted_percent,naive_bayes_percent,nb_uniform_prior_percent,samples");

        for (var i = 0; i < report.Weighted.Families.Count; i++)
        {
            var w = report.Weighted.Families[i];
            sb.AppendLine(string.Join(",", new[]
            {
                w.ScenarioName,
                Label(w.Expected),
                Num(w.Accuracy * 100.0, 2),
                Num(report.NaiveBayes.Families[i].Accuracy * 100.0, 2),
                Num(report.NaiveBayesUniformPrior.Families[i].Accuracy * 100.0, 2),
                w.Samples.ToString(CultureInfo.InvariantCulture),
            }));
        }

        return sb.ToString();
    }

    private static string ReplayCsv(ReplayStudyResult replay)
    {
        var sb = new StringBuilder();
        sb.AppendLine("vector,trials,detected,false_allows,detection_rate,false_allow_rate,behavioural_floor_firings");

        foreach (var v in replay.Vectors)
        {
            sb.AppendLine(string.Join(",", new[]
            {
                v.Vector,
                v.Trials.ToString(CultureInfo.InvariantCulture),
                v.Detected.ToString(CultureInfo.InvariantCulture),
                v.FalseAllows.ToString(CultureInfo.InvariantCulture),
                Num(v.DetectionRate, 2),
                Num(v.FalseAllowRate, 2),
                v.BehaviouralFloorFirings.ToString(CultureInfo.InvariantCulture),
            }));
        }

        sb.AppendLine(string.Join(",", new[]
        {
            "TOTAL",
            replay.TotalTrials.ToString(CultureInfo.InvariantCulture),
            replay.TotalDetected.ToString(CultureInfo.InvariantCulture),
            replay.TotalFalseAllows.ToString(CultureInfo.InvariantCulture),
            Num(replay.DetectionRate, 2),
            Num(replay.FalseAllowRate, 2),
            replay.Vectors.Sum(v => v.BehaviouralFloorFirings).ToString(CultureInfo.InvariantCulture),
        }));

        return sb.ToString();
    }

    private string AblationCsv(AblationResult ablation)
    {
        var sb = new StringBuilder();
        sb.AppendLine("feature,weight,macro_f1_without,delta_exact,delta_decimal,comparable,note");

        foreach (var r in ablation.Rows.OrderByDescending(r => r.Delta).ThenBy(r => r.Feature, StringComparer.Ordinal))
        {
            sb.AppendLine(string.Join(",", new[]
            {
                r.Feature,
                Num(r.Weight, 2),
                Num(r.MacroF1WithoutFeature.ToDouble(), 4),
                r.Delta.ToString(),
                Num(r.DeltaValue, 4),
                r.Comparable ? "yes" : "no",
                Quote(r.Note),
            }));
        }

        return sb.ToString();
    }

    private static string LatencyCsv(IReadOnlyList<LatencyResult> latency)
    {
        var sb = new StringBuilder();
        sb.AppendLine("path,engine,host,interpreter,iterations,median_ms,p95_ms,mean_ms,dispersion_ratio");

        foreach (var l in latency)
        {
            sb.AppendLine(string.Join(",", new[]
            {
                Quote(l.Path),
                Quote(l.Engine),
                Quote(l.Host),
                Quote(l.Interpreter),
                l.Iterations.ToString(CultureInfo.InvariantCulture),
                Num(l.MedianMs, 4),
                Num(l.P95Ms, 4),
                Num(l.MeanMs, 4),
                Num(l.DispersionRatio, 2),
            }));
        }

        return sb.ToString();
    }

    private static string InvariantsCsv(VerificationReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine("id,group,claim,reference,expected,actual,outcome");

        foreach (var i in report.Invariants)
        {
            sb.AppendLine(string.Join(",", new[]
            {
                i.Id,
                Quote(i.Group),
                Quote(i.Claim),
                Quote(i.Reference),
                Quote(i.Expected),
                Quote(i.Actual),
                i.Passed ? "pass" : "FAIL",
            }));
        }

        return sb.ToString();
    }

    // -----------------------------------------------------------------
    // Markdown, for pasting directly into a written report
    // -----------------------------------------------------------------

    private string Markdown(
        EvaluationReport evaluation,
        AblationResult ablation,
        ReplayStudyResult replay,
        IReadOnlyList<LatencyResult> latency,
        VerificationReport verification)
    {
        var sb = new StringBuilder();

        // The seven headings below separate title from subtitle with an em dash, escaped
        // as a \u2014 sequence rather than typed as the character. This file has no
        // byte-order mark, and a BOM-less source containing non-ASCII bytes gets read
        // through the system codepage by some toolchains. These headings lost their
        // dashes exactly that way once, and the loss is silent: it surfaces as a double
        // space in the generated report, never as a build error.
        sb.AppendLine("# RiskGate \u2014 generated results");
        sb.AppendLine();
        sb.AppendLine("Every figure below was produced by the artefact at export time, not transcribed.");
        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant(
            $"- **Seed:** {evaluation.Seed}"));
        sb.AppendLine(FormattableString.Invariant(
            $"- **Corpus:** {evaluation.Repeats} repeats x {evaluation.SamplesPerRepeat} samples per scenario = {evaluation.TotalDecisions:N0} decisions"));
        sb.AppendLine(FormattableString.Invariant(
            $"- **Host:** {LatencyStudy.DescribeHost()}"));
        sb.AppendLine(FormattableString.Invariant(
            $"- **Runtime:** {LatencyStudy.DescribeInterpreter()}"));
        sb.AppendLine(FormattableString.Invariant(
            $"- **Configuration:** `{_config.Source}`"));
        sb.AppendLine();

        // ---- Table 6 ----
        sb.AppendLine("## Table 6 \u2014 representative per-scenario decisions");
        sb.AppendLine();
        sb.AppendLine("| Scenario | Expected | Weighted (proposed) | Naive Bayes | RBAC |");
        sb.AppendLine("|---|---|---|---|---|");
        for (var i = 0; i < evaluation.Weighted.Families.Count; i++)
        {
            var w = evaluation.Weighted.Families[i];
            sb.AppendLine(
                $"| {w.ScenarioName} | {Label(w.Expected)} | {Label(w.ModalDecision)} " +
                $"| {Label(evaluation.NaiveBayes.Families[i].ModalDecision)} " +
                $"| {Label(evaluation.Rbac.Families[i].ModalDecision)} |");
        }

        sb.AppendLine();

        // ---- Table 7 ----
        sb.AppendLine("## Table 7 \u2014 headline accuracy and bootstrap intervals");
        sb.AppendLine();
        sb.AppendLine("| Model | Accuracy | 95% interval | TPR | FPR | MacroF1 | ROC AUC |");
        sb.AppendLine("|---|---|---|---|---|---|---|");
        foreach (var m in evaluation.PrimaryModels)
        {
            // Four decimals on FPR and AUC, matching HeadlineCsv. Two decimals rounded the
            // Naive Bayes figures to 1.00 and 1.00, which reads as a perfect classifier; the
            // measured values are 0.9975 and 0.9994 and the difference is the whole point of
            // the comparison.
            var auc = double.IsNaN(m.RocAuc) ? "n/a" : Num(m.RocAuc, 4);
            var left = FormattableString.Invariant(
                $"| {m.ModelName} | {m.Accuracy * 100.0:F2}% | {m.AccuracyInterval.ToPercentString()} ");
            var right = FormattableString.Invariant(
                $"| {m.TruePositiveRate:F2} | {m.FalsePositiveRate:F4} | {m.MacroF1:F3} | {auc} |");
            sb.AppendLine(left + right);
        }

        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant(
            $"Naive Bayes prior: lambda_0 = log(P(Step-up)/P(Allow)) = **{evaluation.NaiveBayesLambdaZero:F4}** nats."));
        sb.AppendLine(FormattableString.Invariant(
            $"Off the sevenths grid at **{evaluation.NaiveBayes.SeventhsPosition():F4}/7**."));
        sb.AppendLine(FormattableString.Invariant(
            $"Prior-neutralised overall accuracy: **{evaluation.NaiveBayesUniformPrior.Accuracy * 100.0:F2}%**."));
        sb.AppendLine();

        // ---- per family ----
        sb.AppendLine("## Per-family accuracy");
        sb.AppendLine();
        sb.AppendLine("| Family | Expected | Weighted | Naive Bayes | NB (uniform prior) |");
        sb.AppendLine("|---|---|---|---|---|");
        for (var i = 0; i < evaluation.Weighted.Families.Count; i++)
        {
            var w = evaluation.Weighted.Families[i];
            var nb = evaluation.NaiveBayes.Families[i].Accuracy * 100.0;
            var nbu = evaluation.NaiveBayesUniformPrior.Families[i].Accuracy * 100.0;
            sb.AppendLine(FormattableString.Invariant(
                $"| {w.ScenarioName} | {Label(w.Expected)} | {w.Accuracy * 100.0:F2}% | {nb:F2}% | {nbu:F2}% |"));
        }

        sb.AppendLine();

        // ---- Table 8 ----
        sb.AppendLine("## Table 8 \u2014 token-replay study");
        sb.AppendLine();
        sb.AppendLine("| Vector | Trials | Detection | False-allow | Behavioural floor fired |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var v in replay.Vectors)
        {
            sb.AppendLine(FormattableString.Invariant(
                $"| {v.Vector} | {v.Trials} | {v.DetectionRate:F2} | {v.FalseAllowRate:F2} | {v.BehaviouralFloorFirings}/{v.Trials} |"));
        }

        sb.AppendLine(FormattableString.Invariant(
            $"| **TOTAL** | **{replay.TotalTrials}** | **{replay.DetectionRate:F2}** | **{replay.FalseAllowRate:F2}** | **{replay.Vectors.Sum(v => v.BehaviouralFloorFirings)}/{replay.TotalTrials}** |"));
        sb.AppendLine();
        sb.AppendLine("The replay guarantee is verified per trial rather than inferred from the aggregate.");
        sb.AppendLine();

        // ---- ablation ----
        sb.AppendLine("## Figure 3 \u2014 leave-one-feature-out ablation");
        sb.AppendLine();
        sb.AppendLine("| Feature | Weight | MacroF1(-j) | Delta (exact) | Delta |");
        sb.AppendLine("|---|---|---|---|---|");
        foreach (var r in ablation.Rows.OrderByDescending(r => r.Delta).ThenBy(r => r.Feature, StringComparer.Ordinal))
        {
            var note = r.Comparable ? string.Empty : " *(not comparable)*";
            sb.AppendLine(FormattableString.Invariant(
                $"| {r.Feature}{note} | {r.Weight:F2} | {r.MacroF1WithoutFeature.ToDouble():F4} | {r.Delta} | {r.DeltaValue:F4} |"));
        }

        sb.AppendLine();
        var nullSetNames = string.Join(", ", ablation.NullSet.Select(r => r.Feature));
        sb.AppendLine(FormattableString.Invariant(
            $"Dominance ratio: **{ablation.DominanceRatio}** exactly. Null set: **{ablation.NullSet.Count} members** ({nullSetNames})."));
        sb.AppendLine();
        sb.AppendLine("> Both tails need qualification. The null set reflects scenario design, not");
        sb.AppendLine("> unimportance: none of those features is varied adversarially anywhere in the");
        sb.AppendLine("> corpus. The six-way tie is a corpus artefact: every single-family collapse costs");
        sb.AppendLine("> the same 4/27 by the symmetry of the one-versus-rest count. **The ablation on");
        sb.AppendLine("> this corpus can rank revocation against the rest, and nothing finer.**");
        sb.AppendLine();

        // ---- latency ----
        sb.AppendLine("## Decision latency");
        sb.AppendLine();
        sb.AppendLine("| Path | Engine | Median | p95 | p95/median | n |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var l in latency)
        {
            sb.AppendLine(FormattableString.Invariant(
                $"| {l.Path} | {l.Engine} | {l.MedianMs:F4} ms | {l.P95Ms:F4} ms | {l.DispersionRatio:F2} | {l.Iterations:N0} |"));
        }

        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant($"Measured on: {latency[0].Host}"));
        sb.AppendLine();
        sb.AppendLine("> The absolute decimals belong to the machine that measured them. The");
        sb.AppendLine("> p95/median ratio is host-dependent and is **not** a stable property of the");
        sb.AppendLine("> pipeline. Only the order of magnitude survives across machines.");
        sb.AppendLine();

        // ---- invariants ----
        sb.AppendLine("## Derivation invariants");
        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant(
            $"**{verification.Passed}/{verification.Total}** invariants hold, across {verification.Groups.Count} groups."));
        sb.AppendLine();
        sb.AppendLine("| Group | Passed |");
        sb.AppendLine("|---|---|");
        foreach (var group in verification.Groups)
        {
            var inGroup = verification.Invariants.Where(i => i.Group == group).ToList();
            sb.AppendLine($"| {group} | {inGroup.Count(i => i.Passed)}/{inGroup.Count} |");
        }

        sb.AppendLine();

        // ---- model parameters ----
        sb.AppendLine("## Table 4 \u2014 the weight vector as loaded");
        sb.AppendLine();
        sb.AppendLine("| Feature | Source | Weight |");
        sb.AppendLine("|---|---|---|");
        foreach (var (feature, weight) in _config.WeightsByCriticality)
        {
            sb.AppendLine(FormattableString.Invariant(
                $"| {feature} | {(FeatureNames.IsPki(feature) ? "PKI" : "Context")} | {weight:F2} |"));
        }

        sb.AppendLine(FormattableString.Invariant($"| **Σ** | | **{_config.Weights.Values.Sum():F2}** |"));
        sb.AppendLine();

        sb.AppendLine("## Table 3 \u2014 the override floors as loaded");
        sb.AppendLine();
        sb.AppendLine("| Condition | Floor | Effect |");
        sb.AppendLine("|---|---|---|");
        foreach (var rule in _config.Floors.Rules)
        {
            var condition = rule.RequiresCompanion
                ? FormattableString.Invariant(
                    $"f_{rule.Feature} >= {rule.Trigger:F2} AND exists j != issuer : f_j >= {_config.Floors.CompanionTau:F2}")
                : FormattableString.Invariant($"f_{rule.Feature} >= {rule.Trigger:F2}");

            var effect = rule.Effect == FloorEffect.Deny ? "Deny" : "Step-up";
            var expression = rule.Effect == FloorEffect.Deny ? "theta_high + eps" : "theta_low + eps";

            sb.AppendLine(FormattableString.Invariant(
                $"| {condition} | {expression} = {rule.Floor:F2} | {effect} |"));
        }

        sb.AppendLine();
        var t = _config.Thresholds;
        sb.AppendLine(FormattableString.Invariant(
            $"Thresholds: theta_low = {t.ThetaLow:F2}, theta_high = {t.ThetaHigh:F2}, epsilon = {t.Epsilon:F2}."));

        return sb.ToString();
    }

    // -----------------------------------------------------------------
    private static string Label(Decision d) => d switch
    {
        Decision.Allow => "allow",
        Decision.StepUp => "step-up",
        Decision.Deny => "deny",
        _ => d.ToString().ToLowerInvariant(),
    };

    private static string Num(double value, int decimals)
        => value.ToString("F" + decimals.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);

    private static string Quote(string value)
        => "\"" + (value ?? string.Empty).Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
}
