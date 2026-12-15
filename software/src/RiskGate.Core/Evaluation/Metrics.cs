using System.Globalization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Util;

namespace RiskGate.Core.Evaluation;

/// <summary>One-versus-rest counts for a single class.</summary>
public sealed record ClassCounts(Decision Class, long TruePositives, long FalsePositives, long FalseNegatives)
{
    /// <summary>F1_c = 2 TP / (2 TP + FP + FN), computed exactly.</summary>
    public Rational F1Exact
    {
        get
        {
            var denominator = (2 * TruePositives) + FalsePositives + FalseNegatives;
            return denominator == 0
                // No sample of this class exists and none was predicted: the class is
                // vacuous. Scoring it 0 rather than 1 keeps macro-F1 conservative and
                // matches the convention used throughout Derivation §25.1.
                ? Rational.Zero
                : new Rational(2 * TruePositives, denominator);
        }
    }

    public double F1 => F1Exact.ToDouble();

    public long Support => TruePositives + FalseNegatives;
}

/// <summary>
/// Decision-quality metrics for a three-class decision (Derivation §15).
/// <para>
/// Macro, not micro: the 1:1:5 scenario mix is a design artefact, not a claim about
/// production traffic, so macro-averaging refuses to let the populous Step-up class
/// dominate. TPR and FPR collapse the codomain by escalation: the positive class is
/// {Step-up, Deny} and the negative class is {Allow}.
/// </para>
/// </summary>
public sealed class ConfusionMatrix
{
    private readonly long[,] _counts = new long[3, 3];

    /// <summary>Records one decision: what was expected against what was returned.</summary>
    public void Record(Decision expected, Decision actual)
    {
        _counts[(int)expected, (int)actual]++;
        Total++;
    }

    public long Total { get; private set; }

    public long this[Decision expected, Decision actual] => _counts[(int)expected, (int)actual];

    public long Correct
    {
        get
        {
            long correct = 0;
            for (var i = 0; i < 3; i++)
            {
                correct += _counts[i, i];
            }

            return correct;
        }
    }

    /// <summary>Overall accuracy as an exact rational  the k/7 grid of P14 lives here.</summary>
    public Rational AccuracyExact => Total == 0 ? Rational.Zero : new Rational(Correct, Total);

    public double Accuracy => AccuracyExact.ToDouble();

    public ClassCounts CountsFor(Decision c)
    {
        long tp = _counts[(int)c, (int)c];
        long fp = 0, fn = 0;

        for (var i = 0; i < 3; i++)
        {
            if (i != (int)c)
            {
                fp += _counts[i, (int)c];   // predicted c, truth something else
                fn += _counts[(int)c, i];   // truth c, predicted something else
            }
        }

        return new ClassCounts(c, tp, fp, fn);
    }

    /// <summary>MacroF1 = (1/3) Sum_c F1_c, computed exactly (Derivation §15).</summary>
    public Rational MacroF1Exact
    {
        get
        {
            var sum = Rational.Zero;
            foreach (var c in new[] { Decision.Allow, Decision.StepUp, Decision.Deny })
            {
                sum += CountsFor(c).F1Exact;
            }

            return sum / Rational.FromInt(3);
        }
    }

    public double MacroF1 => MacroF1Exact.ToDouble();

    /// <summary>Positive class under the escalation binarisation: {Step-up, Deny}.</summary>
    public static bool IsEscalation(Decision d) => d != Decision.Allow;

    /// <summary>
    /// TPR = escalated positives / all positives, where "positive" means the request
    /// genuinely should not be admitted unconditionally (Derivation §15).
    /// </summary>
    public double TruePositiveRate
    {
        get
        {
            long tp = 0, positives = 0;
            for (var e = 0; e < 3; e++)
            {
                if (!IsEscalation((Decision)e))
                {
                    continue;
                }

                for (var a = 0; a < 3; a++)
                {
                    positives += _counts[e, a];
                    if (IsEscalation((Decision)a))
                    {
                        tp += _counts[e, a];
                    }
                }
            }

            return positives == 0 ? 0.0 : (double)tp / positives;
        }
    }

    /// <summary>FPR = escalated negatives / all negatives  honest traffic challenged.</summary>
    public double FalsePositiveRate
    {
        get
        {
            long fp = 0, negatives = 0;
            for (var a = 0; a < 3; a++)
            {
                negatives += _counts[(int)Decision.Allow, a];
                if (IsEscalation((Decision)a))
                {
                    fp += _counts[(int)Decision.Allow, a];
                }
            }

            return negatives == 0 ? 0.0 : (double)fp / negatives;
        }
    }

    /// <summary>A readable 3x3 grid for the console and the desktop client.</summary>
    public string Render()
    {
        var names = new[] { "Allow", "Step-up", "Deny" };
        var lines = new List<string> { "                  predicted" };
        lines.Add("  expected  |   Allow  Step-up     Deny");
        lines.Add("  ----------+---------------------------");
        for (var e = 0; e < 3; e++)
        {
            var row = string.Join(
                string.Empty,
                Enumerable.Range(0, 3).Select(a => _counts[e, a].ToString(CultureInfo.InvariantCulture).PadLeft(9)));
            lines.Add($"  {names[e],-9} |{row}");
        }

        return string.Join(Environment.NewLine, lines);
    }
}

/// <summary>Discriminative performance over the continuous score, prior to thresholding.</summary>
public static class RocAnalysis
{
    /// <summary>
    /// ROC AUC computed as P(S_pos &gt; S_neg) + 0.5 P(S_pos = S_neg)  the
    /// Mann-Whitney U statistic, which handles ties correctly and is exact rather
    /// than a trapezoidal approximation over a sampled threshold grid.
    /// </summary>
    public static double AreaUnderCurve(IReadOnlyList<double> positiveScores, IReadOnlyList<double> negativeScores)
    {
        if (positiveScores.Count == 0 || negativeScores.Count == 0)
        {
            return double.NaN;
        }

        // Rank-based computation: O(n log n) rather than the O(n*m) pairwise form,
        // which matters at 24,000 x 4,000.
        var all = new List<(double Score, bool Positive)>(positiveScores.Count + negativeScores.Count);
        all.AddRange(positiveScores.Select(s => (s, true)));
        all.AddRange(negativeScores.Select(s => (s, false)));
        all.Sort((x, y) => x.Score.CompareTo(y.Score));

        var ranks = new double[all.Count];
        var i = 0;
        while (i < all.Count)
        {
            var j = i;
            while (j + 1 < all.Count && all[j + 1].Score.Equals(all[i].Score))
            {
                j++;
            }

            // Mid-rank for ties, which is what contributes the 0.5 term.
            var averageRank = ((i + 1) + (j + 1)) / 2.0;
            for (var k = i; k <= j; k++)
            {
                ranks[k] = averageRank;
            }

            i = j + 1;
        }

        double rankSumPositive = 0.0;
        for (var k = 0; k < all.Count; k++)
        {
            if (all[k].Positive)
            {
                rankSumPositive += ranks[k];
            }
        }

        double n1 = positiveScores.Count;
        double n2 = negativeScores.Count;
        var u = rankSumPositive - (n1 * (n1 + 1) / 2.0);
        return u / (n1 * n2);
    }

    /// <summary>
    /// The operating point adopted by the thesis: the highest TPR attainable subject
    /// to FPR &lt;= <paramref name="maxFpr"/> (Thesis §3.5, §6.1).
    /// </summary>
    public static (double Threshold, double Tpr, double Fpr) OperatingPoint(
        IReadOnlyList<double> positiveScores, IReadOnlyList<double> negativeScores, double maxFpr = 0.05)
    {
        var candidates = positiveScores.Concat(negativeScores).Distinct().OrderBy(s => s).ToList();
        var best = (Threshold: double.PositiveInfinity, Tpr: 0.0, Fpr: 0.0);

        foreach (var threshold in candidates)
        {
            // "Escalate when S >= threshold".
            var tpr = positiveScores.Count(s => s >= threshold) / (double)positiveScores.Count;
            var fpr = negativeScores.Count(s => s >= threshold) / (double)negativeScores.Count;

            if (fpr <= maxFpr && tpr > best.Tpr)
            {
                best = (threshold, tpr, fpr);
            }
        }

        return best;
    }

    /// <summary>
    /// The ROC curve itself, as the (FPR, TPR) points a reader can plot.
    /// <para>
    /// Figure 2 is a picture of this. Drawing that figure from the AUC alone would
    /// mean inventing the shape of a curve from a single summary statistic  two very
    /// different classifiers can share an AUC. The points are therefore computed from
    /// the same scores the AUC is computed from, so the figure and the number in
    /// Table 7 cannot disagree.
    /// </para>
    /// <para>
    /// Thresholds are the distinct observed scores, descending, under the rule
    /// "escalate when S &gt;= threshold". The curve is anchored at (0,0) and (1,1) so
    /// it spans the unit square regardless of the score range a model happens to emit.
    /// </para>
    /// </summary>
    public static IReadOnlyList<(double Fpr, double Tpr, double Threshold)> Curve(
        IReadOnlyList<double> positiveScores, IReadOnlyList<double> negativeScores)
    {
        if (positiveScores.Count == 0 || negativeScores.Count == 0)
        {
            return Array.Empty<(double, double, double)>();
        }

        var positives = positiveScores.OrderBy(s => s).ToArray();
        var negatives = negativeScores.OrderBy(s => s).ToArray();

        var points = new List<(double Fpr, double Tpr, double Threshold)>
        {
            (0.0, 0.0, double.PositiveInfinity),
        };

        foreach (var threshold in positiveScores.Concat(negativeScores)
                     .Distinct()
                     .OrderByDescending(s => s))
        {
            // CountAtOrAbove on a sorted array: binary search rather than a linear
            // scan, because this runs over 28,000 scores at every distinct threshold.
            var tpr = CountAtOrAbove(positives, threshold) / (double)positives.Length;
            var fpr = CountAtOrAbove(negatives, threshold) / (double)negatives.Length;
            points.Add((fpr, tpr, threshold));
        }

        points.Add((1.0, 1.0, double.NegativeInfinity));
        return points;
    }

    private static int CountAtOrAbove(double[] sortedAscending, double threshold)
    {
        var lo = 0;
        var hi = sortedAscending.Length;

        while (lo < hi)
        {
            var mid = lo + ((hi - lo) / 2);
            if (sortedAscending[mid] >= threshold)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }

        return sortedAscending.Length - lo;
    }
}

/// <summary>A percentile bootstrap confidence interval.</summary>
public sealed record ConfidenceInterval(double Lower, double Upper, double Point)
{
    /// <summary>True when every repeat produced the same value, so the interval is a point (P12).</summary>
    public bool IsDegenerate => Math.Abs(Upper - Lower) < 1e-12;

    public override string ToString()
        => FormattableString.Invariant($"[{Lower:F2}, {Upper:F2}]");

    public string ToPercentString()
        => FormattableString.Invariant($"[{Lower * 100.0:F2}, {Upper * 100.0:F2}]");
}

/// <summary>
/// The percentile bootstrap of Derivation §16 and Thesis §3.6.
/// <para>
/// P12 (degenerate-interval lemma). If every repeat gives the same value theta*, then
/// CI95 = [theta*, theta*]: every resample draws from a multiset of identical values,
/// so every resample statistic is theta* and both percentiles equal theta*. When
/// Chapter 6 reports [100.0, 100.0] for the weighted model, that interval is the
/// statement "zero variation across fifty repeats"  a provable consequence of the
/// floor construction on this corpus, not miraculous precision.
/// </para>
/// </summary>
public static class Bootstrap
{
    /// <summary>
    /// Resamples the per-repeat estimates B times with replacement and returns the
    /// percentile interval of the resample means.
    /// </summary>
    public static ConfidenceInterval PercentileInterval(
        IReadOnlyList<double> perRepeatEstimates,
        int resamples,
        double confidenceLevel,
        long seed)
    {
        if (perRepeatEstimates.Count == 0)
        {
            throw new ArgumentException("Bootstrap requires at least one per-repeat estimate.", nameof(perRepeatEstimates));
        }

        var point = perRepeatEstimates.Average();

        // P12  short-circuit the degenerate case exactly rather than relying on the
        // resampling to reproduce it to floating-point precision.
        if (perRepeatEstimates.All(v => Math.Abs(v - perRepeatEstimates[0]) < 1e-15))
        {
            return new ConfidenceInterval(perRepeatEstimates[0], perRepeatEstimates[0], perRepeatEstimates[0]);
        }

        var rng = new DeterministicRandom(seed, streamId: 0xB007_5747UL);
        var means = new double[resamples];

        for (var b = 0; b < resamples; b++)
        {
            var sum = 0.0;
            for (var i = 0; i < perRepeatEstimates.Count; i++)
            {
                sum += perRepeatEstimates[rng.NextInt(perRepeatEstimates.Count)];
            }

            means[b] = sum / perRepeatEstimates.Count;
        }

        Array.Sort(means);

        var alpha = 1.0 - confidenceLevel;
        var lower = Percentile(means, alpha / 2.0);
        var upper = Percentile(means, 1.0 - (alpha / 2.0));

        return new ConfidenceInterval(lower, upper, point);
    }

    /// <summary>Linear-interpolated percentile of a sorted array.</summary>
    public static double Percentile(IReadOnlyList<double> sorted, double p)
    {
        if (sorted.Count == 0)
        {
            throw new ArgumentException("Percentile of an empty sample is undefined.", nameof(sorted));
        }

        if (sorted.Count == 1)
        {
            return sorted[0];
        }

        var position = p * (sorted.Count - 1);
        var lowerIndex = (int)Math.Floor(position);
        var upperIndex = (int)Math.Ceiling(position);

        if (lowerIndex == upperIndex)
        {
            return sorted[lowerIndex];
        }

        var weight = position - lowerIndex;
        return (sorted[lowerIndex] * (1.0 - weight)) + (sorted[upperIndex] * weight);
    }
}
