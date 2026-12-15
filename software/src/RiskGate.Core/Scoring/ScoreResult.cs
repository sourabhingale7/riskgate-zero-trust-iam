using System.Collections.ObjectModel;
using System.Globalization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;

namespace RiskGate.Core.Scoring;

/// A floor rule that fired on a request, with the value that fired it.
public sealed record FiredFloor(string Name, string Feature, double Trigger, double Value, double Floor, FloorEffect Effect)
{
    public override string ToString() => FormattableString.Invariant(
        $"{Name} ({Feature} = {Value:0.####} >= {Trigger:0.####}) -> {Floor:0.##} [{Effect}]");
}

/// The complete, auditable outcome of scoring one request.
/// Everything an auditor, a regulator or Article 22 could ask for is here: the
/// normalised inputs, the per-feature contributions that answer "why", the linear
/// core, the floor that fired (if any), the composite and the banded decision.
public sealed class ScoreResult
{
    internal ScoreResult(
        FeatureVector rawFeatures,
        FeatureVector foldedFeatures,
        ReadOnlyDictionary<string, double> contributions,
        double linearScore,
        double floorValue,
        ReadOnlyCollection<FiredFloor> firedFloors,
        double compositeScore,
        Decision decision,
        ThresholdConfig thresholds)
    {
        RawFeatures = rawFeatures;
        Features = foldedFeatures;
        Contributions = contributions;
        LinearScore = linearScore;
        FloorValue = floorValue;
        FiredFloors = firedFloors;
        CompositeScore = compositeScore;
        Decision = decision;
        Thresholds = thresholds;
    }

    /// The eleven features as extracted, before the replay fold.
    public FeatureVector RawFeatures { get; }

    /// The eleven features after the replay fold: behavioural_deviation now carries
    /// max(f_behav_raw, f_replay). This is the vector the floors are evaluated on.
    public FeatureVector Features { get; }

    /// c_i = w_i f_i -- the audit envelope's answer to "why".
    public ReadOnlyDictionary<string, double> Contributions { get; }

    /// S_lin = Sum w_i f_i, bounded in [0, 1] since it is a convex combination.
    public double LinearScore { get; }

    /// Phi(x) = max over fired floors; 0 if none fire.
    public double FloorValue { get; }

    /// Every floor rule whose predicate fired, in configuration order.
    public ReadOnlyCollection<FiredFloor> FiredFloors { get; }

    /// S = clip(max(S_lin, Phi), 0, 1) -- the final composite score.
    public double CompositeScore { get; }

    /// The banded decision: Allow, Step-up or Deny.
    public Decision Decision { get; }

    public ThresholdConfig Thresholds { get; }

    /// True when Stage 2 raised the score above what the core alone produced.
    public bool FloorWasDecisive => FloorValue > LinearScore + 1e-12;

    /// The verdict the linear core alone would have returned -- the counterfactual
    /// that shows whether an override floor was needed to reach the actual decision.
    public Decision CoreOnlyDecision => RiskScorer.Band(LinearScore, Thresholds);

    /// The name of the decisive floor, or null when the core decided.
    public string? DecisiveFloorName =>
        FiredFloors.Count == 0
            ? null
            : FiredFloors.OrderByDescending(f => f.Floor).First().Name;

    public override string ToString()
    {
        var via = FiredFloors.Count == 0 ? "(no floor)" : $"via {DecisiveFloorName}";
        return FormattableString.Invariant(
            $"S_lin={LinearScore:0.#####}, Phi={FloorValue:0.##}, S={CompositeScore:0.#####} -> {Decision} {via}");
    }

    /// A human-readable explanation suitable for an audit record or the desktop UI.
    public string Explain()
    {
        var lines = new List<string>
        {
            FormattableString.Invariant($"Decision: {Decision}   S = {CompositeScore:0.#####}"),
            FormattableString.Invariant(
                $"Bands: Allow <= {Thresholds.ThetaLow:0.##} < Step-up <= {Thresholds.ThetaHigh:0.##} < Deny"),
            string.Empty,
            FormattableString.Invariant($"Stage 1 -- linear core   S_lin = {LinearScore:0.#####}"),
        };

        foreach (var feature in FeatureNames.Weighted)
        {
            var contribution = Contributions[feature];
            lines.Add(FormattableString.Invariant(
                $"    {feature,-24} f={Features[feature]:0.####}  x w={contribution / Math.Max(Features[feature], 1e-12):0.##}  -> {contribution:0.#####}"));
        }

        lines.Add(string.Empty);
        if (FiredFloors.Count == 0)
        {
            lines.Add("Stage 2 -- no override floor fired; Phi = 0, so S = S_lin.");
        }
        else
        {
            lines.Add(FormattableString.Invariant($"Stage 2 -- override floors, Phi = {FloorValue:0.##}"));
            foreach (var f in FiredFloors)
            {
                lines.Add("    " + f);
            }

            lines.Add(FormattableString.Invariant(
                $"    Composite S = clip(max({LinearScore:0.#####}, {FloorValue:0.##})) = {CompositeScore:0.#####}"));
            lines.Add(FormattableString.Invariant(
                $"    Core alone would have returned: {CoreOnlyDecision}"));
        }

        return string.Join(Environment.NewLine, lines);
    }
}
