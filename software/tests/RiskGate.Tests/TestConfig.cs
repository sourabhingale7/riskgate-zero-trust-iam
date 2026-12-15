using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;

namespace RiskGate.Tests;

/// <summary>
/// Shared fixtures. The suite always loads the real <c>config/risk_config.yaml</c>
/// so that a test can never pass against a configuration the shipped artefact does
/// not use.
/// </summary>
public static class TestConfig
{
    private static readonly Lazy<RiskConfig> Instance = new(() =>
    {
        var path = RiskConfigLoader.DiscoverPath()
                   ?? throw new InvalidOperationException(
                       "config/risk_config.yaml could not be located from the test working directory. " +
                       "Set RISKGATE_CONFIG to its path.");

        return RiskConfigLoader.LoadFromFile(path);
    });

    /// <summary>The canonical configuration, loaded once for the whole suite.</summary>
    public static RiskConfig Config => Instance.Value;

    public static RiskScorer Scorer() => new(Config);

    public static FeatureMaps Maps() => new(Config);

    public static FeatureExtractor Extractor() => new(Config);

    public static ScenarioCorpus Corpus() => new(Config);

    public static EvaluationHarness Harness() => new(Config);

    /// <summary>Tolerance for comparisons that should be exact but pass through doubles.</summary>
    public const double Tolerance = 1e-9;

    /// <summary>A vector that is zero everywhere except the named feature.</summary>
    public static FeatureVector Only(string feature, double value = 1.0)
        => FeatureVector.UnitBump(feature, value);

    /// <summary>A vector built from named overrides on an otherwise clean request.</summary>
    public static FeatureVector Clean(params (string Feature, double Value)[] overrides)
    {
        var v = FeatureVector.Zero();
        foreach (var (feature, value) in overrides)
        {
            v = v.With(feature, value);
        }

        return v;
    }
}
