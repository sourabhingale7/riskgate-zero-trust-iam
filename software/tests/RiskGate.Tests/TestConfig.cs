using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;

namespace RiskGate.Tests;

/// Shared fixtures. The suite always loads the real config/risk_config.yaml
/// so that a test can never pass against a configuration the shipped artefact does
/// not use.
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

    /// The canonical configuration, loaded once for the whole suite.
    public static RiskConfig Config => Instance.Value;

    public static RiskScorer Scorer() => new(Config);

    public static FeatureMaps Maps() => new(Config);

    public static FeatureExtractor Extractor() => new(Config);

    public static ScenarioCorpus Corpus() => new(Config);

    public static EvaluationHarness Harness() => new(Config);

    /// Tolerance for comparisons that should be exact but pass through doubles.
    public const double Tolerance = 1e-9;

    /// A vector that is zero everywhere except the named feature.
    public static FeatureVector Only(string feature, double value = 1.0)
        => FeatureVector.UnitBump(feature, value);

    /// A vector built from named overrides on an otherwise clean request.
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
