using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Util;

namespace RiskGate.Core.Evaluation;

/// <summary>One drawn sample: its family, its normalised features, and the expected verdict.</summary>
public sealed record CorpusSample(
    string ScenarioId,
    string ScenarioName,
    int Repeat,
    int Index,
    FeatureVector Features,
    Decision Expected);

/// <summary>
/// The seeded synthetic corpus of Derivation §21–§22 and Thesis §3.6.
/// <para>
/// 50 independent repeats of 80 samples per scenario family gives 4,000 decisions
/// per family and 28,000 across the seven-family set. Within a family the fixed
/// feature values of the scenario definition are held to their declared range while
/// the remaining features are drawn from the nominal band, so repeats exercise the
/// model across the variation the scenario admits rather than re-running one input.
/// </para>
/// <para>
/// Draw order is a stable function of (seed, family, repeat, sample index, feature),
/// so the corpus is identical no matter how many families are requested, in what
/// order, or on how many threads  which is what makes "seed 17 reproduces every
/// reported figure exactly" a property rather than a hope.
/// </para>
/// </summary>
public sealed class ScenarioCorpus
{
    private readonly RiskConfig _config;

    public ScenarioCorpus(RiskConfig config) => _config = config;

    public ScenarioCorpus()
        : this(RiskConfigLoader.Default)
    {
    }

    public RiskConfig Config => _config;

    /// <summary>The seven primary families, in configuration order.</summary>
    public IReadOnlyList<ScenarioDefinition> Families => _config.Scenarios;

    /// <summary>Total decisions in a full run: families x repeats x samples (28,000).</summary>
    public int TotalDecisions(int? repeats = null, int? samplesPerRepeat = null)
        => Families.Count
           * (repeats ?? _config.Evaluation.Repeats)
           * (samplesPerRepeat ?? _config.Evaluation.SamplesPerRepeat);

    /// <summary>Draws every sample of every family, ordered family-major then repeat-major.</summary>
    public IEnumerable<CorpusSample> Draw(int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        foreach (var family in Families)
        {
            foreach (var sample in DrawFamily(family, seed, repeats, samplesPerRepeat))
            {
                yield return sample;
            }
        }
    }

    /// <summary>Draws every sample of one family.</summary>
    public IEnumerable<CorpusSample> DrawFamily(
        ScenarioDefinition family, int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var effectiveSeed = seed ?? _config.Evaluation.Seed;
        var effectiveRepeats = repeats ?? _config.Evaluation.Repeats;
        var effectiveSamples = samplesPerRepeat ?? _config.Evaluation.SamplesPerRepeat;

        for (var repeat = 0; repeat < effectiveRepeats; repeat++)
        {
            foreach (var sample in DrawRepeat(family, repeat, effectiveSeed, effectiveSamples))
            {
                yield return sample;
            }
        }
    }

    /// <summary>
    /// Draws one repeat of one family. The stream id is derived from the family and the
    /// repeat index, so repeat 7 of near_expiry is byte-identical whether it is drawn
    /// alone or as part of a full 28,000-decision sweep.
    /// </summary>
    public IEnumerable<CorpusSample> DrawRepeat(
        ScenarioDefinition family, int repeat, int? seed = null, int? samplesPerRepeat = null)
    {
        var effectiveSeed = seed ?? _config.Evaluation.Seed;
        var effectiveSamples = samplesPerRepeat ?? _config.Evaluation.SamplesPerRepeat;
        var rng = StreamFor(effectiveSeed, family, repeat);

        for (var i = 0; i < effectiveSamples; i++)
        {
            yield return new CorpusSample(
                family.Id, family.Name, repeat, i, DrawOne(family, rng), family.Expected);
        }
    }

    /// <summary>
    /// The RNG stream for one (family, repeat) pair. Families are separated by their
    /// position in the configuration and repeats by index, combined into a stream id
    /// that cannot collide for any corpus this protocol can express.
    /// </summary>
    private DeterministicRandom StreamFor(int seed, ScenarioDefinition family, int repeat)
    {
        var familyIndex = 0;
        for (var i = 0; i < _config.Scenarios.Count; i++)
        {
            if (string.Equals(_config.Scenarios[i].Id, family.Id, StringComparison.Ordinal))
            {
                familyIndex = i + 1;
                break;
            }
        }

        if (familyIndex == 0)
        {
            // Supplementary families (S8, S9) live above the primary block so they can
            // never perturb the primary corpus's draws.
            familyIndex = 100 + Math.Abs(StringComparer.Ordinal.GetHashCode(family.Id) % 100);
        }

        var streamId = ((ulong)familyIndex << 32) | (uint)repeat;
        return DeterministicRandom.ForStream(seed, streamId + 1);
    }

    /// <summary>
    /// Draws one sample. Every one of the eleven features is drawn in canonical §4.10
    /// order, from the scenario's declared range where one exists and from the nominal
    /// band otherwise. Drawing in a fixed order for every family keeps the stream
    /// aligned so that changing one family's ranges cannot shift another's draws.
    /// </summary>
    private FeatureVector DrawOne(ScenarioDefinition family, DeterministicRandom rng)
    {
        var e = _config.Evaluation;
        var values = new Dictionary<string, double>(StringComparer.Ordinal);

        foreach (var feature in FeatureNames.All)
        {
            var range = family.Fixed.TryGetValue(feature, out var declared)
                ? declared
                : new SamplingRange(e.NominalMin, e.NominalMax);

            // A point range still consumes a draw, so adding or removing a fixed value
            // does not desynchronise the rest of the vector.
            var draw = rng.NextDouble();
            values[feature] = range.IsPoint ? range.Min : range.Min + (draw * (range.Max - range.Min));
        }

        return FeatureVector.Create(values);
    }

    /// <summary>
    /// Materialises the full corpus once, grouped by family. Callers that run several
    /// models over the same corpus must use this so that all three comparators see the
    /// identical 28,000 decisions  which is what makes the comparison exact rather
    /// than merely contemporaneous (Thesis §3.2).
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<CorpusSample>> Materialise(
        int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var byFamily = new Dictionary<string, IReadOnlyList<CorpusSample>>(StringComparer.Ordinal);

        foreach (var family in Families)
        {
            byFamily[family.Id] = DrawFamily(family, seed, repeats, samplesPerRepeat).ToList();
        }

        return byFamily;
    }

    /// <summary>
    /// Draws one supplementary family (S8 aggregate_stepup, S9 expired_cert). These are
    /// never merged into the primary corpus  folding an eighth family would change every
    /// gridline, make RBAC 1/8 = 12.50%, and retroactively invalidate every value derived
    /// in §23 (Derivation §26.1).
    /// </summary>
    public IEnumerable<CorpusSample> DrawSupplementary(
        string idOrName, int? seed = null, int? repeats = null, int? samplesPerRepeat = null)
    {
        var family = _config.SupplementaryScenarios.Scenarios.FirstOrDefault(s =>
                         string.Equals(s.Id, idOrName, StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(s.Name, idOrName, StringComparison.OrdinalIgnoreCase))
                     ?? throw new ArgumentException($"No supplementary scenario '{idOrName}'.", nameof(idOrName));

        return DrawFamily(family, seed, repeats, samplesPerRepeat);
    }
}
