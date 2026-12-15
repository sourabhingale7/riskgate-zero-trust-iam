using System.Collections;
using System.Collections.ObjectModel;
using System.Globalization;
using RiskGate.Core.Configuration;

namespace RiskGate.Core.Features;

/// <summary>
/// The normalised observation: eleven values in [0, 1], bigger = riskier.
/// <para>
/// This is the object the scorer consumes. It is deliberately immutable and
/// deliberately total  every one of the eleven canonical features has a value,
/// so no scoring path can silently read a missing signal as zero.
/// </para>
/// </summary>
public sealed class FeatureVector : IReadOnlyDictionary<string, double>
{
    private readonly ReadOnlyDictionary<string, double> _values;

    private FeatureVector(Dictionary<string, double> values)
        => _values = new ReadOnlyDictionary<string, double>(values);

    /// <summary>Builds a vector, validating totality and the [0, 1] contract.</summary>
    public static FeatureVector Create(IReadOnlyDictionary<string, double> values)
    {
        var copy = new Dictionary<string, double>(StringComparer.Ordinal);

        foreach (var feature in FeatureNames.All)
        {
            if (!values.TryGetValue(feature, out var v))
            {
                throw new ArgumentException(
                    $"Feature vector is missing '{feature}'. All eleven features of §1 must be present.",
                    nameof(values));
            }

            if (double.IsNaN(v) || double.IsInfinity(v))
            {
                throw new ArgumentException(
                    $"Feature '{feature}' is {v.ToString(CultureInfo.InvariantCulture)}; values must be finite.",
                    nameof(values));
            }

            if (v < 0.0 || v > 1.0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(values),
                    v,
                    $"Feature '{feature}' is outside [0, 1]. The normalisation contract of §4 is violated.");
            }

            copy[feature] = v;
        }

        foreach (var supplied in values.Keys)
        {
            if (!FeatureNames.IsKnown(supplied))
            {
                throw new ArgumentException($"Unknown feature '{supplied}' supplied to the vector.", nameof(values));
            }
        }

        return new FeatureVector(copy);
    }

    /// <summary>A vector in which every feature reads zero  the perfectly clean request.</summary>
    public static FeatureVector Zero()
        => Create(FeatureNames.All.ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal));

    /// <summary>A vector in which every feature is maxed  used by Theorem 3 checks.</summary>
    public static FeatureVector One()
        => Create(FeatureNames.All.ToDictionary(f => f, _ => 1.0, StringComparer.Ordinal));

    /// <summary>A vector that is zero everywhere except <paramref name="feature"/> (the unit bump e_j of §6 Step 5).</summary>
    public static FeatureVector UnitBump(string feature, double value = 1.0)
    {
        var d = FeatureNames.All.ToDictionary(f => f, _ => 0.0, StringComparer.Ordinal);
        if (!d.ContainsKey(feature))
        {
            throw new ArgumentException($"Unknown feature '{feature}'.", nameof(feature));
        }

        d[feature] = value;
        return Create(d);
    }

    public double this[string feature]
        => _values.TryGetValue(feature, out var v)
            ? v
            : throw new KeyNotFoundException($"Unknown feature '{feature}'.");

    public IEnumerable<string> Keys => _values.Keys;

    public IEnumerable<double> Values => _values.Values;

    public int Count => _values.Count;

    public bool ContainsKey(string key) => _values.ContainsKey(key);

    public bool TryGetValue(string key, out double value) => _values.TryGetValue(key, out value);

    public IEnumerator<KeyValuePair<string, double>> GetEnumerator() => _values.GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>Returns a copy with one feature replaced. Used by the ablation and by tests.</summary>
    public FeatureVector With(string feature, double value)
    {
        var d = new Dictionary<string, double>(_values, StringComparer.Ordinal);
        if (!d.ContainsKey(feature))
        {
            throw new ArgumentException($"Unknown feature '{feature}'.", nameof(feature));
        }

        d[feature] = value;
        return Create(d);
    }

    /// <summary>Returns a copy with several features replaced.</summary>
    public FeatureVector With(IReadOnlyDictionary<string, double> overrides)
    {
        var d = new Dictionary<string, double>(_values, StringComparer.Ordinal);
        foreach (var (k, v) in overrides)
        {
            if (!d.ContainsKey(k))
            {
                throw new ArgumentException($"Unknown feature '{k}'.", nameof(overrides));
            }

            d[k] = v;
        }

        return Create(d);
    }

    /// <summary>Coordinatewise ordering used by the monotonicity axiom A2 and Theorem 2(ii).</summary>
    public bool IsCoordinatewiseAtMost(FeatureVector other)
        => FeatureNames.All.All(f => this[f] <= other[f] + 1e-12);

    /// <summary>The eleven values in canonical §4.10 order  the array form used by the comparators.</summary>
    public double[] ToArray() => FeatureNames.All.Select(f => this[f]).ToArray();

    /// <summary>Builds a vector from the canonical §4.10-ordered array.</summary>
    public static FeatureVector FromArray(IReadOnlyList<double> ordered)
    {
        if (ordered.Count != FeatureNames.All.Count)
        {
            throw new ArgumentException(
                $"Expected {FeatureNames.All.Count} values in canonical order; received {ordered.Count}.",
                nameof(ordered));
        }

        var d = new Dictionary<string, double>(StringComparer.Ordinal);
        for (var i = 0; i < ordered.Count; i++)
        {
            d[FeatureNames.All[i]] = ordered[i];
        }

        return Create(d);
    }

    public override string ToString()
        => string.Join(", ", FeatureNames.All.Select(f =>
            FormattableString.Invariant($"{f}={this[f]:0.####}")));
}
