namespace RiskGate.Core.Util;

/// <summary>
/// A permanently reproducible pseudo-random source (PCG-XSH-RR 64/32, O'Neill 2014).
/// <para>
/// The evaluation protocol pins seed 17 so that "every execution reproduces every
/// reported figure exactly" (Derivation §21; Thesis §3.6). <c>System.Random</c>
/// cannot carry that promise: its sequence for a given seed is explicitly not part
/// of the .NET contract and has changed between runtime versions. PCG32 is a fixed,
/// fully specified algorithm, so a figure produced today reproduces on any machine,
/// any runtime, any year.
/// </para>
/// <para>
/// <see cref="NextDouble"/> is half-open on [0, 1) exactly as
/// <c>Random.NextDouble()</c> is  the property Derivation §22.1 notes was doing a
/// design constraint's work before the S3 range was tightened to [0.40, 0.99].
/// The configuration no longer depends on it, but the semantics are preserved so
/// the two engines agree.
/// </para>
/// </summary>
public sealed class DeterministicRandom
{
    private const ulong Multiplier = 6364136223846793005UL;
    private const ulong DefaultIncrement = 1442695040888963407UL;

    private ulong _state;
    private readonly ulong _increment;

    /// <summary>Creates a stream from a seed, optionally selecting a distinct stream id.</summary>
    public UInt64 Seed { get; }

    public DeterministicRandom(long seed, ulong streamId = 0)
    {
        Seed = unchecked((ulong)seed);

        // The increment must be odd; the low bit selects nothing, so it is forced to 1.
        _increment = (streamId << 1) | 1UL;
        if (streamId == 0)
        {
            _increment = DefaultIncrement | 1UL;
        }

        _state = 0UL;
        NextUInt32();
        _state += Seed;
        NextUInt32();
    }

    /// <summary>A uniformly distributed 32-bit value.</summary>
    public uint NextUInt32()
    {
        var old = _state;
        _state = unchecked((old * Multiplier) + _increment);

        var xorShifted = (uint)(((old >> 18) ^ old) >> 27);
        var rot = (int)(old >> 59);
        return (xorShifted >> rot) | (xorShifted << ((-rot) & 31));
    }

    /// <summary>A uniformly distributed 64-bit value.</summary>
    public ulong NextUInt64() => ((ulong)NextUInt32() << 32) | NextUInt32();

    /// <summary>
    /// A uniform double in [0, 1). Built from 53 random bits so every representable
    /// double in the interval is reachable with the correct probability.
    /// </summary>
    public double NextDouble() => (NextUInt64() >> 11) * (1.0 / 9007199254740992.0);

    /// <summary>A uniform double in [min, max). When min == max the point value is returned.</summary>
    public double NextDouble(double min, double max)
    {
        if (max < min)
        {
            throw new ArgumentException($"Range [{min}, {max}] is inverted.", nameof(max));
        }

        return max <= min ? min : min + (NextDouble() * (max - min));
    }

    /// <summary>A uniform integer in [0, exclusiveUpper), free of modulo bias.</summary>
    public int NextInt(int exclusiveUpper)
    {
        if (exclusiveUpper <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(exclusiveUpper), exclusiveUpper, "Upper bound must be positive.");
        }

        var bound = (uint)exclusiveUpper;

        // Rejection sampling on the residue that would otherwise be over-represented.
        var threshold = (uint)(-(int)bound) % bound;
        while (true)
        {
            var r = NextUInt32();
            if (r >= threshold)
            {
                return (int)(r % bound);
            }
        }
    }

    /// <summary>A uniform integer in [inclusiveLower, exclusiveUpper).</summary>
    public int NextInt(int inclusiveLower, int exclusiveUpper)
        => inclusiveLower + NextInt(exclusiveUpper - inclusiveLower);

    /// <summary>
    /// A standard normal deviate by the Marsaglia polar method. Used only by the
    /// behavioural-baseline utilities; the scenario corpus itself is uniform.
    /// </summary>
    public double NextGaussian()
    {
        if (_hasSpareGaussian)
        {
            _hasSpareGaussian = false;
            return _spareGaussian;
        }

        double u, v, s;
        do
        {
            u = (NextDouble() * 2.0) - 1.0;
            v = (NextDouble() * 2.0) - 1.0;
            s = (u * u) + (v * v);
        }
        while (s >= 1.0 || s == 0.0);

        var factor = Math.Sqrt(-2.0 * Math.Log(s) / s);
        _spareGaussian = v * factor;
        _hasSpareGaussian = true;
        return u * factor;
    }

    private double _spareGaussian;
    private bool _hasSpareGaussian;

    /// <summary>
    /// Derives an independent child stream. Repeats within the evaluation protocol use
    /// this so repeat r always sees the same draws regardless of how many repeats run.
    /// </summary>
    public static DeterministicRandom ForStream(long seed, ulong streamId) => new(seed, streamId == 0 ? 1UL : streamId);
}
