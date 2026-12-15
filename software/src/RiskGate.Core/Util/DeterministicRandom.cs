namespace RiskGate.Core.Util;

/// A permanently reproducible pseudo-random source (PCG-XSH-RR 64/32, O'Neill 2014).
/// The evaluation protocol pins seed 17 so that every execution reproduces every
/// reported figure exactly. System.Random
/// cannot carry that promise: its sequence for a given seed is explicitly not part
/// of the .NET contract and has changed between runtime versions. PCG32 is a fixed,
/// fully specified algorithm, so a figure produced today reproduces on any machine,
/// any runtime, any year.
/// NextDouble is half-open on [0, 1) exactly as
/// Random.NextDouble() is -- a half-open range that once did real design-constraint
/// work before the near-expiry sampling range was tightened to [0.40, 0.99].
/// The configuration no longer depends on it, but the semantics are preserved so
/// the two engines agree.
public sealed class DeterministicRandom
{
    private const ulong Multiplier = 6364136223846793005UL;
    private const ulong DefaultIncrement = 1442695040888963407UL;

    private ulong _state;
    private readonly ulong _increment;

    /// Creates a stream from a seed, optionally selecting a distinct stream id.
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

    /// A uniformly distributed 32-bit value.
    public uint NextUInt32()
    {
        var old = _state;
        _state = unchecked((old * Multiplier) + _increment);

        var xorShifted = (uint)(((old >> 18) ^ old) >> 27);
        var rot = (int)(old >> 59);
        return (xorShifted >> rot) | (xorShifted << ((-rot) & 31));
    }

    /// A uniformly distributed 64-bit value.
    public ulong NextUInt64() => ((ulong)NextUInt32() << 32) | NextUInt32();

    /// A uniform double in [0, 1). Built from 53 random bits so every representable
    /// double in the interval is reachable with the correct probability.
    public double NextDouble() => (NextUInt64() >> 11) * (1.0 / 9007199254740992.0);

    /// A uniform double in [min, max). When min == max the point value is returned.
    public double NextDouble(double min, double max)
    {
        if (max < min)
        {
            throw new ArgumentException($"Range [{min}, {max}] is inverted.", nameof(max));
        }

        return max <= min ? min : min + (NextDouble() * (max - min));
    }

    /// A uniform integer in [0, exclusiveUpper), free of modulo bias.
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

    /// A uniform integer in [inclusiveLower, exclusiveUpper).
    public int NextInt(int inclusiveLower, int exclusiveUpper)
        => inclusiveLower + NextInt(exclusiveUpper - inclusiveLower);

    /// A standard normal deviate by the Marsaglia polar method. Used only by the
    /// behavioural-baseline utilities; the scenario corpus itself is uniform.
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

    /// Derives an independent child stream. Repeats within the evaluation protocol use
    /// this so repeat r always sees the same draws regardless of how many repeats run.
    public static DeterministicRandom ForStream(long seed, ulong streamId) => new(seed, streamId == 0 ? 1UL : streamId);
}
