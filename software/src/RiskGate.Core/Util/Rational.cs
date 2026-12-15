using System.Globalization;
using System.Numerics;

namespace RiskGate.Core.Util;

/// An exact rational number, always kept in lowest terms with a positive denominator.
/// The ablation table's deltas are not approximately 0.444 and 0.148 -- they are
/// exactly 4/9 and 4/27, and their ratio is exactly 3. The harness asserts those
/// rationals rather than decimals, so the metric arithmetic that produces them is
/// carried out in exact arithmetic and only rounded for display.
public readonly struct Rational : IEquatable<Rational>, IComparable<Rational>
{
    public static readonly Rational Zero = new(0, 1);
    public static readonly Rational One = new(1, 1);

    public Rational(BigInteger numerator, BigInteger denominator)
    {
        if (denominator.IsZero)
        {
            throw new DivideByZeroException("A rational cannot have a zero denominator.");
        }

        if (denominator.Sign < 0)
        {
            numerator = -numerator;
            denominator = -denominator;
        }

        var gcd = BigInteger.GreatestCommonDivisor(BigInteger.Abs(numerator), denominator);
        if (gcd > BigInteger.One)
        {
            numerator /= gcd;
            denominator /= gcd;
        }

        Numerator = numerator;
        Denominator = denominator;
    }

    public BigInteger Numerator { get; }

    public BigInteger Denominator { get; }

    public bool IsZero => Numerator.IsZero;

    public double ToDouble() => (double)Numerator / (double)Denominator;

    public static Rational FromInt(long value) => new(value, 1);

    public static Rational operator +(Rational a, Rational b)
        => new((a.Numerator * b.Denominator) + (b.Numerator * a.Denominator), a.Denominator * b.Denominator);

    public static Rational operator -(Rational a, Rational b)
        => new((a.Numerator * b.Denominator) - (b.Numerator * a.Denominator), a.Denominator * b.Denominator);

    public static Rational operator *(Rational a, Rational b)
        => new(a.Numerator * b.Numerator, a.Denominator * b.Denominator);

    public static Rational operator /(Rational a, Rational b)
        => b.IsZero
            ? throw new DivideByZeroException("Division of a rational by zero.")
            : new Rational(a.Numerator * b.Denominator, a.Denominator * b.Numerator);

    public static bool operator ==(Rational a, Rational b) => a.Equals(b);

    public static bool operator !=(Rational a, Rational b) => !a.Equals(b);

    public static bool operator <(Rational a, Rational b) => a.CompareTo(b) < 0;

    public static bool operator >(Rational a, Rational b) => a.CompareTo(b) > 0;

    public static bool operator <=(Rational a, Rational b) => a.CompareTo(b) <= 0;

    public static bool operator >=(Rational a, Rational b) => a.CompareTo(b) >= 0;

    public bool Equals(Rational other) => Numerator == other.Numerator && Denominator == other.Denominator;

    public override bool Equals(object? obj) => obj is Rational r && Equals(r);

    public override int GetHashCode() => HashCode.Combine(Numerator, Denominator);

    public int CompareTo(Rational other)
        => (Numerator * other.Denominator).CompareTo(other.Numerator * Denominator);

    public Rational Add(Rational other) => this + other;

    public Rational Subtract(Rational other) => this - other;

    public Rational Multiply(Rational other) => this * other;

    public Rational Divide(Rational other) => this / other;

    /// "4/9", or "1" when the denominator is one.
    public override string ToString()
        => Denominator.IsOne
            ? Numerator.ToString(CultureInfo.InvariantCulture)
            : FormattableString.Invariant($"{Numerator}/{Denominator}");

    /// "4/9 = 0.4444"  the form the ablation report prints.
    public string ToStringWithDecimal(int decimals = 4)
        => Denominator.IsOne
            ? Numerator.ToString(CultureInfo.InvariantCulture)
            : FormattableString.Invariant($"{Numerator}/{Denominator} = {ToDouble().ToString("F" + decimals.ToString(CultureInfo.InvariantCulture), CultureInfo.InvariantCulture)}");
}
