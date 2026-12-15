using RiskGate.Core.Configuration;
using RiskGate.Core.Model;

namespace RiskGate.Core.Features;

/// <summary>
/// The eleven normalisation maps f_i : X_i -> [0, 1] of Derivation §4.
/// <para>
/// Every map is oriented so that <b>bigger always means riskier</b>, and every
/// one is a pure function of its raw signal and the configured constants. Five
/// shapes cover all eleven features: a saturating ramp, a ratio, a security-level
/// deficit, ordinal ladders, and a squashed distance.
/// </para>
/// </summary>
public sealed class FeatureMaps
{
    private readonly RiskConfig _config;

    public FeatureMaps(RiskConfig config) => _config = config;

    public FeatureMaps()
        : this(RiskConfigLoader.Default)
    {
    }

    public RiskConfig Config => _config;

    /// <summary>clip(u, 0, 1) = max(0, min(1, u))  Derivation §4.1.</summary>
    public static double Clip(double u) => Clip(u, 0.0, 1.0);

    public static double Clip(double u, double low, double high)
    {
        if (double.IsNaN(u))
        {
            throw new ArgumentException("Feature value is NaN; a sensor produced an undefined reading.", nameof(u));
        }

        return Math.Max(low, Math.Min(high, u));
    }

    // -----------------------------------------------------------------
    // §4.1  the saturating ramp: time to expiry
    // -----------------------------------------------------------------

    /// <summary>
    /// f_expiry(q) = clip(1 - q / q_ref), with q_ref = 40 h solved from the policy
    /// anchor f(24 h) = 0.4 (Derivation §4.1).
    /// Corners: q = 0 -&gt; 1.00 (expired, maximal); q = 24 -&gt; 0.40 (step-up trigger);
    /// q = 40 -&gt; 0.00 (saturates).
    /// </summary>
    public double CertExpiry(double hoursUntilExpiry)
    {
        if (hoursUntilExpiry < 0.0)
        {
            // A certificate past its notAfter is expired, not negatively-expired.
            hoursUntilExpiry = 0.0;
        }

        return Clip(1.0 - (hoursUntilExpiry / _config.Features.ExpiryReferenceHours));
    }

    // -----------------------------------------------------------------
    // §4.2  the same ramp read against the certificate's own window
    // -----------------------------------------------------------------

    /// <summary>
    /// f_age = clip(t / T)  a ratio, so a 90-day web certificate and a 24-hour
    /// workload certificate are judged against their own designs (Derivation §4.2).
    /// </summary>
    public double CertAge(double ageHours, double totalLifetimeHours)
    {
        if (totalLifetimeHours <= 0.0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(totalLifetimeHours),
                totalLifetimeHours,
                "Total certificate lifetime T must be positive (§4.2).");
        }

        return Clip(Math.Max(0.0, ageHours) / totalLifetimeHours);
    }

    // -----------------------------------------------------------------
    // §4.3  the security-level deficit: key strength
    // -----------------------------------------------------------------

    /// <summary>
    /// f_key(sigma) = clip((sigma_min - sigma) / (sigma_min - sigma_fail))
    ///              = clip((112 - sigma) / 32)  (Derivation §4.3).
    /// The lower clip protects the [0, 1] contract  a strong key is not a credit.
    /// </summary>
    public double KeyStrength(double effectiveSecurityBits)
    {
        var k = _config.Features.KeyStrength;
        return Clip((k.SigmaMin - effectiveSecurityBits) / k.Span);
    }

    /// <summary>Effective security bits for a named algorithm/size, e.g. "RSA-2048".</summary>
    public double EffectiveBitsFor(string algorithm)
        => _config.Features.KeyStrength.AlgorithmBits.TryGetValue(algorithm, out var bits)
            ? bits
            : throw new ArgumentException(
                $"Unknown key algorithm '{algorithm}'. Add it to features.key_strength.algorithm_bits.",
                nameof(algorithm));

    // -----------------------------------------------------------------
    // §4.4  ordinal maps: issuer trust, network class, key-usage compliance
    // -----------------------------------------------------------------

    /// <summary>
    /// f_issuer: internal CA -&gt; 0.00 | public CA -&gt; 0.30 | unknown -&gt; 1.00.
    /// The hole between 0.30 and 1.00 is deliberate: f_issuer &gt;= 0.5 is reachable
    /// only through `unknown` (Derivation §4.4, exploited by §9.4).
    /// </summary>
    public double IssuerTrust(IssuerTrustLevel level)
        => Lookup(_config.Features.IssuerTrustLevels, level switch
        {
            IssuerTrustLevel.Internal => "internal",
            IssuerTrustLevel.Public => "public",
            IssuerTrustLevel.Unknown => "unknown",
            _ => throw new ArgumentOutOfRangeException(nameof(level), level, null),
        }, "issuer_trust");

    /// <summary>
    /// f_network: corporate 0.00 | VPN 0.20 | remote 0.40 | public 0.70 | Tor 1.00.
    /// The spacing respects the §9 floor trigger: public (0.70) sits above 0.6,
    /// remote (0.40) sits below it (Derivation §4.4).
    /// </summary>
    public double Network(NetworkClass network)
        => Lookup(_config.Features.NetworkClassLevels, network switch
        {
            NetworkClass.Corporate => "corporate",
            NetworkClass.Vpn => "vpn",
            NetworkClass.Remote => "remote",
            NetworkClass.Public => "public",
            NetworkClass.Tor => "tor",
            _ => throw new ArgumentOutOfRangeException(nameof(network), network, null),
        }, "network_class");

    /// <summary>
    /// f_keyuse: approved 0.00 | mismatch 0.50 | violates critical extension 1.00
    /// (Derivation §4.4).
    /// </summary>
    public double KeyUsage(KeyUsageCompliance compliance)
        => Lookup(_config.Features.KeyUsageLevels, compliance switch
        {
            KeyUsageCompliance.Approved => "approved",
            KeyUsageCompliance.Mismatch => "mismatch",
            KeyUsageCompliance.CriticalViolation => "critical_violation",
            _ => throw new ArgumentOutOfRangeException(nameof(compliance), compliance, null),
        }, "key_usage_compliance");

    // -----------------------------------------------------------------
    // §4.5  a graded share: device compliance
    // -----------------------------------------------------------------

    /// <summary>
    /// f_device  the weighted share of endpoint posture checks failed.
    /// 0 = fully compliant, 1 = fails everything (Derivation §4.5).
    /// </summary>
    public double DeviceCompliance(double failedShare) => Clip(failedShare);

    /// <summary>Convenience overload: the share computed from a pass/fail check list.</summary>
    public double DeviceCompliance(int failedChecks, int totalChecks)
    {
        if (totalChecks <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(totalChecks), totalChecks, "Posture reporting must contain at least one check.");
        }

        return Clip((double)failedChecks / totalChecks);
    }

    // -----------------------------------------------------------------
    // §4.6  circular distance: time of day
    // -----------------------------------------------------------------

    /// <summary>
    /// d(h)  0 inside business hours, otherwise the shortest arc (mod 24) to the
    /// nearest edge of the business window (Derivation §4.6).
    /// </summary>
    public double HoursFromBusinessWindow(int hourOfDay)
    {
        var t = _config.Features.TimeOfDay;
        var h = ((hourOfDay % 24) + 24) % 24;

        if (h >= t.BusinessHoursStart && h <= t.BusinessHoursEnd)
        {
            return 0.0;
        }

        var toStart = CircularDistance(h, t.BusinessHoursStart);
        var toEnd = CircularDistance(h, t.BusinessHoursEnd);
        return Math.Min(toStart, toEnd);
    }

    private static double CircularDistance(int a, int b)
    {
        var raw = Math.Abs(a - b);
        return Math.Min(raw, 24 - raw);
    }

    /// <summary>
    /// f_time(h) = clip(d(h) / 12) (Derivation §4.6).
    /// The point farthest from business hours is 01:00 (d = 8), so the attainable
    /// range is [0, 2/3] and the upper clip never engages. The normaliser stays 12
    /// so the map's meaning survives a future change to the business window.
    /// </summary>
    public double TimeOfDay(int hourOfDay)
        => Clip(HoursFromBusinessWindow(hourOfDay) / _config.Features.TimeOfDay.NormaliserHours);

    // -----------------------------------------------------------------
    // §4.7  standardised deviation: behavioural drift
    // -----------------------------------------------------------------

    /// <summary>
    /// f_behav_raw = 1 - exp(-d_M^2 / 2), where d_M is the Mahalanobis distance
    /// from the behavioural baseline (Derivation §4.7).
    /// At baseline d_M = 0 -&gt; 0; as d_M -&gt; infinity -&gt; 1; strictly monotone.
    /// </summary>
    public double BehaviouralDeviationRaw(double mahalanobisDistance)
    {
        var d = Math.Abs(mahalanobisDistance);
        return Clip(1.0 - Math.Exp(-(d * d) / 2.0));
    }

    /// <summary>
    /// Mahalanobis distance d_M(v)^2 = (v - mu)^T Sigma^-1 (v - mu), for callers that
    /// hold the baseline explicitly. Euclidean distance is wrong here  units differ
    /// and the variables correlate (Derivation §4.7).
    /// </summary>
    public static double MahalanobisDistance(
        IReadOnlyList<double> observation,
        IReadOnlyList<double> mean,
        IReadOnlyList<IReadOnlyList<double>> inverseCovariance)
    {
        var n = observation.Count;
        if (mean.Count != n || inverseCovariance.Count != n)
        {
            throw new ArgumentException("Observation, mean and inverse covariance must share a dimension.");
        }

        var delta = new double[n];
        for (var i = 0; i < n; i++)
        {
            delta[i] = observation[i] - mean[i];
        }

        var quadratic = 0.0;
        for (var i = 0; i < n; i++)
        {
            if (inverseCovariance[i].Count != n)
            {
                throw new ArgumentException("Inverse covariance must be square.", nameof(inverseCovariance));
            }

            var row = 0.0;
            for (var j = 0; j < n; j++)
            {
                row += inverseCovariance[i][j] * delta[j];
            }

            quadratic += delta[i] * row;
        }

        // Sigma^-1 is positive semi-definite, so the quadratic form is non-negative;
        // clamp away floating-point dust before the square root.
        return Math.Sqrt(Math.Max(0.0, quadratic));
    }

    // -----------------------------------------------------------------
    // §4.8  the revocation indicator, and the fail-visible decision
    // -----------------------------------------------------------------

    /// <summary>
    /// f_revocation in {0, 0.5, 1}  0 = good, 0.5 = responder answers unknown,
    /// 1 = revoked (Derivation §4.8).
    /// <para>
    /// 0.5 is the adopted middle policy: the uncertainty registers
    /// (0.33 x 0.5 = 0.165 into the core) without denying outright on an
    /// infrastructure hiccup, and without the silent soft-fail that turns an
    /// unreachable responder into an invisible pass.
    /// </para>
    /// </summary>
    public double Revocation(RevocationState state)
        => Lookup(_config.Features.RevocationLevels, state switch
        {
            RevocationState.Good => "good",
            RevocationState.Unknown => "unknown",
            RevocationState.Revoked => "revoked",
            _ => throw new ArgumentOutOfRangeException(nameof(state), state, null),
        }, "revocation_status");

    // -----------------------------------------------------------------
    // §4.9  the replay indicator
    // -----------------------------------------------------------------

    /// <summary>f_replay in {0, 1}. Carries no weight of its own  §8 derives why.</summary>
    public static double TokenReplay(bool replayed) => replayed ? 1.0 : 0.0;

    // -----------------------------------------------------------------
    // §8  folding replay into behaviour
    // -----------------------------------------------------------------

    /// <summary>
    /// f_behav = max(f_behav_raw, f_replay) (Derivation §8).
    /// <para>
    /// max is chosen against its rivals: among all t-conorms it is the pointwise
    /// smallest (P5, Klement/Mesiar/Pap 2000), so it is the most cautious admissible
    /// OR  a request with both drift and replay scores the worse of the two, never
    /// an inflated blend. A confirmed replay therefore saturates the behavioural
    /// channel: f_replay = 1 =&gt; f_behav = 1 &gt;= 0.95, and the behavioural step-up
    /// floor fires regardless of drift.
    /// </para>
    /// </summary>
    public static double FoldReplay(double behaviouralRaw, double replayIndicator)
        => Math.Max(behaviouralRaw, replayIndicator);

    private static double Lookup(
        IReadOnlyDictionary<string, double> ladder, string key, string feature)
        => ladder.TryGetValue(key, out var value)
            ? value
            : throw new RiskConfigException($"features.{feature}.levels has no entry for '{key}'.");
}
