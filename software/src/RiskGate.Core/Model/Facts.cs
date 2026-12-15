namespace RiskGate.Core.Model;

/// <summary>Revocation verdict as reported by the responder  Derivation §4.8.</summary>
public enum RevocationState
{
    /// <summary>Responder answers "good".</summary>
    Good = 0,

    /// <summary>
    /// Responder answers "unknown", is unreachable, or the query timed out.
    /// Encoded fail-visible at 0.5  NOT silent soft-fail (§4.8, §2.2.4 of the thesis).
    /// </summary>
    Unknown = 1,

    /// <summary>Responder answers "revoked".</summary>
    Revoked = 2,
}

/// <summary>Issuing-authority class  Derivation §4.4.</summary>
public enum IssuerTrustLevel
{
    Internal = 0,
    Public = 1,
    Unknown = 2,
}

/// <summary>Key-usage / extended-key-usage compliance  Derivation §4.4.</summary>
public enum KeyUsageCompliance
{
    Approved = 0,
    Mismatch = 1,
    CriticalViolation = 2,
}

/// <summary>Network origin class  Derivation §4.4.</summary>
public enum NetworkClass
{
    Corporate = 0,
    Vpn = 1,
    Remote = 2,
    Public = 3,
    Tor = 4,
}

/// <summary>
/// The six PKI signals, as they come off the certificate and its lifecycle
/// (Derivation §1). These are raw facts on their own scales  hours, bits,
/// category labels  not yet normalised.
/// </summary>
public sealed record CertificateFacts
{
    /// <summary>Hours of validity remaining, q &gt;= 0. Zero means expired (§4.1).</summary>
    public required double HoursUntilExpiry { get; init; }

    /// <summary>Revocation verdict (§4.8).</summary>
    public required RevocationState Revocation { get; init; }

    /// <summary>Issuing-authority class (§4.4).</summary>
    public required IssuerTrustLevel Issuer { get; init; }

    /// <summary>Effective security bits sigma of the subject public key (§4.3).</summary>
    public required double EffectiveSecurityBits { get; init; }

    /// <summary>Key-usage compliance verdict (§4.4).</summary>
    public required KeyUsageCompliance KeyUsage { get; init; }

    /// <summary>Hours elapsed since issuance, t (§4.2).</summary>
    public required double AgeHours { get; init; }

    /// <summary>Total certificate lifetime in hours, T. Must be &gt; 0 (§4.2).</summary>
    public required double TotalLifetimeHours { get; init; }

    /// <summary>Serial number, carried for audit and revocation lookup. Optional.</summary>
    public string? SerialNumber { get; init; }

    /// <summary>Subject distinguished name, carried for audit. Optional.</summary>
    public string? Subject { get; init; }

    /// <summary>A clean, healthy certificate  the baseline of Derivation §17.1.</summary>
    public static CertificateFacts Healthy() => new()
    {
        HoursUntilExpiry = 672.0,          // 28 days
        Revocation = RevocationState.Good,
        Issuer = IssuerTrustLevel.Internal,
        EffectiveSecurityBits = 128.0,     // RSA-3072 / P-256
        KeyUsage = KeyUsageCompliance.Approved,
        AgeHours = 48.0,                   // 2 days into...
        TotalLifetimeHours = 720.0,        // ...a 30-day lifetime -> f_age = 2/30
        SerialNumber = "00",
        Subject = "CN=baseline.riskgate.local",
    };
}

/// <summary>
/// The five contextual signals (Derivation §1). Every one reads off kit a
/// Zero-Trust deployment already runs  EDR/MDM, gateway, IdP (§4.10).
/// </summary>
public sealed record ContextFacts
{
    /// <summary>Weighted share of endpoint posture checks failed, in [0, 1] (§4.5).</summary>
    public required double FailedPostureShare { get; init; }

    /// <summary>Network origin class (§4.4).</summary>
    public required NetworkClass Network { get; init; }

    /// <summary>Local hour of day, 0..23 (§4.6).</summary>
    public required int HourOfDay { get; init; }

    /// <summary>Mahalanobis distance d_M of the session from the behavioural baseline (§4.7).</summary>
    public required double MahalanobisDistance { get; init; }

    /// <summary>Whether the presented token has been seen before (§4.9).</summary>
    public required bool TokenReplayed { get; init; }

    /// <summary>Subject identifier, carried for audit. Optional.</summary>
    public string? SubjectId { get; init; }

    /// <summary>Roles asserted by the identity provider  consumed only by the RBAC comparator.</summary>
    public IReadOnlyList<string> Roles { get; init; } = Array.Empty<string>();

    /// <summary>Nominal context  compliant device, corporate network, business hours, baseline behaviour.</summary>
    public static ContextFacts Nominal() => new()
    {
        FailedPostureShare = 0.0,
        Network = NetworkClass.Corporate,
        HourOfDay = 14,
        MahalanobisDistance = 0.0,
        TokenReplayed = false,
        SubjectId = "baseline-subject",
        Roles = new[] { "riskgate-user" },
    };
}

/// <summary>One access request: the raw observation vector x of Derivation §1.</summary>
public sealed record AccessRequest(CertificateFacts Certificate, ContextFacts Context)
{
    /// <summary>Resource being requested, carried into the audit envelope. Optional.</summary>
    public string Resource { get; init; } = "/protected";

    /// <summary>The clean request of Derivation §17.1  Example 1.</summary>
    public static AccessRequest Baseline() =>
        new(CertificateFacts.Healthy(), ContextFacts.Nominal());
}
