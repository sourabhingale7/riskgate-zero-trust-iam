namespace RiskGate.Core.Model;

/// Revocation verdict as reported by the responder.
public enum RevocationState
{
    /// Responder answers "good".
    Good = 0,

    /// Responder answers "unknown", is unreachable, or the query timed out.
    /// Encoded fail-visible at 0.5 -- not a silent soft-fail.
    Unknown = 1,

    /// Responder answers "revoked".
    Revoked = 2,
}

/// Issuing-authority class.
public enum IssuerTrustLevel
{
    Internal = 0,
    Public = 1,
    Unknown = 2,
}

/// Key-usage / extended-key-usage compliance.
public enum KeyUsageCompliance
{
    Approved = 0,
    Mismatch = 1,
    CriticalViolation = 2,
}

/// Network origin class.
public enum NetworkClass
{
    Corporate = 0,
    Vpn = 1,
    Remote = 2,
    Public = 3,
    Tor = 4,
}

/// The six PKI signals, as they come off the certificate and its lifecycle.
/// These are raw facts on their own scales -- hours, bits, category labels --
/// not yet normalised.
public sealed record CertificateFacts
{
    /// Hours of validity remaining, q &gt;= 0. Zero means expired.
    public required double HoursUntilExpiry { get; init; }

    /// Revocation verdict.
    public required RevocationState Revocation { get; init; }

    /// Issuing-authority class.
    public required IssuerTrustLevel Issuer { get; init; }

    /// Effective security bits sigma of the subject public key.
    public required double EffectiveSecurityBits { get; init; }

    /// Key-usage compliance verdict.
    public required KeyUsageCompliance KeyUsage { get; init; }

    /// Hours elapsed since issuance, t.
    public required double AgeHours { get; init; }

    /// Total certificate lifetime in hours, T. Must be &gt; 0.
    public required double TotalLifetimeHours { get; init; }

    /// Serial number, carried for audit and revocation lookup. Optional.
    public string? SerialNumber { get; init; }

    /// Subject distinguished name, carried for audit. Optional.
    public string? Subject { get; init; }

    /// A clean, healthy certificate -- the nominal baseline.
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

/// The five contextual signals. Every one reads off kit a Zero-Trust deployment
/// already runs -- EDR/MDM, gateway, IdP.
public sealed record ContextFacts
{
    /// Weighted share of endpoint posture checks failed, in [0, 1].
    public required double FailedPostureShare { get; init; }

    /// Network origin class.
    public required NetworkClass Network { get; init; }

    /// Local hour of day, 0..23.
    public required int HourOfDay { get; init; }

    /// Mahalanobis distance d_M of the session from the behavioural baseline.
    public required double MahalanobisDistance { get; init; }

    /// Whether the presented token has been seen before.
    public required bool TokenReplayed { get; init; }

    /// Subject identifier, carried for audit. Optional.
    public string? SubjectId { get; init; }

    /// Roles asserted by the identity provider -- consumed only by the RBAC comparator.
    public IReadOnlyList<string> Roles { get; init; } = Array.Empty<string>();

    /// Nominal context -- compliant device, corporate network, business hours, baseline behaviour.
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

/// One access request: the raw observation vector x.
public sealed record AccessRequest(CertificateFacts Certificate, ContextFacts Context)
{
    /// Resource being requested, carried into the audit envelope. Optional.
    public string Resource { get; init; } = "/protected";

    /// The clean, nominal request used as a worked baseline example.
    public static AccessRequest Baseline() =>
        new(CertificateFacts.Healthy(), ContextFacts.Nominal());
}
