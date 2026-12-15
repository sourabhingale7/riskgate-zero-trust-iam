using System.Security.Cryptography.X509Certificates;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Core.Scoring;

namespace RiskGate.Pki;

/// The binary verdict a conventional TLS stack reaches: pass, or fail.
public sealed record PathValidationResult(
    bool Valid,
    IReadOnlyList<string> Failures,
    int ChainLength)
{
    public override string ToString()
        => Valid ? "pass" : $"fail ({string.Join("; ", Failures)})";
}

/// Standard X.509 path validation -- the check a deployed TLS stack performs today.
/// This class exists to be compared against. In deployed systems certificate
/// state is exactly this: a binary handshake check, where the stack says pass or
/// fail and the IAM policy engine never sees anything more graded than that verdict.
/// This system's claim is that the discarded information is worth having, and the
/// way to demonstrate that is to run both and show where they part company.
public sealed class X509PathValidator
{
    private readonly X509Certificate2Collection _trustAnchors;

    public X509PathValidator(X509Certificate2Collection? trustAnchors = null)
        => _trustAnchors = trustAnchors ?? new X509Certificate2Collection();

    /// Validates a certificate against the configured trust anchors. Revocation is
    /// checked separately and supplied by the caller, matching how a real enforcement
    /// point separates chain building from status lookup.
    public PathValidationResult Validate(
        X509Certificate2 certificate,
        DateTimeOffset? now = null,
        RevocationState revocation = RevocationState.Good)
    {
        var failures = new List<string>();
        var evaluatedAt = (now ?? DateTimeOffset.UtcNow).UtcDateTime;

        if (evaluatedAt < certificate.NotBefore.ToUniversalTime())
        {
            failures.Add("certificate is not yet valid");
        }

        if (evaluatedAt > certificate.NotAfter.ToUniversalTime())
        {
            failures.Add("certificate has expired");
        }

        if (revocation == RevocationState.Revoked)
        {
            failures.Add("certificate has been revoked");
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = evaluatedAt;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

        if (_trustAnchors.Count > 0)
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(_trustAnchors);
        }

        var built = chain.Build(certificate);
        if (!built)
        {
            foreach (var status in chain.ChainStatus)
            {
                // Expiry and revocation are already reported above in the engine's own
                // words; repeating the platform's wording adds noise, not information.
                if (status.Status is X509ChainStatusFlags.NotTimeValid or X509ChainStatusFlags.Revoked)
                {
                    continue;
                }

                failures.Add(status.StatusInformation.Trim());
            }

            if (failures.Count == 0)
            {
                failures.Add("chain could not be built to a trusted anchor");
            }
        }

        return new PathValidationResult(failures.Count == 0, failures, chain.ChainElements.Count);
    }
}

/// How the standard verdict and the graded verdict compare on one request.
public sealed record DivergenceResult(
    PathValidationResult Standard,
    ScoreResult Graded,
    bool StandardWouldAdmit,
    bool GradedWouldAdmit)
{
    /// True when standard path validation admits the request unconditionally but the
    /// graded model does not. This is the interesting direction: the certificate is
    /// technically valid but operationally weak, and today's stack cannot express
    /// the difference.
    public bool GradedIsStricter => StandardWouldAdmit && !GradedWouldAdmit;

    /// True when standard validation refuses but the graded model would admit. This
    /// must never happen for a definitive failure -- a closed validity window, a
    /// violated critical extension, a withdrawn credential -- and
    /// StandardVersusGraded.DefinitiveFailuresDeny asserts it.
    public bool GradedIsLooser => !StandardWouldAdmit && GradedWouldAdmit;

    public override string ToString()
        => $"standard={Standard}, graded={Graded.Decision} (S={Graded.CompositeScore:F4})";
}

/// Runs both verdicts side by side (Thesis S5.9: "the divergence between standard
/// path validation and the graded model").
public sealed class StandardVersusGraded
{
    private readonly X509PathValidator _validator;
    private readonly RiskScorer _scorer;
    private readonly CertificateFactExtractor _extractor;

    public StandardVersusGraded(
        RiskConfig config,
        X509PathValidator? validator = null,
        CertificateFactExtractor? extractor = null)
    {
        _validator = validator ?? new X509PathValidator();
        _scorer = new RiskScorer(config);
        _extractor = extractor ?? new CertificateFactExtractor(config);
    }

    public StandardVersusGraded()
        : this(RiskConfigLoader.Default)
    {
    }

    /// Compares the two verdicts for a live certificate.
    public DivergenceResult Compare(
        X509Certificate2 certificate,
        ContextFacts context,
        RevocationState revocation,
        DateTimeOffset? now = null)
    {
        var standard = _validator.Validate(certificate, now, revocation);
        var facts = _extractor.Extract(certificate, revocation, now);
        var graded = _scorer.Score(new AccessRequest(facts, context));

        return new DivergenceResult(
            standard,
            graded,
            standard.Valid,
            graded.Decision == Decision.Allow);
    }

    /// Compares the two verdicts for a set of already-extracted facts.
    public DivergenceResult Compare(CertificateFacts facts, ContextFacts context)
    {
        var failures = new List<string>();

        if (facts.HoursUntilExpiry <= 0.0)
        {
            failures.Add("certificate has expired");
        }

        if (facts.Revocation == RevocationState.Revoked)
        {
            failures.Add("certificate has been revoked");
        }

        if (facts.KeyUsage == KeyUsageCompliance.CriticalViolation)
        {
            failures.Add("a critical key-usage constraint is violated");
        }

        var standard = new PathValidationResult(failures.Count == 0, failures, 1);
        var graded = _scorer.Score(new AccessRequest(facts, context));

        return new DivergenceResult(standard, graded, standard.Valid, graded.Decision == Decision.Allow);
    }

    /// The three definitive failures. A certificate refused on any of these must be
    /// denied by the graded model too -- never merely challenged -- and each is
    /// carried by a Deny floor rather than by a weight, which is exactly why the
    /// override floors are necessary rather than decorative.
    public IReadOnlyList<(string Name, CertificateFacts Facts)> DefinitiveFailures()
    {
        var healthy = CertificateFacts.Healthy();

        return new[]
        {
            ("closed validity window", healthy with { HoursUntilExpiry = 0.0 }),
            ("credential withdrawn", healthy with { Revocation = RevocationState.Revoked }),
            ("critical extension violated", healthy with { KeyUsage = KeyUsageCompliance.CriticalViolation }),
        };
    }

    /// Asserts that every definitive failure is denied by the graded model.
    /// Returns the failures that were not denied -- empty when the property holds.
    public IReadOnlyList<string> DefinitiveFailuresThatDoNotDeny(ContextFacts? context = null)
    {
        var ctx = context ?? ContextFacts.Nominal();
        var offenders = new List<string>();

        foreach (var (name, facts) in DefinitiveFailures())
        {
            var result = _scorer.Score(new AccessRequest(facts, ctx));
            if (result.Decision != Decision.Deny)
            {
                offenders.Add($"{name} -> {result.Decision}");
            }
        }

        return offenders;
    }
}
