using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Pki;
using Xunit;

namespace RiskGate.Tests;

/// The PKI layer, and the divergence between standard X.509 path validation and the
/// graded model.
/// This is the central argument for graded risk scoring made executable. Standard
/// validation returns pass or fail; the graded model returns one of three answers over a
/// continuous score. Where they agree, nothing is gained. Where the graded model is
/// stricter, the discarded certificate state was worth having. Where the
/// graded model were ever looser on a definitive failure, the design would be
/// unsafe -- and that is the property this file exists to pin down.
public sealed class StandardValidationTests : IDisposable
{
    private readonly RiskConfig _config = TestConfig.Config;
    private readonly List<X509Certificate2> _created = new();

    // =================================================================
    // The definitive failures
    // =================================================================

    /// O2 / Thesis S5.9: a certificate refused on a definitive condition -- a closed
    /// validity window, a violated critical extension, a withdrawn credential -- must
    /// be denied by the graded model too, never merely challenged.
    /// This is the safety direction. A graded model that softened a definitive failure
    /// into a step-up would be strictly worse than the binary check it replaces, and
    /// the whole argument would collapse.
    [Fact]
    public void DefinitiveFailuresDeny()
    {
        var comparison = new StandardVersusGraded(_config);
        var offenders = comparison.DefinitiveFailuresThatDoNotDeny();

        Assert.True(
            offenders.Count == 0,
            "definitive failures that were not denied: " + string.Join(", ", offenders));
    }

    [Theory]
    [InlineData("closed validity window")]
    [InlineData("credential withdrawn")]
    [InlineData("critical extension violated")]
    public void EachDefinitiveFailureIsDeniedIndividually(string failureName)
    {
        var comparison = new StandardVersusGraded(_config);
        var (_, facts) = comparison.DefinitiveFailures().Single(f => f.Name == failureName);

        var result = comparison.Compare(facts, ContextFacts.Nominal());

        Assert.False(result.Standard.Valid);
        Assert.Equal(Decision.Deny, result.Graded.Decision);
        Assert.False(result.GradedIsLooser);
    }

    [Fact]
    public void TheGradedModelIsNeverLooserThanStandardValidationOnADefinitiveFailure()
    {
        var comparison = new StandardVersusGraded(_config);

        foreach (var (name, facts) in comparison.DefinitiveFailures())
        {
            var result = comparison.Compare(facts, ContextFacts.Nominal());
            Assert.False(result.GradedIsLooser, $"the graded model was looser on: {name}");
        }
    }

    /// The interesting direction: a certificate that standard validation waves through
    /// but whose operational posture the graded model can see. A weak key and a
    /// near-expiry certificate both pass path validation and both are escalated here.
    [Theory]
    [InlineData(80.0, 672.0)]    // RSA-1024, plenty of validity left
    [InlineData(128.0, 12.0)]    // strong key, twelve hours from expiry
    public void TheGradedModelIsStricterWhereStandardValidationCannotSee(double bits, double hoursLeft)
    {
        var comparison = new StandardVersusGraded(_config);
        var facts = CertificateFacts.Healthy() with
        {
            EffectiveSecurityBits = bits,
            HoursUntilExpiry = hoursLeft,
        };

        var result = comparison.Compare(facts, ContextFacts.Nominal());

        Assert.True(result.Standard.Valid, "standard path validation should have passed this certificate");
        Assert.True(result.GradedIsStricter, "the graded model saw nothing standard validation did not");
        Assert.Equal(Decision.StepUp, result.Graded.Decision);
    }

    [Fact]
    public void OnACleanRequestBothVerdictsAgree()
    {
        var comparison = new StandardVersusGraded(_config);
        var result = comparison.Compare(CertificateFacts.Healthy(), ContextFacts.Nominal());

        Assert.True(result.Standard.Valid);
        Assert.Equal(Decision.Allow, result.Graded.Decision);
        Assert.False(result.GradedIsStricter);
        Assert.False(result.GradedIsLooser);
    }

    // =================================================================
    // Fact extraction from a real certificate
    // =================================================================

    [Fact]
    public void TheExtractorReadsTheValidityWindowOffTheCertificate()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=workload.riskgate.local", notBefore: now.AddDays(-2), notAfter: now.AddDays(28));

        var facts = new CertificateFactExtractor(_config).Extract(certificate, RevocationState.Good, now);

        Assert.Equal(28 * 24, facts.HoursUntilExpiry, precision: 3);
        Assert.Equal(2 * 24, facts.AgeHours, precision: 3);
        Assert.Equal(30 * 24, facts.TotalLifetimeHours, precision: 3);
    }

    [Fact]
    public void AnExpiredCertificateReportsZeroHoursRemainingRatherThanANegativeNumber()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=stale.riskgate.local", notBefore: now.AddDays(-40), notAfter: now.AddDays(-1));

        var facts = new CertificateFactExtractor(_config).Extract(certificate, RevocationState.Good, now);

        Assert.Equal(0.0, facts.HoursUntilExpiry, precision: 9);
        Assert.Equal(1.0, TestConfig.Maps().CertExpiry(facts.HoursUntilExpiry), precision: 9);
    }

    [Theory]
    [InlineData(1024, 80.0)]
    [InlineData(2048, 112.0)]
    [InlineData(3072, 128.0)]
    public void RsaKeySizesMapToTheConfiguredEffectiveBits(int modulusBits, double expected)
    {
        Assert.Equal(expected, new CertificateFactExtractor(_config).RsaEffectiveBits(modulusBits), precision: 9);
    }

    [Fact]
    public void AnRsaSizeBetweenTableEntriesIsInterpolatedNotInvented()
    {
        var bits = new CertificateFactExtractor(_config).RsaEffectiveBits(1536);

        Assert.InRange(bits, 80.0, 112.0);
        Assert.NotEqual(80.0, bits);
        Assert.NotEqual(112.0, bits);
    }

    [Fact]
    public void AnRsaSizeBeyondTheTableIsClampedRatherThanExtrapolated()
    {
        var extractor = new CertificateFactExtractor(_config);

        Assert.Equal(extractor.RsaEffectiveBits(4096), extractor.RsaEffectiveBits(16384), precision: 9);
        Assert.Equal(80.0, extractor.RsaEffectiveBits(512), precision: 9);
    }

    [Fact]
    public void AnInternalIssuerIsRecognisedByItsConfiguredMarker()
    {
        using var certificate = CreateCertificate("CN=svc.riskgate.local", issuerName: "CN=RiskGate Internal CA");
        var level = new CertificateFactExtractor(_config).ClassifyIssuer(certificate);

        Assert.Equal(IssuerTrustLevel.Internal, level);
    }

    /// A self-signed certificate that is not a recognised authority is classified
    /// `unknown`, not `public`. Nothing vouches for it but itself, and the conservative
    /// reading is the correct one on the authorisation path.
    [Fact]
    public void ASelfSignedUnrecognisedCertificateIsClassifiedUnknown()
    {
        using var certificate = CreateCertificate("CN=rogue.example.net");
        var level = new CertificateFactExtractor(_config).ClassifyIssuer(certificate);

        Assert.Equal(IssuerTrustLevel.Unknown, level);
    }

    [Fact]
    public void AnUnknownIssuerReachesTheIssuerConjunctionTrigger()
    {
        var maps = TestConfig.Maps();
        Assert.True(maps.IssuerTrust(IssuerTrustLevel.Unknown)
                    >= _config.Floors["issuer_conjunction_stepup_floor"].Trigger);
    }

    [Fact]
    public void AKeyUsageThatPermitsSignatureIsApproved()
    {
        using var certificate = CreateCertificate(
            "CN=ok.riskgate.local",
            keyUsage: X509KeyUsageFlags.DigitalSignature,
            keyUsageCritical: true);

        Assert.Equal(KeyUsageCompliance.Approved, new CertificateFactExtractor(_config).ClassifyKeyUsage(certificate));
    }

    /// A critical Key Usage extension that forbids digital signature is a definitive
    /// failure: presenting the certificate for client authentication contradicts the
    /// issuer's own stated constraint.
    [Fact]
    public void ACriticalKeyUsageThatForbidsSignatureIsACriticalViolation()
    {
        using var certificate = CreateCertificate(
            "CN=wrong-purpose.riskgate.local",
            keyUsage: X509KeyUsageFlags.CrlSign,
            keyUsageCritical: true);

        Assert.Equal(
            KeyUsageCompliance.CriticalViolation,
            new CertificateFactExtractor(_config).ClassifyKeyUsage(certificate));
    }

    [Fact]
    public void ANonCriticalKeyUsageThatForbidsSignatureIsOnlyAMismatch()
    {
        using var certificate = CreateCertificate(
            "CN=advisory.riskgate.local",
            keyUsage: X509KeyUsageFlags.CrlSign,
            keyUsageCritical: false);

        Assert.Equal(
            KeyUsageCompliance.Mismatch,
            new CertificateFactExtractor(_config).ClassifyKeyUsage(certificate));
    }

    [Fact]
    public void AnEkuWithoutClientAuthenticationIsAMismatch()
    {
        using var certificate = CreateCertificate(
            "CN=server-only.riskgate.local",
            extendedKeyUsage: new[] { CertificateFactExtractor.ServerAuthenticationOid });

        Assert.Equal(
            KeyUsageCompliance.Mismatch,
            new CertificateFactExtractor(_config).ClassifyKeyUsage(certificate));
    }

    [Fact]
    public void AnEkuIncludingClientAuthenticationIsApproved()
    {
        using var certificate = CreateCertificate(
            "CN=client.riskgate.local",
            extendedKeyUsage: new[]
            {
                CertificateFactExtractor.ServerAuthenticationOid,
                CertificateFactExtractor.ClientAuthenticationOid,
            });

        Assert.Equal(
            KeyUsageCompliance.Approved,
            new CertificateFactExtractor(_config).ClassifyKeyUsage(certificate));
    }

    [Fact]
    public void ACertificateWithoutAnAiaExtensionNamesNoResponder()
    {
        using var certificate = CreateCertificate("CN=no-aia.riskgate.local");
        Assert.Null(CertificateFactExtractor.OcspResponderUrl(certificate));
    }

    // =================================================================
    // Path validation
    // =================================================================

    [Fact]
    public void PathValidationRejectsAnExpiredCertificate()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=expired.riskgate.local", notBefore: now.AddDays(-40), notAfter: now.AddDays(-1));

        var result = new X509PathValidator().Validate(certificate, now);

        Assert.False(result.Valid);
        Assert.Contains(result.Failures, f => f.Contains("expired", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PathValidationRejectsANotYetValidCertificate()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=future.riskgate.local", notBefore: now.AddDays(5), notAfter: now.AddDays(40));

        var result = new X509PathValidator().Validate(certificate, now);

        Assert.False(result.Valid);
        Assert.Contains(result.Failures, f => f.Contains("not yet valid", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void PathValidationRejectsARevokedCertificate()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=revoked.riskgate.local", notBefore: now.AddDays(-2), notAfter: now.AddDays(28));

        var result = new X509PathValidator().Validate(certificate, now, RevocationState.Revoked);

        Assert.False(result.Valid);
        Assert.Contains(result.Failures, f => f.Contains("revoked", StringComparison.OrdinalIgnoreCase));
    }

    /// The gap graded risk scoring closes: a certificate hours from expiry passes
    /// path validation without comment. The stack has nothing to say about it,
    /// because "valid" is all it can say.
    [Fact]
    public void PathValidationHasNothingToSayAboutACertificateHoursFromExpiry()
    {
        var now = new DateTimeOffset(2026, 7, 30, 12, 0, 0, TimeSpan.Zero);
        using var certificate = CreateCertificate(
            "CN=nearly.riskgate.local", notBefore: now.AddDays(-29), notAfter: now.AddHours(6));

        var trustStore = new X509Certificate2Collection(certificate);
        var result = new X509PathValidator(trustStore).Validate(certificate, now);

        Assert.True(result.Valid);
        Assert.Empty(result.Failures);
    }

    // =================================================================
    // The OCSP client -- fail visible, not silent
    // =================================================================

    /// A responder that cannot be reached must produce Unknown, which the feature
    /// map scores at 0.5. Returning Good would be a silent soft-fail: an unreachable
    /// responder becoming an invisible pass.
    [Fact]
    public async Task AnUnreachableResponderYieldsUnknownNotGood()
    {
        using var client = new OcspClient(timeout: TimeSpan.FromMilliseconds(250));
        using var certificate = CreateCertificate("CN=probe.riskgate.local");

        var lookup = await client.CheckAsync(
            certificate, certificate, responderUrl: "http://127.0.0.1:1/ocsp");

        Assert.Equal(RevocationState.Unknown, lookup.State);
        Assert.True(lookup.ResponderUnreachable);
    }

    [Fact]
    public async Task ACertificateNamingNoResponderYieldsUnknown()
    {
        using var client = new OcspClient();
        using var certificate = CreateCertificate("CN=no-aia.riskgate.local");

        var lookup = await client.CheckAsync(certificate, certificate);

        Assert.Equal(RevocationState.Unknown, lookup.State);
        Assert.Contains("names no OCSP responder", lookup.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AMalformedResponderAnswerIsUnknownRatherThanGood()
    {
        var (state, detail) = OcspClient.ParseResponse(new byte[] { 0x00, 0x01, 0x02, 0x03 });

        Assert.Equal(RevocationState.Unknown, state);
        Assert.False(string.IsNullOrWhiteSpace(detail));
    }

    [Fact]
    public void AnOcspRequestIsWellFormedDer()
    {
        using var certificate = CreateCertificate("CN=req.riskgate.local");
        var request = OcspClient.BuildRequest(certificate, certificate);

        Assert.NotEmpty(request);
        Assert.Equal(0x30, request[0]);   // DER SEQUENCE
    }

    [Fact]
    public void AnUnknownRevocationAnswerScoresAtTheFailVisibleMidpoint()
    {
        var facts = CertificateFacts.Healthy() with { Revocation = RevocationState.Unknown };
        var result = TestConfig.Scorer().Score(new AccessRequest(facts, ContextFacts.Nominal()));

        Assert.Equal(0.5, result.Features[FeatureNames.RevocationStatus], precision: 9);
        Assert.Equal(Decision.Allow, result.Decision);
        Assert.True(result.Contributions[FeatureNames.RevocationStatus] > 0.0);
    }

    // =================================================================
    // Helpers
    // =================================================================

    private X509Certificate2 CreateCertificate(
        string subjectName,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null,
        int keySize = 2048,
        string? issuerName = null,
        X509KeyUsageFlags? keyUsage = null,
        bool keyUsageCritical = true,
        IReadOnlyList<string>? extendedKeyUsage = null)
    {
        using var rsa = RSA.Create(keySize);
        var request = new CertificateRequest(
            issuerName is null ? subjectName : subjectName,
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        if (keyUsage is not null)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage.Value, keyUsageCritical));
        }

        if (extendedKeyUsage is not null)
        {
            var oids = new OidCollection();
            foreach (var oid in extendedKeyUsage)
            {
                oids.Add(new Oid(oid));
            }

            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(oids, critical: false));
        }

        var from = notBefore ?? DateTimeOffset.UtcNow.AddDays(-2);
        var to = notAfter ?? DateTimeOffset.UtcNow.AddDays(28);

        X509Certificate2 certificate;
        if (issuerName is null)
        {
            certificate = request.CreateSelfSigned(from, to);
        }
        else
        {
            // A distinct issuer DN, so ClassifyIssuer sees a genuine chain rather than
            // a self-issued certificate.
            using var issuerKey = RSA.Create(2048);
            var issuerRequest = new CertificateRequest(
                issuerName, issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            issuerRequest.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(true, false, 0, true));

            using var issuer = issuerRequest.CreateSelfSigned(from.AddDays(-1), to.AddDays(1));

            var serial = new byte[8];
            RandomNumberGenerator.Fill(serial);
            certificate = request.Create(issuer, from, to, serial);
        }

        _created.Add(certificate);
        return certificate;
    }

    public void Dispose()
    {
        foreach (var certificate in _created)
        {
            certificate.Dispose();
        }

        _created.Clear();
    }
}
