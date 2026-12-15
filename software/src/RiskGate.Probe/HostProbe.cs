using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Core.Scoring;
using RiskGate.Pki;

namespace RiskGate.Probe;

/// <summary>
/// One host, two verdicts.
///
/// This is the single implementation. The console tool and the side-by-side window
/// both call it, deliberately: if each formatted its own answer from its own copy of
/// this logic the two could drift, and an examiner comparing the window against the
/// published CSV would be entitled to ask which one to believe. There is only ever
/// one answer for a given certificate.
/// </summary>
public static class HostProbe
{
    /// <summary>
    /// Hosts chosen because their behaviour is known in advance, which is what makes
    /// the output checkable rather than merely interesting. badssl.com is the
    /// industry's own TLS test estate.
    /// </summary>
    public static readonly (string Host, string Why)[] Default =
    [
        ("expired.badssl.com",        "expired months ago"),
        ("revoked.badssl.com",        "revoked by its CA, still served"),
        ("self-signed.badssl.com",    "nothing vouches for it but itself"),
        ("untrusted-root.badssl.com", "a real chain, to a root nobody trusts"),
        ("rsa2048.badssl.com",        "healthy, RSA-2048"),
        ("rsa4096.badssl.com",        "healthy, RSA-4096"),
        ("badssl.com",                "healthy baseline"),
        ("github.com",                "live production site"),
        ("www.bbc.co.uk",             "live production site"),
    ];

    /// <summary>One graded feature, as the window draws it and the CSV records it.</summary>
    public sealed record FeatureReading(string Name, double Value, string Detail);

    /// <summary>
    /// Everything known about one host after both judges have spoken. When
    /// <see cref="Reached"/> is false the host refused at the transport layer and
    /// every other field is meaningless -- no certificate was ever presented, so
    /// nothing about the model is being reported.
    /// </summary>
    public sealed record Outcome
    {
        public required string Host { get; init; }
        public required bool Reached { get; init; }
        public string? Failure { get; init; }

        public string Subject { get; init; } = string.Empty;
        public string Issuer { get; init; } = string.Empty;
        public DateTime NotBefore { get; init; }
        public DateTime NotAfter { get; init; }
        public string KeyAlgorithm { get; init; } = string.Empty;
        public double EffectiveBits { get; init; }

        /// <summary>The platform's answer: its own chain builder, its own trust store.</summary>
        public bool OsValid { get; init; }
        public string OsDetail { get; init; } = string.Empty;

        /// <summary>The graded answer: six PKI features, two stages, one band.</summary>
        public IReadOnlyList<FeatureReading> Features { get; init; } = [];
        public double LinearScore { get; init; }
        public double FloorValue { get; init; }
        public double CompositeScore { get; init; }
        public Decision Decision { get; init; }
        public IReadOnlyList<string> FiredFloors { get; init; } = [];
        public double HoursUntilExpiry { get; init; }

        /// <summary>Whether the two judges agreed, and what it means if they did not.</summary>
        public string Divergence { get; init; } = string.Empty;
        public bool Agreed { get; init; }
    }

    /// <summary>
    /// Opens a real TLS connection, reads the certificate the host actually presents,
    /// and returns both verdicts. Never throws for an unreachable host: that is a
    /// result, not an error, and the caller renders it as one.
    /// </summary>
    public static async Task<Outcome> RunAsync(
        string host,
        RiskConfig config,
        int attempts = 5,
        CancellationToken cancellationToken = default)
    {
        X509Certificate2? certificate = null;
        X509Chain? chain = null;
        string? failure = null;

        // Retried, because badssl.com throttles rapid successive handshakes and a
        // single refusal there means "come back in a moment", not "no certificate".
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            try
            {
                (certificate, chain) = await FetchAsync(host, cancellationToken).ConfigureAwait(false);
                failure = null;
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                failure = ex.Message;
                if (attempt < attempts)
                {
                    await Task.Delay(TimeSpan.FromSeconds(3 * attempt), cancellationToken).ConfigureAwait(false);
                }
            }
        }

        if (certificate is null || chain is null)
        {
            return new Outcome { Host = host, Reached = false, Failure = failure };
        }

        using (certificate)
        using (chain)
        {
            return Evaluate(host, certificate, chain, config);
        }
    }

    /// <summary>
    /// Opens a real TLS connection and keeps the certificate the host presented.
    ///
    /// The validation callback returns true unconditionally, which would be
    /// indefensible in a client that then went on to USE the connection. It does not:
    /// the connection is opened to obtain the certificate and closed immediately. The
    /// verdict is reached afterwards, deliberately, by two separate judges.
    /// </summary>
    private static async Task<(X509Certificate2, X509Chain)> FetchAsync(
        string host,
        CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));

        await tcp.ConnectAsync(host, 443, timeout.Token).ConfigureAwait(false);

        X509Certificate2? captured = null;
        using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
            (_, cert, _, _) =>
            {
                if (cert is not null)
                {
                    captured = new X509Certificate2(cert);
                }
                return true;
            });

        // Nothing is sent over this connection and it is closed immediately, so
        // reading a certificate from a host whose configuration a browser would
        // reject costs nothing -- and it is the only way to examine the deliberately
        // broken hosts, whose handshakes Schannel can drop before the callback above
        // ever sees a certificate.
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12
                                | System.Security.Authentication.SslProtocols.Tls13,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        }, timeout.Token).ConfigureAwait(false);

        if (captured is null)
        {
            throw new InvalidOperationException("the host presented no certificate");
        }

        // The industry verdict, produced by the platform rather than reimplemented:
        // the same chain builder and the same trust store a browser on this machine
        // would use, with revocation checked online rather than assumed.
        var chain = new X509Chain
        {
            ChainPolicy =
            {
                RevocationMode = X509RevocationMode.Online,
                RevocationFlag = X509RevocationFlag.EntireChain,
                UrlRetrievalTimeout = TimeSpan.FromSeconds(15),
                VerificationFlags = X509VerificationFlags.NoFlag,
            },
        };
        chain.Build(captured);

        return (captured, chain);
    }

    /// <summary>
    /// Both verdicts for a certificate read from a file rather than from a handshake:
    /// a .cer, .crt, .der, .pem or .pfx exported from any application, appliance or
    /// browser. The graded half is identical either way -- it only ever sees a
    /// certificate. The industry half is built here rather than during a handshake, so
    /// the chain is assembled from whatever the file itself carries plus this machine's
    /// trust store, exactly as the platform would for a certificate presented to it.
    /// </summary>
    public static Outcome FromFile(string path, RiskConfig config, string? password = null)
    {
        X509Certificate2 certificate;
        try
        {
            // The constructor, not X509CertificateLoader: the latter is .NET 9 and this
            // targets net8.0 alongside the rest of the solution. It reads DER, PEM and
            // PKCS#12 alike, which is what lets any exported certificate be dropped in.
            certificate = string.IsNullOrEmpty(password)
                ? new X509Certificate2(path)
                : new X509Certificate2(path, password);
        }
        catch (Exception ex)
        {
            // A PKCS#12 container refused without a password is the common case and
            // deserves to be said plainly rather than surfaced as a crypto error.
            return new Outcome
            {
                Host = Path.GetFileName(path),
                Reached = false,
                Failure = $"could not read this file as a certificate: {ex.Message}",
            };
        }

        using (certificate)
        {
            using var chain = new X509Chain
            {
                ChainPolicy =
                {
                    RevocationMode = X509RevocationMode.Online,
                    RevocationFlag = X509RevocationFlag.EntireChain,
                    UrlRetrievalTimeout = TimeSpan.FromSeconds(15),
                    VerificationFlags = X509VerificationFlags.NoFlag,
                },
            };
            chain.Build(certificate);

            return Evaluate(Path.GetFileName(path), certificate, chain, config);
        }
    }

    /// <summary>Both verdicts for a certificate already in hand.</summary>
    public static Outcome Evaluate(
        string host,
        X509Certificate2 certificate,
        X509Chain chain,
        RiskConfig config)
    {
        var extractor = new CertificateFactExtractor(config);
        var scorer = new RiskScorer(config);

        var statuses = chain.ChainStatus
            .Where(s => s.Status != X509ChainStatusFlags.NoError)
            .Select(s => s.Status.ToString())
            .Distinct()
            .ToArray();

        var osValid = statuses.Length == 0;
        var osDetail = osValid ? "no errors" : string.Join(" + ", statuses);

        // The revocation answer the platform actually reached, mapped onto the
        // three-valued encoding of S4.8. "Could not determine" is NOT folded into
        // "good": that conflation is precisely what the dissertation criticises.
        var revocation = statuses.Contains(nameof(X509ChainStatusFlags.Revoked))
            ? RevocationState.Revoked
            : statuses.Any(s => s.Contains("Revocation", StringComparison.Ordinal))
                ? RevocationState.Unknown
                : RevocationState.Good;

        var facts = extractor.Extract(certificate, revocation);

        // A host on the internet has no device, no network class and no behavioural
        // baseline. Holding them at nominal exercises the six PKI features only, and
        // every surface that renders this says so rather than letting a reader assume.
        var context = new ContextFacts
        {
            FailedPostureShare = 0.0,
            Network = NetworkClass.Corporate,
            HourOfDay = 12,
            MahalanobisDistance = 0.0,
            TokenReplayed = false,
        };

        var score = scorer.Score(new AccessRequest(facts, context));
        var f = score.Features;

        var features = new List<FeatureReading>
        {
            new("expiry",     Get(f, FeatureNames.CertExpiry),         $"{facts.HoursUntilExpiry:F0} h remaining"),
            new("issuer",     Get(f, FeatureNames.IssuerTrust),        facts.Issuer.ToString()),
            new("key",        Get(f, FeatureNames.KeyStrength),        $"{extractor.EffectiveSecurityBits(certificate):F0} effective bits"),
            new("key usage",  Get(f, FeatureNames.KeyUsageCompliance), facts.KeyUsage.ToString()),
            new("age",        Get(f, FeatureNames.CertAge),            string.Empty),
            new("revocation", Get(f, FeatureNames.RevocationStatus),   facts.Revocation.ToString()),
        };

        return new Outcome
        {
            Host = host,
            Reached = true,
            Subject = certificate.Subject,
            Issuer = certificate.Issuer,
            NotBefore = certificate.NotBefore,
            NotAfter = certificate.NotAfter,
            KeyAlgorithm = certificate.PublicKey.Oid.FriendlyName ?? "unknown",
            EffectiveBits = extractor.EffectiveSecurityBits(certificate),
            OsValid = osValid,
            OsDetail = osDetail,
            Features = features,
            LinearScore = score.LinearScore,
            FloorValue = score.FloorValue,
            CompositeScore = score.CompositeScore,
            Decision = score.Decision,
            FiredFloors = score.FiredFloors.Select(x => x.Name).ToArray(),
            HoursUntilExpiry = facts.HoursUntilExpiry,
            Divergence = Divergence(osValid, score.Decision),
            Agreed = osValid == (score.Decision == Decision.Allow),
        };
    }

    private static double Get(IReadOnlyDictionary<string, double> features, string name)
        => features.TryGetValue(name, out var v) ? v : 0.0;

    /// <summary>
    /// The comparison the dissertation is about, stated for one host.
    /// </summary>
    public static string Divergence(bool osValid, Decision graded) => (osValid, graded) switch
    {
        (true, Decision.Allow) =>
            "AGREE  both admit it.",
        (true, Decision.StepUp) =>
            "DIVERGE  the platform admits this certificate unconditionally; the graded "
            + "model challenges it. This is the gap the dissertation is about.",
        (true, Decision.Deny) =>
            "DIVERGE  the platform admits this certificate; the graded model refuses it.",
        (false, Decision.Deny) =>
            "AGREE  both refuse, but the graded model also says by how much and which rule fired.",
        (false, Decision.StepUp) =>
            "PARTIAL  the platform refuses outright; the graded model challenges rather "
            + "than refusing. Read with S13.5: a refusal the platform reaches on chain "
            + "grounds is not always a refusal on risk grounds.",
        _ =>
            "DIVERGE  the platform refuses and the graded model admits. Read this "
            + "carefully. The three definitive failures the model guarantees it will deny are "
            + "a closed validity window, a withdrawn credential and a violated critical "
            + "extension (X509PathValidator.DefinitiveFailures), each carried by a Deny floor. "
            + "An untrusted or absent chain is NOT among them: f_issuer reaches 1.00 but "
            + "carries weight 0.07, and the only issuer floor is a conjunction needing a "
            + "second feature at or above tau. So a self-signed certificate with nothing "
            + "else wrong scores low and is admitted. No invariant is broken here  the "
            + "model does exactly what S9.4 specifies. What this shows is a real limit of "
            + "that specification, found by running it against a certificate from the "
            + "internet rather than against the synthetic corpus.",
    };
}
