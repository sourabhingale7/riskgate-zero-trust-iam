using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;

namespace RiskGate.Pki;

/// <summary>
/// Turns a real X.509 certificate into the six PKI facts of Derivation S1.
/// <para>
/// This is the join between the cryptographic layer and the risk model. Every
/// value it produces is read off the certificate itself -- validity window,
/// issuer, public-key algorithm and size, Key Usage and Extended Key Usage
/// extensions -- rather than being asserted by the caller, which is what makes
/// the resulting score evidence rather than opinion.
/// </para>
/// </summary>
public sealed class CertificateFactExtractor
{
    private readonly RiskConfig _config;
    private readonly IReadOnlySet<string> _internalIssuerMarkers;

    /// <summary>
    /// Extended Key Usage OIDs the deployment regards as approved for client
    /// authentication at the enforcement point.
    /// </summary>
    public const string ClientAuthenticationOid = "1.3.6.1.5.5.7.3.2";

    public const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    public const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";

    public CertificateFactExtractor(RiskConfig config, IEnumerable<string>? internalIssuerMarkers = null)
    {
        _config = config;
        _internalIssuerMarkers = new HashSet<string>(
            internalIssuerMarkers ?? new[] { "riskgate", "step-ca", "internal" },
            StringComparer.OrdinalIgnoreCase);
    }

    public CertificateFactExtractor()
        : this(RiskConfigLoader.Default)
    {
    }

    /// <summary>
    /// Extracts the six PKI facts. <paramref name="revocation"/> is supplied by the
    /// caller because it is not carried on the certificate: it is the answer the
    /// responder gave, and the fail-visible encoding of S4.8 depends on
    /// distinguishing "good" from "could not tell".
    /// </summary>
    public CertificateFacts Extract(
        X509Certificate2 certificate,
        RevocationState revocation,
        DateTimeOffset? now = null,
        KeyUsageCompliance? keyUsageOverride = null)
    {
        var evaluatedAt = now ?? DateTimeOffset.UtcNow;
        var notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);

        var hoursRemaining = Math.Max(0.0, (notAfter - evaluatedAt).TotalHours);
        var totalLifetimeHours = Math.Max(1e-9, (notAfter - notBefore).TotalHours);
        var ageHours = Math.Max(0.0, (evaluatedAt - notBefore).TotalHours);

        return new CertificateFacts
        {
            HoursUntilExpiry = hoursRemaining,
            Revocation = revocation,
            Issuer = ClassifyIssuer(certificate),
            EffectiveSecurityBits = EffectiveSecurityBits(certificate),
            KeyUsage = keyUsageOverride ?? ClassifyKeyUsage(certificate),
            AgeHours = ageHours,
            TotalLifetimeHours = totalLifetimeHours,
            SerialNumber = certificate.SerialNumber,
            Subject = certificate.Subject,
        };
    }

    /// <summary>
    /// Classifies the issuing authority (S4.4). An internal enterprise CA is
    /// recognised by a configured marker in its distinguished name; a self-issued
    /// certificate whose subject equals its issuer and which is not a recognised CA
    /// is treated as unknown, which is the conservative reading.
    /// </summary>
    public IssuerTrustLevel ClassifyIssuer(X509Certificate2 certificate)
    {
        var issuer = certificate.Issuer;

        if (string.IsNullOrWhiteSpace(issuer))
        {
            return IssuerTrustLevel.Unknown;
        }

        if (_internalIssuerMarkers.Any(m => issuer.Contains(m, StringComparison.OrdinalIgnoreCase)))
        {
            return IssuerTrustLevel.Internal;
        }

        // Self-signed and not recognised: nothing vouches for this key but itself.
        if (string.Equals(certificate.Issuer, certificate.Subject, StringComparison.OrdinalIgnoreCase))
        {
            return IssuerTrustLevel.Unknown;
        }

        return IssuerTrustLevel.Public;
    }

    /// <summary>
    /// Effective security bits sigma for the subject public key (S4.3).
    /// <para>
    /// Key length is not linear in security, so RSA modulus sizes are mapped through
    /// the configured table and elliptic-curve keys take half their field size, which
    /// is the standard equivalence.
    /// </para>
    /// </summary>
    public double EffectiveSecurityBits(X509Certificate2 certificate)
    {
        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is not null)
        {
            return RsaEffectiveBits(rsa.KeySize);
        }

        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            // A curve over a field of n bits provides about n/2 bits of security.
            return ecdsa.KeySize / 2.0;
        }

        // An algorithm the deployment cannot assess is not thereby safe. Returning
        // the broken level makes the key-strength floor fire, which is the correct
        // failure direction for a Zero-Trust decision.
        return _config.Features.KeyStrength.SigmaFail;
    }

    /// <summary>
    /// Interpolates the configured RSA table. Exact sizes are looked up; sizes between
    /// table entries are interpolated, and sizes beyond the table are clamped to its
    /// endpoints rather than extrapolated into fiction.
    /// </summary>
    public double RsaEffectiveBits(int modulusBits)
    {
        var table = _config.Features.KeyStrength.AlgorithmBits
            .Where(kv => kv.Key.StartsWith("RSA-", StringComparison.OrdinalIgnoreCase))
            .Select(kv => (Size: int.Parse(kv.Key[4..], System.Globalization.CultureInfo.InvariantCulture), Bits: kv.Value))
            .OrderBy(t => t.Size)
            .ToList();

        if (table.Count == 0)
        {
            return _config.Features.KeyStrength.SigmaFail;
        }

        if (modulusBits <= table[0].Size)
        {
            return table[0].Bits;
        }

        if (modulusBits >= table[^1].Size)
        {
            return table[^1].Bits;
        }

        for (var i = 1; i < table.Count; i++)
        {
            if (modulusBits > table[i].Size)
            {
                continue;
            }

            var (lowSize, lowBits) = table[i - 1];
            var (highSize, highBits) = table[i];
            var t = (modulusBits - (double)lowSize) / (highSize - lowSize);
            return lowBits + (t * (highBits - lowBits));
        }

        return table[^1].Bits;
    }

    /// <summary>
    /// Classifies Key Usage / Extended Key Usage compliance (S4.4).
    /// <list type="bullet">
    ///   <item><b>CriticalViolation</b> -- a critical Key Usage extension that does not
    ///   permit digital signature, so presenting this certificate for client
    ///   authentication contradicts the issuer's own stated constraint.</item>
    ///   <item><b>Mismatch</b> -- an EKU is present but does not include client
    ///   authentication: legitimate certificate, wrong purpose.</item>
    ///   <item><b>Approved</b> -- the certificate is being used as its extensions say
    ///   it may be.</item>
    /// </list>
    /// </summary>
    public KeyUsageCompliance ClassifyKeyUsage(X509Certificate2 certificate)
    {
        var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();

        if (keyUsage is not null)
        {
            var permitsSignature =
                keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) ||
                keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyAgreement) ||
                keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment);

            // A critical constraint that forbids what we are about to do is a
            // definitive failure, not a graded concern.
            if (keyUsage.Critical && !permitsSignature)
            {
                return KeyUsageCompliance.CriticalViolation;
            }

            if (!permitsSignature)
            {
                return KeyUsageCompliance.Mismatch;
            }
        }

        if (eku is not null)
        {
            var oids = eku.EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value).ToList();

            if (oids.Count > 0 && !oids.Contains(ClientAuthenticationOid))
            {
                return eku.Critical ? KeyUsageCompliance.CriticalViolation : KeyUsageCompliance.Mismatch;
            }
        }

        return KeyUsageCompliance.Approved;
    }

    /// <summary>
    /// The OCSP responder URL from the Authority Information Access extension, or null
    /// when the certificate names none.
    /// </summary>
    public static string? OcspResponderUrl(X509Certificate2 certificate)
    {
        const string AuthorityInformationAccessOid = "1.3.6.1.5.5.7.1.1";
        const string OcspMethodOid = "1.3.6.1.5.5.7.48.1";

        var extension = certificate.Extensions
            .FirstOrDefault(e => string.Equals(e.Oid?.Value, AuthorityInformationAccessOid, StringComparison.Ordinal));

        if (extension is null)
        {
            return null;
        }

        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();

            while (sequence.HasData)
            {
                var accessDescription = sequence.ReadSequence();
                var method = accessDescription.ReadObjectIdentifier();

                if (!accessDescription.HasData)
                {
                    continue;
                }

                // GeneralName ::= uniformResourceIdentifier [6] IA5String
                var tag = new Asn1Tag(TagClass.ContextSpecific, 6);
                if (accessDescription.PeekTag() != tag)
                {
                    accessDescription.ReadEncodedValue();
                    continue;
                }

                var uri = accessDescription.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                if (string.Equals(method, OcspMethodOid, StringComparison.Ordinal))
                {
                    return uri;
                }
            }
        }
        catch (AsnContentException)
        {
            // A malformed AIA extension tells us nothing about the responder, and a
            // parser failure must not become an exception on the authorisation path.
            return null;
        }

        return null;
    }
}
