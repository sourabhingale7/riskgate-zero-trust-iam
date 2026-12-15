using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RiskGate.Uat;

/// <summary>
/// Issues genuine X.509 certificates for the acceptance checks.
/// <para>
/// The checks that matter most are about what the Policy Engine reads <i>off a real
/// certificate</i>. Handing it a fixture that merely looks certificate-shaped would
/// test the fixture. These are real ASN.1 structures with real key material, so when
/// a check asserts that RSA-2048 reads as 112 effective bits, it is asserting
/// something about a modulus rather than about a constant.
/// </para>
/// </summary>
public static class LaboratoryCertificate
{
    /// <summary>A healthy certificate: RSA-2048, internal CA, clientAuth, well inside its window.</summary>
    public static (X509Certificate2 Certificate, string Pem) Healthy()
        => Issue("demo-client", keySize: 2048, hoursRemaining: 28 * 24, ageHours: 1);

    /// <summary>
    /// A certificate hours from expiry and otherwise perfect. Standard path validation
    /// has nothing whatever to say about it, which is the point.
    /// </summary>
    public static (X509Certificate2 Certificate, string Pem) NearExpiry(double hoursRemaining)
        => Issue("demo-client-near-expiry", keySize: 2048, hoursRemaining: hoursRemaining, ageHours: 29 * 24);

    /// <summary>An RSA-1024 certificate, valid in every other respect.</summary>
    public static (X509Certificate2 Certificate, string Pem) WeakKey()
        => Issue("demo-client-weak-key", keySize: 1024, hoursRemaining: 28 * 24, ageHours: 1);

    private static (X509Certificate2 Certificate, string Pem) Issue(
        string commonName, int keySize, double hoursRemaining, double ageHours)
    {
        using var key = RSA.Create(keySize);

        var request = new CertificateRequest(
            $"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));

        var clientAuth = new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") };
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(clientAuth, critical: false));

        var now = DateTimeOffset.UtcNow;
        var notBefore = now.AddHours(-ageHours);
        var notAfter = now.AddHours(hoursRemaining);

        // Issued by a distinct "RiskGate Internal CA" so the issuer classifies as
        // internal rather than falling through to unknown as a self-issued one would.
        using var issuerKey = RSA.Create(2048);
        var issuerRequest = new CertificateRequest(
            "CN=RiskGate Internal CA", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));

        using var issuer = issuerRequest.CreateSelfSigned(notBefore.AddHours(-1), notAfter.AddHours(1));

        var serial = new byte[12];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F;   // keep the DER INTEGER positive

        using var publicOnly = request.Create(issuer, notBefore, notAfter, serial);
        var pem = publicOnly.ExportCertificatePem();

        // CertificateRequest.Create returns the PUBLIC certificate only. Presenting it
        // for client authentication needs the private key attached, and on Windows the
        // key must be reachable through CNG for Schannel to use it -- which a plain
        // CopyWithPrivateKey result is not. Hence the PKCS#12 round trip.
        //
        // UserKeySet rather than EphemeralKeySet: an ephemeral key is not usable for
        // TLS client authentication on Windows, and the failure mode is a silent
        // handshake without a certificate rather than an exception.
        using var withKey = publicOnly.CopyWithPrivateKey(key);

        return (
            new X509Certificate2(
                withKey.Export(X509ContentType.Pkcs12),
                (string?)null,
                X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet),
            pem);
    }
}
