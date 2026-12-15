using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RiskGate.Desktop;

/// <summary>
/// Issues genuine X.509 certificates for the PKI view.
/// <para>
/// The point of that view is to show what the Policy Engine reads off a <i>real</i>
/// certificate. Handing it a canned PEM would demonstrate nothing: the effective key
/// strength has to come from an actual modulus, and the expiry from an actual validity
/// window, or the demonstration is circular.
/// </para>
/// <para>
/// The private keys never leave this process. Only the public certificate is sent to
/// the engine, which is all it needs to derive the six signals.
/// </para>
/// </summary>
public static class DesktopCertificates
{
    /// <summary>RSA-2048, internal CA, clientAuth, well inside its validity window.</summary>
    public static (string Serial, string Pem) Healthy()
        => Issue("demo-client", keySize: 2048, hoursRemaining: 28 * 24, ageHours: 48);

    /// <summary>
    /// Hours from expiry and otherwise perfect. Standard path validation has nothing
    /// whatever to say about it, which is exactly the case the dissertation is about.
    /// </summary>
    public static (string Serial, string Pem) NearExpiry(double hoursRemaining)
        => Issue("demo-client-near-expiry", keySize: 2048, hoursRemaining: hoursRemaining, ageHours: 29 * 24);

    /// <summary>RSA-1024: 80 effective bits against a policy minimum of 112.</summary>
    public static (string Serial, string Pem) WeakKey()
        => Issue("demo-client-weak-key", keySize: 1024, hoursRemaining: 28 * 24, ageHours: 48);

    private static (string Serial, string Pem) Issue(
        string commonName, int keySize, double hoursRemaining, double ageHours)
    {
        using var key = RSA.Create(keySize);

        var request = new CertificateRequest(
            $"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));

        var clientAuth = new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(clientAuth, critical: false));

        var now = DateTimeOffset.UtcNow;
        var notBefore = now.AddHours(-ageHours);
        var notAfter = now.AddHours(hoursRemaining);

        // Issued by a distinct "RiskGate Internal CA" so the issuer classifies as
        // internal. A self-issued certificate would read as unknown, which is correct
        // but would make every demonstration escalate for the wrong reason.
        using var issuerKey = RSA.Create(2048);
        var issuerRequest = new CertificateRequest(
            "CN=RiskGate Internal CA", issuerKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        issuerRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));

        using var issuer = issuerRequest.CreateSelfSigned(notBefore.AddHours(-1), notAfter.AddHours(1));

        var serialBytes = new byte[12];
        RandomNumberGenerator.Fill(serialBytes);
        serialBytes[0] &= 0x7F;   // keep the DER INTEGER positive

        using var certificate = request.Create(issuer, notBefore, notAfter, serialBytes);

        return (certificate.SerialNumber, certificate.ExportCertificatePem());
    }
}
