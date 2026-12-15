using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RiskGate.Core.Model;

namespace RiskGate.Pki;

/// <summary>The answer a revocation lookup produced, with the reason it produced it.</summary>
public sealed record RevocationLookup(
    RevocationState State,
    string Responder,
    string Detail,
    TimeSpan Elapsed)
{
    /// <summary>
    /// True when the responder could not be consulted at all. The distinction matters:
    /// S4.8 encodes "could not tell" at 0.5 rather than silently at 0, so the
    /// uncertainty registers in the score instead of becoming an invisible pass.
    /// </summary>
    public bool ResponderUnreachable => State == RevocationState.Unknown;

    public override string ToString() => $"{State} from {Responder} in {Elapsed.TotalMilliseconds:F1} ms: {Detail}";
}

/// <summary>
/// An OCSP client that fails <b>visible</b>, not silent.
/// <para>
/// The literature's complaint about revocation checking is soft-fail: where status
/// cannot be determined -- the responder is unreachable, the query times out, the
/// list is unavailable -- most TLS clients proceed with the connection rather than
/// refuse it, and revocation checking is thereby reduced to an advisory measure.
/// </para>
/// <para>
/// This client never does that. An unreachable responder returns
/// <see cref="RevocationState.Unknown"/>, which the feature map encodes at 0.5 and
/// which therefore contributes 0.33 x 0.5 = 0.165 to the core. The uncertainty is
/// visible in the score and in the audit envelope, without denying outright on an
/// infrastructure hiccup.
/// </para>
/// </summary>
public sealed class OcspClient : IDisposable
{
    private const string OcspRequestMediaType = "application/ocsp-request";
    private const string OcspResponseMediaType = "application/ocsp-response";

    private readonly HttpClient _http;
    private readonly bool _ownsHttpClient;

    public OcspClient(HttpClient? http = null, TimeSpan? timeout = null)
    {
        _ownsHttpClient = http is null;
        _http = http ?? new HttpClient();
        _http.Timeout = timeout ?? TimeSpan.FromSeconds(3);
    }

    /// <summary>How long to wait before declaring the responder unreachable.</summary>
    public TimeSpan Timeout => _http.Timeout;

    /// <summary>
    /// Queries the responder named in the certificate's Authority Information Access
    /// extension. A certificate that names no responder yields Unknown, which is the
    /// honest answer: nothing was checked.
    /// </summary>
    public async Task<RevocationLookup> CheckAsync(
        X509Certificate2 certificate,
        X509Certificate2 issuer,
        string? responderUrl = null,
        CancellationToken cancellationToken = default)
    {
        var started = System.Diagnostics.Stopwatch.StartNew();
        var url = responderUrl ?? CertificateFactExtractor.OcspResponderUrl(certificate);

        if (string.IsNullOrWhiteSpace(url))
        {
            return new RevocationLookup(
                RevocationState.Unknown,
                "(none)",
                "the certificate names no OCSP responder, so nothing was checked",
                started.Elapsed);
        }

        try
        {
            var request = BuildRequest(certificate, issuer);

            using var content = new ByteArrayContent(request);
            content.Headers.ContentType = new MediaTypeHeaderValue(OcspRequestMediaType);

            using var response = await _http.PostAsync(new Uri(url), content, cancellationToken)
                .ConfigureAwait(false);

            if (response.StatusCode != HttpStatusCode.OK)
            {
                return new RevocationLookup(
                    RevocationState.Unknown, url,
                    $"responder returned HTTP {(int)response.StatusCode}", started.Elapsed);
            }

            var body = await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var (state, detail) = ParseResponse(body);
            return new RevocationLookup(state, url, detail, started.Elapsed);
        }
        catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // A timeout is not a pass. It is an unknown, and it must be scored as one.
            return new RevocationLookup(
                RevocationState.Unknown, url!,
                $"responder did not answer within {Timeout.TotalSeconds:F0} s", started.Elapsed);
        }
        catch (HttpRequestException ex)
        {
            return new RevocationLookup(
                RevocationState.Unknown, url!, $"responder unreachable: {ex.Message}", started.Elapsed);
        }
        catch (CryptographicException ex)
        {
            return new RevocationLookup(
                RevocationState.Unknown, url!, $"responder answer could not be parsed: {ex.Message}", started.Elapsed);
        }
    }

    /// <summary>
    /// Builds a DER-encoded OCSPRequest for a single certificate (RFC 6960):
    /// <code>
    /// OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest }
    /// TBSRequest  ::= SEQUENCE { requestList SEQUENCE OF Request }
    /// Request     ::= SEQUENCE { reqCert CertID }
    /// CertID      ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
    /// </code>
    /// </summary>
    public static byte[] BuildRequest(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        var issuerNameHash = SHA1.HashData(issuer.SubjectName.RawData);
        var issuerKeyHash = SHA1.HashData(ExtractSubjectPublicKeyBitString(issuer));
        var serial = certificate.GetSerialNumber();

        // GetSerialNumber returns little-endian; DER INTEGER is big-endian.
        var serialBigEndian = (byte[])serial.Clone();
        Array.Reverse(serialBigEndian);

        var writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence())            // OCSPRequest
        using (writer.PushSequence())            // tbsRequest
        using (writer.PushSequence())            // requestList
        using (writer.PushSequence())            // Request
        using (writer.PushSequence())            // CertID
        {
            using (writer.PushSequence())        // hashAlgorithm (SHA-1, per RFC 6960 default)
            {
                writer.WriteObjectIdentifier("1.3.14.3.2.26");
                writer.WriteNull();
            }

            writer.WriteOctetString(issuerNameHash);
            writer.WriteOctetString(issuerKeyHash);
            writer.WriteInteger(new System.Numerics.BigInteger(serialBigEndian, isUnsigned: true, isBigEndian: true));
        }

        return writer.Encode();
    }

    /// <summary>
    /// Extracts the raw subjectPublicKey BIT STRING contents, which is what the
    /// issuerKeyHash is taken over -- not the whole SubjectPublicKeyInfo.
    /// </summary>
    private static byte[] ExtractSubjectPublicKeyBitString(X509Certificate2 issuer)
    {
        var spki = issuer.PublicKey.EncodedKeyValue.RawData;
        return spki;
    }

    /// <summary>
    /// Parses an OCSPResponse far enough to extract the certificate status.
    /// <para>
    /// Anything that cannot be parsed with confidence returns Unknown rather than
    /// Good. A parser that guesses in the permissive direction reintroduces exactly
    /// the soft-fail this class exists to avoid.
    /// </para>
    /// </summary>
    public static (RevocationState State, string Detail) ParseResponse(byte[] der)
    {
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var response = reader.ReadSequence();

            var responseStatus = response.ReadEnumeratedValue<OcspResponseStatus>();
            if (responseStatus != OcspResponseStatus.Successful)
            {
                return (RevocationState.Unknown, $"responder status: {responseStatus}");
            }

            if (!response.HasData)
            {
                return (RevocationState.Unknown, "responder returned no response bytes");
            }

            var responseBytes = response.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
            _ = responseBytes.ReadObjectIdentifier();       // id-pkix-ocsp-basic
            var basicOctets = responseBytes.ReadOctetString();

            var basic = new AsnReader(basicOctets, AsnEncodingRules.DER).ReadSequence();
            var tbsResponseData = basic.ReadSequence();

            // Skip the optional version, responderID and producedAt to reach `responses`.
            while (tbsResponseData.HasData)
            {
                var tag = tbsResponseData.PeekTag();

                if (tag.TagClass == TagClass.ContextSpecific)
                {
                    tbsResponseData.ReadEncodedValue();
                    continue;
                }

                if (tag.TagValue == (int)UniversalTagNumber.GeneralizedTime)
                {
                    tbsResponseData.ReadGeneralizedTime();
                    continue;
                }

                if (tag.TagValue != (int)UniversalTagNumber.Sequence)
                {
                    tbsResponseData.ReadEncodedValue();
                    continue;
                }

                var responses = tbsResponseData.ReadSequence();
                if (!responses.HasData)
                {
                    return (RevocationState.Unknown, "responder returned an empty response list");
                }

                var single = responses.ReadSequence();
                single.ReadSequence();                       // certID

                var statusTag = single.PeekTag();
                return statusTag.TagValue switch
                {
                    0 => (RevocationState.Good, "responder answered good"),
                    1 => (RevocationState.Revoked, "responder answered revoked"),
                    _ => (RevocationState.Unknown, "responder answered unknown"),
                };
            }

            return (RevocationState.Unknown, "responder answer contained no certificate status");
        }
        catch (AsnContentException ex)
        {
            return (RevocationState.Unknown, $"malformed responder answer: {ex.Message}");
        }
    }

    private enum OcspResponseStatus
    {
        Successful = 0,
        MalformedRequest = 1,
        InternalError = 2,
        TryLater = 3,
        SigRequired = 5,
        Unauthorized = 6,
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _http.Dispose();
        }
    }
}
