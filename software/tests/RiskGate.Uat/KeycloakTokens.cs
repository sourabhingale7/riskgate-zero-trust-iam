using System.Net.Http.Json;
using System.Text.Json;

namespace RiskGate.Uat;

/// <summary>
/// Obtains real bearer tokens from Keycloak for the acceptance checks.
/// <para>
/// The administrative endpoints are guarded by signature-verified JWTs, so the
/// checks that exercise them have to hold a genuine token. Using a real one rather
/// than a stub is the point: it exercises the whole chain -- Keycloak issues, the
/// engine fetches the realm's published keys, verifies the signature, and checks
/// issuer, audience, expiry and role.
/// </para>
/// </summary>
public sealed class KeycloakTokens
{
    private readonly HttpClient _http;
    private readonly string _tokenEndpoint;

    public KeycloakTokens(HttpClient http, string realmUrl)
    {
        _http = http;
        _tokenEndpoint = $"{realmUrl.TrimEnd('/')}/protocol/openid-connect/token";
    }

    /// <summary>
    /// Fetches an access token by the direct access grant, or null when Keycloak is
    /// unreachable. Null is returned rather than thrown so a check can SKIP honestly
    /// instead of failing for a reason that has nothing to do with what it tests.
    /// </summary>
    public async Task<string?> GetAccessTokenAsync(
        string username = "riskgate-operator",
        string password = "operator-lab-password",
        string clientId = "riskgate-api",
        string clientSecret = "riskgate-api-lab-secret",
        CancellationToken cancellationToken = default)
    {
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
            ["username"] = username,
            ["password"] = password,
        });

        try
        {
            using var response = await _http.PostAsync(_tokenEndpoint, form, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken)
                .ConfigureAwait(false);

            return body.TryGetProperty("access_token", out var token) ? token.GetString() : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// The token's claims, decoded WITHOUT verification.
    /// <para>
    /// This is for inspecting what Keycloak issued, never for deciding anything. The
    /// engine is what verifies; a client that trusted its own unverified decode would
    /// be reintroducing exactly the hole the guard exists to close.
    /// </para>
    /// </summary>
    public static JsonElement DecodeClaimsWithoutVerifying(string token)
    {
        var segments = token.Split('.');
        if (segments.Length < 2)
        {
            throw new FormatException("The token is not a well-formed JWS.");
        }

        var payload = segments[1].Replace('-', '+').Replace('_', '/');
        payload = payload.PadRight(payload.Length + ((4 - (payload.Length % 4)) % 4), '=');

        return JsonSerializer.Deserialize<JsonElement>(Convert.FromBase64String(payload));
    }
}
