using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;

namespace RiskGate.Desktop;

/// <summary>
/// Obtains the bearer token the engine's administrative endpoints require.
/// <para>
/// Revoking a certificate denies a subject service across the estate, so
/// <c>POST /revocation/{serial}/revoke</c> and <c>/vouch</c> demand a
/// signature-verified token carrying the <c>riskgate-admin</c> role. The desktop
/// client has to present one like any other caller; there is no privileged local
/// path, and there should not be.
/// </para>
/// <para>
/// This was missed when the guard was added to the engine. The client kept posting
/// without a token, the engine kept answering 401, and the client reported the
/// refusal as "the Policy Engine is not reachable" -- so the PKI signals tab
/// appeared to be talking to a dead service while the service was in fact healthy
/// and correctly refusing it. Both halves are fixed: the token is sent, and a
/// refusal is now reported as a refusal.
/// </para>
/// <para>
/// The credentials below are the laboratory realm's, declared in Chapter 5 as a
/// deliberate affordance of a disposable, synthetic-data-only environment. They are
/// overridable by environment variable so the same client works against a realm
/// that is not the shipped one.
/// </para>
/// </summary>
public sealed class AdminTokenProvider : IDisposable
{
    private readonly HttpClient _http;
    private readonly string _tokenEndpoint;
    private readonly string _clientId;
    private readonly string _clientSecret;
    private readonly string _username;
    private readonly string _password;

    private string? _token;
    private DateTimeOffset _expiresAt = DateTimeOffset.MinValue;

    public AdminTokenProvider()
    {
        var realm = Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_REALM_URL")
                    ?? "http://localhost:18080/realms/riskgate";

        _tokenEndpoint = $"{realm.TrimEnd('/')}/protocol/openid-connect/token";
        _clientId = Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_CLIENT_ID") ?? "riskgate-api";
        _clientSecret = Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_CLIENT_SECRET")
                        ?? "riskgate-api-lab-secret";
        _username = Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_USERNAME") ?? "riskgate-operator";
        _password = Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_PASSWORD") ?? "operator-lab-password";

        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
    }

    /// <summary>The realm this provider authenticates against, for display and diagnostics.</summary>
    public string TokenEndpoint => _tokenEndpoint;

    /// <summary>
    /// A valid access token, or null when the identity provider cannot supply one.
    /// <para>
    /// Cached until thirty seconds before expiry. The margin matters: a token that is
    /// valid when the request is built but expired when the engine validates it fails
    /// in a way that looks like a permissions problem rather than a clock problem.
    /// </para>
    /// </summary>
    public async Task<string?> GetTokenAsync(CancellationToken cancellationToken = default)
    {
        if (_token is not null && DateTimeOffset.UtcNow < _expiresAt.AddSeconds(-30))
        {
            return _token;
        }

        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = _clientId,
            ["client_secret"] = _clientSecret,
            ["username"] = _username,
            ["password"] = _password,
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

            if (!body.TryGetProperty("access_token", out var token))
            {
                return null;
            }

            var lifetime = body.TryGetProperty("expires_in", out var expiresIn)
                ? expiresIn.GetInt32()
                : 60;

            _token = token.GetString();
            _expiresAt = DateTimeOffset.UtcNow.AddSeconds(lifetime);
            return _token;
        }
        catch (Exception)
        {
            // Unreachable, refusing, or answering something that is not a token. All
            // three mean the same thing to the caller: no administrative action.
            return null;
        }
    }

    public void Dispose() => _http.Dispose();
}
