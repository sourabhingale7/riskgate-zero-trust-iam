using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;

namespace RiskGate.Desktop;

/// <summary>Where a score came from, so the UI can never misrepresent it.</summary>
public enum ScoreOrigin
{
    /// <summary>The containerised Policy Engine decided.</summary>
    Engine,

    /// <summary>The engine was unreachable and the local model decided instead.</summary>
    LocalFallback,
}

/// <summary>
/// The result of an administrative revocation call.
/// <para>
/// A nullable body was not enough. Null conflated "the engine is down" with "the
/// engine is up and refused you", and the client reported both as unreachable 
/// which is the single most misleading thing it could have said, because the
/// second case means the guard is working exactly as designed.
/// </para>
/// </summary>
public sealed record RevocationOutcome(JsonElement? Body, string? Failure)
{
    public bool Succeeded => Failure is null;

    public static RevocationOutcome Ok(JsonElement body) => new(body, null);

    public static RevocationOutcome Fail(string reason) => new(null, reason);
}

/// <summary>A decision, with its provenance attached.</summary>
public sealed record DesktopScore(
    Decision Decision,
    double CompositeScore,
    double LinearScore,
    double FloorValue,
    IReadOnlyList<string> FiredFloors,
    IReadOnlyDictionary<string, double> Contributions,
    Decision CoreOnlyDecision,
    ScoreOrigin Origin);

/// <summary>
/// The client's only route to a decision.
/// <para>
/// <b>Architectural rule (asserted by the test suite):</b> the desktop client never
/// computes a score itself while the engine is reachable. Every scoring call is
/// routed to the Policy Engine, so the desktop application cannot become a second,
/// divergent implementation of the model.
/// </para>
/// <para>
/// The local model is used only when the engine is unreachable, and a decision
/// obtained that way is <b>labelled</b> as such all the way to the screen. A number
/// whose provenance is ambiguous is worse than no number: the whole point of the
/// artefact is that the two engines are known to agree.
/// </para>
/// </summary>
public sealed class EngineClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly RiskScorer _localFallback;
    private readonly AdminTokenProvider _tokens;

    public EngineClient(string baseUrl, RiskConfig config)
    {
        BaseUrl = baseUrl.TrimEnd('/');
        _localFallback = new RiskScorer(config);
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
        _tokens = new AdminTokenProvider();
    }

    public string BaseUrl { get; }

    /// <summary>Whether the engine answered its health check the last time it was asked.</summary>
    public bool EngineReachable { get; private set; }

    public async Task<bool> PingAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _http.GetAsync($"{BaseUrl}/health", cancellationToken).ConfigureAwait(false);
            EngineReachable = response.IsSuccessStatusCode;
        }
        catch (Exception)
        {
            EngineReachable = false;
        }

        return EngineReachable;
    }

    /// <summary>The engine's health payload, or null when it is unreachable.</summary>
    public async Task<JsonElement?> HealthAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await _http.GetFromJsonAsync<JsonElement>($"{BaseUrl}/health", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The engine's loaded configuration, or null when it is unreachable.</summary>
    public async Task<JsonElement?> ConfigAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await _http.GetFromJsonAsync<JsonElement>($"{BaseUrl}/config", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>The audit chain verification, or null when the engine is unreachable.</summary>
    public async Task<JsonElement?> VerifyAuditAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            return await _http.GetFromJsonAsync<JsonElement>($"{BaseUrl}/audit/verify", cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the six PKI signals off a certificate and scores them.
    /// <para>
    /// This is the novel path: the engine parses the ASN.1, derives expiry, age,
    /// issuer class, effective key strength and key-usage compliance from the
    /// certificate itself, and looks up revocation live.
    /// </para>
    /// </summary>
    public async Task<JsonElement?> InspectCertificateAsync(
        string pem, CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _http.PostAsJsonAsync(
                $"{BaseUrl}/certificate/inspect", new { certificate = pem }, cancellationToken)
                .ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                var detail = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                throw new InvalidOperationException(
                    $"The engine rejected the certificate ({(int)response.StatusCode}): {detail}");
            }

            return await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException)
        {
            EngineReachable = false;
            return null;
        }
    }

    /// <summary>Current revocation state for a serial.</summary>
    public async Task<JsonElement?> RevocationAsync(string serial, CancellationToken cancellationToken = default)
    {
        try
        {
            return await _http.GetFromJsonAsync<JsonElement>(
                $"{BaseUrl}/revocation/{Uri.EscapeDataString(serial)}", cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>Revokes or vouches for a serial. Effective on the next request.</summary>
    public async Task<RevocationOutcome> SetRevocationAsync(
        string serial, bool revoked, CancellationToken cancellationToken = default)
    {
        var action = revoked ? "revoke" : "vouch";

        // These endpoints are guarded: revoking a certificate denies a subject service
        // across the estate, so the engine requires a signature-verified token carrying
        // the administrative role. Fetch one and present it.
        var token = await _tokens.GetTokenAsync(cancellationToken).ConfigureAwait(false);

        try
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post, $"{BaseUrl}/revocation/{Uri.EscapeDataString(serial)}/{action}");

            if (token is not null)
            {
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            }

            using var response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);

            if (response.IsSuccessStatusCode)
            {
                var body = await response.Content
                    .ReadFromJsonAsync<JsonElement>(cancellationToken).ConfigureAwait(false);
                return RevocationOutcome.Ok(body);
            }

            // A refusal is not an outage, and saying so matters: this client spent a
            // release reporting 401 as "the Policy Engine is not reachable", which sent
            // a reader looking at a service that was healthy the whole time.
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            {
                return RevocationOutcome.Fail(token is null
                    ? $"The engine refused the request ({(int)response.StatusCode}) because no administrative "
                      + $"token could be obtained from {_tokens.TokenEndpoint}. Is the identity provider up?"
                    : $"The engine refused the request ({(int)response.StatusCode}). The token was obtained but "
                      + "not accepted  check that the realm issues the riskgate-admin role.");
            }

            return RevocationOutcome.Fail(
                $"The engine answered {(int)response.StatusCode} {response.ReasonPhrase}.");
        }
        catch (Exception ex)
        {
            return RevocationOutcome.Fail($"The Policy Engine at {BaseUrl} is not reachable: {ex.Message}");
        }
    }

    /// <summary>The most recent audit records, or an empty list when unreachable.</summary>
    public async Task<IReadOnlyList<JsonElement>> RecentAuditAsync(
        int limit = 25, CancellationToken cancellationToken = default)
    {
        try
        {
            var body = await _http.GetFromJsonAsync<JsonElement>(
                $"{BaseUrl}/audit/recent?limit={limit}", cancellationToken).ConfigureAwait(false);
            return body.GetProperty("records").EnumerateArray().ToList();
        }
        catch (Exception)
        {
            return Array.Empty<JsonElement>();
        }
    }

    /// <summary>
    /// Scores an observation. Routed to the engine; falls back to the local model
    /// only when the engine cannot be reached, and says so in the result.
    /// </summary>
    public async Task<DesktopScore> ScoreAsync(FeatureVector features, CancellationToken cancellationToken = default)
    {
        try
        {
            using var response = await _http.PostAsJsonAsync(
                $"{BaseUrl}/score/features",
                new
                {
                    features = features.ToDictionary(kv => kv.Key, kv => kv.Value),
                    subject = "riskgate-desktop",
                    resource = "/desktop",
                },
                cancellationToken).ConfigureAwait(false);

            response.EnsureSuccessStatusCode();
            var body = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken).ConfigureAwait(false);

            EngineReachable = true;
            return Parse(body);
        }
        catch (OperationCanceledException)
        {
            // A superseded request, not an outage. Letting this fall into the handler
            // below would mark a healthy engine unreachable and drop the UI into its
            // local-fallback warning every time the user dragged a slider.
            throw;
        }
        catch (Exception)
        {
            EngineReachable = false;

            var local = _localFallback.Score(features);
            return new DesktopScore(
                local.Decision,
                local.CompositeScore,
                local.LinearScore,
                local.FloorValue,
                local.FiredFloors.Select(f => f.Name).ToList(),
                local.Contributions,
                local.CoreOnlyDecision,
                ScoreOrigin.LocalFallback);
        }
    }

    private static DesktopScore Parse(JsonElement body)
    {
        var contributions = body.GetProperty("weighted_contributions")
            .EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.GetDouble(), StringComparer.Ordinal);

        var floors = body.GetProperty("fired_floors")
            .EnumerateArray()
            .Select(e => e.GetString() ?? string.Empty)
            .ToList();

        return new DesktopScore(
            ParseDecision(body.GetProperty("decision").GetString()),
            body.GetProperty("score").GetDouble(),
            body.GetProperty("linear_score").GetDouble(),
            body.GetProperty("floor_value").GetDouble(),
            floors,
            contributions,
            ParseDecision(body.GetProperty("core_only_decision").GetString()),
            ScoreOrigin.Engine);
    }

    private static Decision ParseDecision(string? raw) => raw switch
    {
        "allow" => Decision.Allow,
        "step-up" => Decision.StepUp,
        "deny" => Decision.Deny,
        _ => throw new InvalidOperationException($"The engine returned an unknown decision: {raw}"),
    };

    public void Dispose()
    {
        _http.Dispose();
        _tokens.Dispose();
    }
}
