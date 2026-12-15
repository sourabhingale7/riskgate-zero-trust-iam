using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Scoring;

namespace RiskGate.Core.Audit;

/// <summary>
/// One decision, recorded as a Continuous Access Evaluation Profile event
/// (OpenID Foundation, 2024) -- Thesis S5.7, Derivation Appendix B step 8.
/// <para>
/// The envelope carries the subject, resource, decision, score, the per-feature
/// contribution dictionary, the name of any floor that fired, a monotonically
/// increasing sequence number and a timestamp. The contributions are what make
/// the record answer "why", which is the operational form of Axiom A4 and of the
/// transparency expectations that ISO/IEC 27001, NIST SP 800-53 and GDPR
/// Article 22 attach to automated access decisions.
/// </para>
/// </summary>
public sealed record CaepEvent
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
        // Deterministic property order is guaranteed by the declaration order of the
        // record, which matters because the hash chain is computed over the JSON.
    };

    /// <summary>CAEP event type URI.</summary>
    [JsonPropertyName("event_type")]
    public string EventType { get; init; } = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

    [JsonPropertyName("seq")]
    public required long Sequence { get; init; }

    [JsonPropertyName("timestamp")]
    public required string Timestamp { get; init; }

    [JsonPropertyName("subject")]
    public required string Subject { get; init; }

    [JsonPropertyName("resource")]
    public required string Resource { get; init; }

    [JsonPropertyName("decision")]
    public required string DecisionLabel { get; init; }

    [JsonPropertyName("score")]
    public required double Score { get; init; }

    [JsonPropertyName("linear_score")]
    public required double LinearScore { get; init; }

    [JsonPropertyName("floor_value")]
    public required double FloorValue { get; init; }

    /// <summary>c_i = w_i f_i -- the audit envelope's answer to "why".</summary>
    [JsonPropertyName("weighted_contributions")]
    public required IReadOnlyDictionary<string, double> WeightedContributions { get; init; }

    /// <summary>The normalised feature vector after the S8 replay fold.</summary>
    [JsonPropertyName("features")]
    public required IReadOnlyDictionary<string, double> Features { get; init; }

    /// <summary>Names of every floor rule that fired, or an empty list on nominal traffic.</summary>
    [JsonPropertyName("fired_floors")]
    public required IReadOnlyList<string> FiredFloors { get; init; }

    /// <summary>SHA-256 of the previous record -- the link that makes the log a chain.</summary>
    [JsonPropertyName("prev_hash")]
    public required string PreviousHash { get; init; }

    /// <summary>SHA-256 over this record's canonical payload, including <see cref="PreviousHash"/>.</summary>
    [JsonPropertyName("hash")]
    public string Hash { get; init; } = string.Empty;

    /// <summary>Builds an unhashed event from a scoring result, then seals it.</summary>
    public static CaepEvent FromScore(
        string subject,
        string resource,
        long sequence,
        string previousHash,
        ScoreResult result,
        DateTimeOffset? timestamp = null)
    {
        var unsealed = new CaepEvent
        {
            Sequence = sequence,
            Timestamp = (timestamp ?? DateTimeOffset.UtcNow).ToUniversalTime()
                .ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture),
            Subject = subject,
            Resource = resource,
            DecisionLabel = Label(result.Decision),
            Score = result.CompositeScore,
            LinearScore = result.LinearScore,
            FloorValue = result.FloorValue,
            WeightedContributions = result.Contributions,
            Features = result.Features.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal),
            FiredFloors = result.FiredFloors.Select(f => f.Name).ToList(),
            PreviousHash = previousHash,
        };

        return unsealed with { Hash = unsealed.ComputeHash() };
    }

    public static string Label(Decision d) => d switch
    {
        Decision.Allow => "allow",
        Decision.StepUp => "step-up",
        Decision.Deny => "deny",
        _ => d.ToString().ToLowerInvariant(),
    };

    /// <summary>
    /// The canonical numeric encoding: fixed-point, seventeen decimal places,
    /// invariant culture.
    /// <para>
    /// This is specified rather than inherited. Left to each language's default,
    /// .NET's round-trip format renders 0.0 as <c>"0"</c> while Python's
    /// <c>repr</c> renders it as <c>"0.0"</c>, and their exponent notation differs
    /// in both case and digit count. Either divergence makes a record written by
    /// one engine unverifiable by the other, which would defeat the point of a
    /// portable audit envelope. Seventeen decimal places is exact for every value
    /// this envelope carries: scores, contributions and normalised features all
    /// live in [0, 1].
    /// </para>
    /// </summary>
    internal static string CanonicalNumber(double value)
        => value.ToString("F17", CultureInfo.InvariantCulture);

    /// <summary>
    /// The canonical payload the hash is taken over: every field except the hash
    /// itself, serialised deterministically, with the fields separated by an ASCII
    /// unit separator so no two distinct records can canonicalise identically.
    /// </summary>
    public string CanonicalPayload()
    {
        var sb = new StringBuilder();
        sb.Append(Sequence.ToString(CultureInfo.InvariantCulture)).Append('');
        sb.Append(Timestamp).Append('');
        sb.Append(Subject).Append('');
        sb.Append(Resource).Append('');
        sb.Append(DecisionLabel).Append('');
        sb.Append(CanonicalNumber(Score)).Append('');
        sb.Append(CanonicalNumber(LinearScore)).Append('');
        sb.Append(CanonicalNumber(FloorValue)).Append('');

        foreach (var kv in WeightedContributions.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            sb.Append(kv.Key).Append('=').Append(CanonicalNumber(kv.Value)).Append(',');
        }

        sb.Append('');

        foreach (var kv in Features.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            sb.Append(kv.Key).Append('=').Append(CanonicalNumber(kv.Value)).Append(',');
        }

        sb.Append('');
        sb.Append(string.Join(",", FiredFloors)).Append('');
        sb.Append(PreviousHash);

        return sb.ToString();
    }

    /// <summary>SHA-256 of the canonical payload, lower-case hex.</summary>
    public string ComputeHash()
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(CanonicalPayload()));
        return Convert.ToHexString(bytes).ToLowerInvariant();
    }

    /// <summary>True when the stored hash matches a freshly computed one.</summary>
    public bool HashIsIntact() => string.Equals(Hash, ComputeHash(), StringComparison.Ordinal);

    /// <summary>One JSON Lines record.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, SerializerOptions);

    public static CaepEvent FromJson(string json)
        => JsonSerializer.Deserialize<CaepEvent>(json, SerializerOptions)
           ?? throw new FormatException("Audit record is not a valid CAEP event.");
}
