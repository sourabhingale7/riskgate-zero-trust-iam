using System.Globalization;
using RiskGate.Core.Configuration;
using RiskGate.Core.Scoring;

namespace RiskGate.Core.Audit;

/// <summary>The outcome of recomputing an audit chain.</summary>
public sealed record ChainVerification(
    bool Intact,
    long RecordsChecked,
    string HeadHash,
    long? FirstBrokenSequence,
    string? Reason)
{
    public override string ToString() => Intact
        ? FormattableString.Invariant($"intact: {RecordsChecked} records, head {HeadHash[..Math.Min(16, HeadHash.Length)]}...")
        : FormattableString.Invariant($"BROKEN at seq {FirstBrokenSequence}: {Reason}");
}

/// <summary>
/// A tamper-evident, append-only CAEP audit log (Thesis S5.7).
/// <para>
/// The log is <b>tamper-evident, not merely append-only</b>: each record carries
/// the SHA-256 hash of its predecessor together with its own, so the file forms a
/// hash chain that cannot be edited, reordered or truncated in the middle without
/// detection. Truncation at the <i>end</i> is the one modification a plain chain
/// cannot detect by itself, which is why the head hash is exposed: a verifier that
/// remembers the previous head detects a rollback too.
/// </para>
/// <para>
/// This class is thread-safe. Concurrent scoring threads may append without
/// interleaving records or racing on the head hash, which is what makes the
/// sequence numbers meaningful under load.
/// </para>
/// </summary>
public sealed class AuditChain
{
    /// <summary>The hash the first record links to. Fixed, so a chain's start is verifiable.</summary>
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly object _gate = new();
    private readonly List<CaepEvent> _records = new();
    private readonly string? _path;
    private string _head = GenesisHash;
    private long _sequence;

    /// <summary>An in-memory chain. Used by the tests and by the desktop client's preview.</summary>
    public AuditChain()
    {
    }

    /// <summary>A chain persisted as JSON Lines at <paramref name="path"/>.</summary>
    public AuditChain(string path)
    {
        _path = path;
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (File.Exists(path))
        {
            foreach (var line in File.ReadAllLines(path))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var record = CaepEvent.FromJson(line);
                _records.Add(record);
                _head = record.Hash;
                _sequence = Math.Max(_sequence, record.Sequence);
            }
        }
    }

    /// <summary>The hash of the most recent record, or the genesis hash when empty.</summary>
    public string HeadHash
    {
        get
        {
            lock (_gate)
            {
                return _head;
            }
        }
    }

    public long Count
    {
        get
        {
            lock (_gate)
            {
                return _records.Count;
            }
        }
    }

    /// <summary>Appends one decision to the chain and returns the sealed record.</summary>
    public CaepEvent Append(string subject, string resource, ScoreResult result, DateTimeOffset? timestamp = null)
    {
        lock (_gate)
        {
            var record = CaepEvent.FromScore(subject, resource, ++_sequence, _head, result, timestamp);
            _records.Add(record);
            _head = record.Hash;

            if (_path is not null)
            {
                File.AppendAllText(_path, record.ToJson() + Environment.NewLine);
            }

            return record;
        }
    }

    /// <summary>The most recent <paramref name="count"/> records, newest last.</summary>
    public IReadOnlyList<CaepEvent> Recent(int count = 50)
    {
        lock (_gate)
        {
            return _records.Skip(Math.Max(0, _records.Count - count)).ToList();
        }
    }

    /// <summary>
    /// Recomputes the chain from the beginning and reports whether it is intact.
    /// This is what <c>GET /audit/verify</c> exposes: it does not trust the stored
    /// hashes, it recomputes them.
    /// </summary>
    public ChainVerification Verify()
    {
        lock (_gate)
        {
            return VerifyRecords(_records);
        }
    }

    /// <summary>Verifies a chain read from disk without loading it into a live instance.</summary>
    public static ChainVerification VerifyFile(string path)
    {
        if (!File.Exists(path))
        {
            return new ChainVerification(false, 0, GenesisHash, null, $"Audit log not found: {path}");
        }

        var records = new List<CaepEvent>();
        var lineNumber = 0;

        foreach (var line in File.ReadAllLines(path))
        {
            lineNumber++;
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            try
            {
                records.Add(CaepEvent.FromJson(line));
            }
            catch (Exception ex)
            {
                return new ChainVerification(
                    false, records.Count, GenesisHash, null, $"Line {lineNumber} is not a valid record: {ex.Message}");
            }
        }

        return VerifyRecords(records);
    }

    private static ChainVerification VerifyRecords(IReadOnlyList<CaepEvent> records)
    {
        var expectedPrevious = GenesisHash;
        long expectedSequence = 0;

        foreach (var record in records)
        {
            expectedSequence++;

            if (record.Sequence != expectedSequence)
            {
                return new ChainVerification(
                    false, expectedSequence - 1, expectedPrevious, record.Sequence,
                    $"Sequence number is {record.Sequence} where {expectedSequence} was expected: a record has been removed or reordered.");
            }

            if (!string.Equals(record.PreviousHash, expectedPrevious, StringComparison.Ordinal))
            {
                return new ChainVerification(
                    false, expectedSequence - 1, expectedPrevious, record.Sequence,
                    "The prev_hash link does not match the preceding record: the chain has been cut or reordered.");
            }

            if (!record.HashIsIntact())
            {
                return new ChainVerification(
                    false, expectedSequence - 1, expectedPrevious, record.Sequence,
                    "The record's own hash does not match its contents: the record has been edited.");
            }

            expectedPrevious = record.Hash;
        }

        return new ChainVerification(true, records.Count, expectedPrevious, null, null);
    }

    /// <summary>Resolves the configured audit log path relative to a base directory.</summary>
    public static string ResolvePath(RiskConfig config, string baseDirectory)
        => Path.GetFullPath(Path.Combine(baseDirectory, config.Audit.LogPath));
}
