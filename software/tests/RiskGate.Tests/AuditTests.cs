using RiskGate.Core.Audit;
using RiskGate.Core.Configuration;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using Xunit;

namespace RiskGate.Tests;

/// The CAEP audit envelope and its hash chain.
/// The log is tamper-evident, not merely append-only. Each record carries the SHA-256
/// hash of its predecessor together with its own, so the file forms a chain that
/// cannot be edited, reordered or truncated in the middle without detection. These
/// tests attack the chain in each of those three ways and require it to notice.
public sealed class AuditTests : IDisposable
{
    private readonly RiskConfig _config = TestConfig.Config;
    private readonly List<string> _tempFiles = new();

    // =================================================================
    // The envelope
    // =================================================================

    [Fact]
    public void TheEnvelopeCarriesTheDecisionScoreAndContributions()
    {
        var record = Record(AccessRequest.Baseline());

        Assert.Equal("allow", record.DecisionLabel);
        Assert.Equal(10, record.WeightedContributions.Count);
        Assert.Equal(11, record.Features.Count);
        Assert.True(record.Score >= 0.0 && record.Score <= 1.0);
    }

    /// The contributions are the envelope's answer to "why" -- additive attribution
    /// made operational, and the property that satisfies the transparency expectations
    /// that ISO/IEC 27001, NIST SP 800-53 and GDPR Article 22 attach to automated
    /// access decisions.
    [Fact]
    public void TheContributionsInTheEnvelopeReconstructTheLinearScore()
    {
        var record = Record(AccessRequest.Baseline());
        Assert.Equal(record.LinearScore, record.WeightedContributions.Values.Sum(), precision: 12);
    }

    [Fact]
    public void TheEnvelopeNamesEveryFloorThatFired()
    {
        var baseline = AccessRequest.Baseline();
        var record = Record(baseline with
        {
            Certificate = baseline.Certificate with { HoursUntilExpiry = 0 },
        });

        Assert.Equal("deny", record.DecisionLabel);
        Assert.Contains("expiry_deny_floor", record.FiredFloors);
        Assert.Contains("expiry_stepup_floor", record.FiredFloors);
    }

    [Fact]
    public void ANominalDecisionNamesNoFloors()
    {
        Assert.Empty(Record(AccessRequest.Baseline()).FiredFloors);
    }

    [Fact]
    public void TheEnvelopeRoundTripsThroughJson()
    {
        var original = Record(AccessRequest.Baseline());
        var restored = CaepEvent.FromJson(original.ToJson());

        Assert.Equal(original.Hash, restored.Hash);
        Assert.Equal(original.Sequence, restored.Sequence);
        Assert.Equal(original.DecisionLabel, restored.DecisionLabel);
        Assert.True(restored.HashIsIntact());
    }

    [Fact]
    public void TheEnvelopeIsOneLineOfJson()
    {
        var json = Record(AccessRequest.Baseline()).ToJson();

        Assert.DoesNotContain('\n', json);
        Assert.DoesNotContain('\r', json);
    }

    [Fact]
    public void TheHashIsStableAcrossRecomputation()
    {
        var record = Record(AccessRequest.Baseline());

        Assert.Equal(record.Hash, record.ComputeHash());
        Assert.True(record.HashIsIntact());
    }

    [Fact]
    public void TwoDifferentDecisionsHashDifferently()
    {
        var baseline = AccessRequest.Baseline();
        var allow = Record(baseline);
        var deny = Record(baseline with
        {
            Certificate = baseline.Certificate with { Revocation = RevocationState.Revoked },
        });

        Assert.NotEqual(allow.Hash, deny.Hash);
    }

    // =================================================================
    // The chain
    // =================================================================

    [Fact]
    public void AFreshChainStartsAtTheGenesisHash()
    {
        var chain = new AuditChain();

        Assert.Equal(AuditChain.GenesisHash, chain.HeadHash);
        Assert.Equal(0, chain.Count);
        Assert.True(chain.Verify().Intact);
    }

    [Fact]
    public void EachRecordLinksToItsPredecessor()
    {
        var chain = new AuditChain();
        var scorer = TestConfig.Scorer();

        var first = chain.Append("alice", "/a", scorer.Score(AccessRequest.Baseline()));
        var second = chain.Append("bob", "/b", scorer.Score(AccessRequest.Baseline()));

        Assert.Equal(AuditChain.GenesisHash, first.PreviousHash);
        Assert.Equal(first.Hash, second.PreviousHash);
        Assert.Equal(second.Hash, chain.HeadHash);
    }

    [Fact]
    public void SequenceNumbersIncreaseMonotonically()
    {
        var chain = new AuditChain();
        var scorer = TestConfig.Scorer();

        for (var i = 1; i <= 25; i++)
        {
            Assert.Equal(i, chain.Append("subject", "/r", scorer.Score(AccessRequest.Baseline())).Sequence);
        }
    }

    [Fact]
    public void AnIntactChainVerifies()
    {
        var chain = BuildChain(20);
        var verification = chain.Verify();

        Assert.True(verification.Intact);
        Assert.Equal(20, verification.RecordsChecked);
        Assert.Null(verification.FirstBrokenSequence);
    }

    /// Editing a record in place must be detected: its own hash no longer matches.
    [Fact]
    public void AnEditedRecordIsDetected()
    {
        var path = WriteChainToFile(10);
        var lines = File.ReadAllLines(path);

        var tampered = CaepEvent.FromJson(lines[4]) with { Score = 0.99 };
        lines[4] = tampered.ToJson();
        File.WriteAllLines(path, lines);

        var verification = AuditChain.VerifyFile(path);

        Assert.False(verification.Intact);
        Assert.Equal(5, verification.FirstBrokenSequence);
        Assert.Contains("edited", verification.Reason!, StringComparison.OrdinalIgnoreCase);
    }

    /// Removing a record from the middle breaks both the sequence and the link.
    [Fact]
    public void ATruncationInTheMiddleIsDetected()
    {
        var path = WriteChainToFile(10);
        var lines = File.ReadAllLines(path).ToList();

        lines.RemoveAt(4);
        File.WriteAllLines(path, lines);

        var verification = AuditChain.VerifyFile(path);

        Assert.False(verification.Intact);
        Assert.NotNull(verification.Reason);
    }

    /// Reordering records breaks the prev_hash link even though every record is individually intact.
    [Fact]
    public void AReorderingIsDetected()
    {
        var path = WriteChainToFile(10);
        var lines = File.ReadAllLines(path).ToList();

        (lines[3], lines[6]) = (lines[6], lines[3]);
        File.WriteAllLines(path, lines);

        var verification = AuditChain.VerifyFile(path);

        Assert.False(verification.Intact);
        Assert.NotNull(verification.Reason);
    }

    /// Truncation at the END is the one modification a plain chain cannot detect from
    /// the file alone -- which is exactly why the head hash is exposed. A verifier that
    /// remembers the previous head detects the rollback; one that does not, cannot.
    /// This test pins that limitation down rather than leaving it implicit.
    [Fact]
    public void TruncationAtTheEndIsOnlyDetectableAgainstARememberedHead()
    {
        var path = WriteChainToFile(10);
        var headBefore = AuditChain.VerifyFile(path).HeadHash;

        var lines = File.ReadAllLines(path).ToList();
        lines.RemoveRange(7, 3);
        File.WriteAllLines(path, lines);

        var verification = AuditChain.VerifyFile(path);

        // The remaining prefix is internally consistent...
        Assert.True(verification.Intact);
        Assert.Equal(7, verification.RecordsChecked);

        // ...but the head has moved, which is the detectable signal.
        Assert.NotEqual(headBefore, verification.HeadHash);
    }

    [Fact]
    public void AChainPersistsAcrossReopening()
    {
        var path = NewTempPath();

        var first = new AuditChain(path);
        var scorer = TestConfig.Scorer();
        for (var i = 0; i < 5; i++)
        {
            first.Append("subject", "/r", scorer.Score(AccessRequest.Baseline()));
        }

        var head = first.HeadHash;

        var reopened = new AuditChain(path);

        Assert.Equal(5, reopened.Count);
        Assert.Equal(head, reopened.HeadHash);
        Assert.True(reopened.Verify().Intact);

        // Appending after reopening must continue the chain, not restart it.
        var next = reopened.Append("subject", "/r", scorer.Score(AccessRequest.Baseline()));
        Assert.Equal(6, next.Sequence);
        Assert.Equal(head, next.PreviousHash);
        Assert.True(reopened.Verify().Intact);
    }

    [Fact]
    public void VerifyingAMissingFileReportsItRatherThanThrowing()
    {
        var verification = AuditChain.VerifyFile(Path.Combine(Path.GetTempPath(), "riskgate-does-not-exist.jsonl"));

        Assert.False(verification.Intact);
        Assert.Contains("not found", verification.Reason!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RecentReturnsTheMostRecentRecordsNewestLast()
    {
        var chain = BuildChain(30);
        var recent = chain.Recent(5);

        Assert.Equal(5, recent.Count);
        Assert.Equal(26, recent[0].Sequence);
        Assert.Equal(30, recent[^1].Sequence);
    }

    /// Concurrent scoring threads must not interleave records or race on the head hash,
    /// or the sequence numbers stop meaning anything under load.
    [Fact]
    public void TheChainIsSafeUnderConcurrentAppends()
    {
        var chain = new AuditChain();
        var scorer = TestConfig.Scorer();
        var result = scorer.Score(AccessRequest.Baseline());

        Parallel.For(0, 200, _ => chain.Append("subject", "/r", result));

        var verification = chain.Verify();

        Assert.True(verification.Intact, verification.Reason ?? "chain broken under concurrency");
        Assert.Equal(200, chain.Count);
    }

    [Fact]
    public void TheConfiguredAuditFormatIsCaepJsonLinesOverASha256Chain()
    {
        Assert.Equal("caep-jsonl", _config.Audit.Format);
        Assert.Equal("SHA-256", _config.Audit.HashAlgorithm);
        Assert.True(_config.Audit.Chain);
        Assert.True(_config.Audit.EmitContributions);
        Assert.True(_config.Audit.EmitFiredFloors);
    }

    // =================================================================
    // Helpers
    // =================================================================

    private static CaepEvent Record(AccessRequest request)
        => CaepEvent.FromScore(
            subject: request.Context.SubjectId ?? "subject",
            resource: request.Resource,
            sequence: 1,
            previousHash: AuditChain.GenesisHash,
            result: TestConfig.Scorer().Score(request),
            timestamp: DateTimeOffset.UnixEpoch);

    private static AuditChain BuildChain(int records)
    {
        var chain = new AuditChain();
        var scorer = TestConfig.Scorer();

        for (var i = 0; i < records; i++)
        {
            chain.Append($"subject-{i}", "/protected", scorer.Score(AccessRequest.Baseline()));
        }

        return chain;
    }

    private string WriteChainToFile(int records)
    {
        var path = NewTempPath();
        var chain = new AuditChain(path);
        var scorer = TestConfig.Scorer();

        for (var i = 0; i < records; i++)
        {
            chain.Append($"subject-{i}", "/protected", scorer.Score(AccessRequest.Baseline()));
        }

        return path;
    }

    private string NewTempPath()
    {
        var path = Path.Combine(Path.GetTempPath(), $"riskgate-audit-{Guid.NewGuid():N}.jsonl");
        _tempFiles.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (var path in _tempFiles.Where(File.Exists))
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
                // A leftover temp file is not a test failure.
            }
        }
    }
}
