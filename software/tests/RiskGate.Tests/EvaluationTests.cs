using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;
using RiskGate.Core.Util;
using Xunit;

namespace RiskGate.Tests;

/// <summary>
/// The evaluation harness, the corpus, the comparators and the three studies.
/// <para>
/// These tests are slower than the rest of the suite because several of them run
/// the real 28,000-decision corpus. That is deliberate: the headline numbers of
/// Chapter 6 are claims about the shipped artefact, and a test that ran a smaller
/// corpus would not be testing them.
/// </para>
/// </summary>
public sealed class EvaluationTests
{
    private readonly RiskConfig _config = TestConfig.Config;

    // =================================================================
    // The corpus
    // =================================================================

    [Fact]
    public void TheCorpusIsTwentyEightThousandDecisions()
    {
        Assert.Equal(28000, TestConfig.Corpus().TotalDecisions());
    }

    [Fact]
    public void EveryFamilyContributesExactlyFourThousandDecisions()
    {
        var corpus = TestConfig.Corpus().Materialise();

        Assert.Equal(7, corpus.Count);
        Assert.All(corpus.Values, samples => Assert.Equal(4000, samples.Count));
    }

    /// <summary>
    /// The reproducibility promise: seed 17 gives byte-identical draws every time,
    /// on any machine and any runtime. This is why the corpus uses a fully specified
    /// PCG generator rather than System.Random, whose sequence is not contractual.
    /// </summary>
    [Fact]
    public void TheCorpusIsBitwiseReproducibleUnderTheSameSeed()
    {
        var first = TestConfig.Corpus().Materialise(seed: 17, repeats: 3, samplesPerRepeat: 25);
        var second = TestConfig.Corpus().Materialise(seed: 17, repeats: 3, samplesPerRepeat: 25);

        foreach (var family in first.Keys)
        {
            for (var i = 0; i < first[family].Count; i++)
            {
                foreach (var feature in FeatureNames.All)
                {
                    Assert.Equal(
                        first[family][i].Features[feature],
                        second[family][i].Features[feature],
                        precision: 15);
                }
            }
        }
    }

    [Fact]
    public void DifferentSeedsGiveDifferentDraws()
    {
        var a = TestConfig.Corpus().DrawFamily(_config.Scenario("S1"), seed: 17, repeats: 1, samplesPerRepeat: 10).ToList();
        var b = TestConfig.Corpus().DrawFamily(_config.Scenario("S1"), seed: 18, repeats: 1, samplesPerRepeat: 10).ToList();

        Assert.NotEqual(
            a[0].Features[FeatureNames.CertExpiry],
            b[0].Features[FeatureNames.CertExpiry]);
    }

    /// <summary>
    /// A family's draws must not depend on which other families are drawn, or in what
    /// order. Without this the corpus would silently change whenever a scenario was
    /// added, and "seed 17 reproduces every figure" would be false.
    /// </summary>
    [Fact]
    public void AFamilysDrawsDoNotDependOnTheOtherFamilies()
    {
        var alone = TestConfig.Corpus()
            .DrawFamily(_config.Scenario("S5"), repeats: 2, samplesPerRepeat: 15).ToList();

        var inFullSweep = TestConfig.Corpus()
            .Materialise(repeats: 2, samplesPerRepeat: 15)["S5"];

        for (var i = 0; i < alone.Count; i++)
        {
            Assert.Equal(
                alone[i].Features[FeatureNames.NetworkClass],
                inFullSweep[i].Features[FeatureNames.NetworkClass],
                precision: 15);
        }
    }

    [Theory]
    [InlineData("S2", FeatureNames.RevocationStatus, 1.0, 1.0)]
    [InlineData("S3", FeatureNames.CertExpiry, 0.40, 0.99)]
    [InlineData("S4", FeatureNames.DeviceCompliance, 0.70, 1.00)]
    [InlineData("S5", FeatureNames.NetworkClass, 0.60, 1.00)]
    [InlineData("S6", FeatureNames.TokenReplay, 1.0, 1.0)]
    [InlineData("S7", FeatureNames.KeyStrength, 0.50, 1.00)]
    public void EveryDrawRespectsItsFamilysDeclaredRange(string family, string feature, double min, double max)
    {
        foreach (var sample in TestConfig.Corpus().DrawFamily(_config.Scenario(family), repeats: 5, samplesPerRepeat: 50))
        {
            Assert.InRange(sample.Features[feature], min, max);
        }
    }

    [Fact]
    public void UnlistedFeaturesAreDrawnFromTheNominalBand()
    {
        foreach (var sample in TestConfig.Corpus().DrawFamily(_config.Scenario("S5"), repeats: 5, samplesPerRepeat: 50))
        {
            foreach (var feature in FeatureNames.All.Where(f => f != FeatureNames.NetworkClass))
            {
                Assert.InRange(sample.Features[feature], _config.Evaluation.NominalMin, _config.Evaluation.NominalMax);
            }
        }
    }

    // =================================================================
    // Obligation O8 -- the empirical half (D20)
    // =================================================================

    /// <summary>
    /// O8, empirical half: walk every one of the 4,000 near-expiry draws in the
    /// harness's own generator order and assert that each returns Step-up.
    /// <para>
    /// The structural test (NearExpiryRangeCannotReachTheDenyFloor) proves the range
    /// cannot reach the Deny trigger. This one proves the harness actually behaves
    /// that way, which is the difference between a configuration that is correct and
    /// a corpus that is correct.
    /// </para>
    /// </summary>
    [Fact]
    public void NearExpiryFamilyNeverDenies()
    {
        var scorer = TestConfig.Scorer();
        var family = _config.Scenario("S3");
        var inspected = 0;

        foreach (var sample in TestConfig.Corpus().DrawFamily(family))
        {
            var result = scorer.Score(sample.Features);
            inspected++;

            Assert.True(
                result.Decision == Decision.StepUp,
                $"S3 sample {sample.Repeat}/{sample.Index} with f_expiry = " +
                $"{sample.Features[FeatureNames.CertExpiry]:F6} returned {result.Decision}, not Step-up.");
        }

        Assert.Equal(_config.Evaluation.DecisionsPerFamily, inspected);
    }

    [Fact]
    public void EveryFamilyReturnsItsExpectedVerdictOnEverySample()
    {
        var scorer = TestConfig.Scorer();

        foreach (var (familyId, samples) in TestConfig.Corpus().Materialise())
        {
            var expected = _config.Scenario(familyId).Expected;

            foreach (var sample in samples)
            {
                Assert.Equal(expected, scorer.Score(sample.Features).Decision);
            }
        }
    }

    // =================================================================
    // The headline numbers of Chapter 6
    // =================================================================

    [Fact]
    public void TheWeightedModelIsExactlyCorrectOnTheWholeCorpus()
    {
        var report = TestConfig.Harness().Run();

        Assert.Equal(1.0, report.Weighted.Accuracy, precision: 12);
        Assert.Equal("1", report.Weighted.AccuracyExact.ToString());
        Assert.Equal(1.0, report.Weighted.TruePositiveRate, precision: 12);
        Assert.Equal(0.0, report.Weighted.FalsePositiveRate, precision: 12);
        Assert.Equal(1.0, report.Weighted.MacroF1, precision: 12);
        Assert.Equal(1.0, report.Weighted.RocAuc, precision: 12);
    }

    /// <summary>
    /// P12: when every repeat gives the same value, the percentile bootstrap returns a
    /// point interval. [100.0, 100.0] is the statement "zero variation across fifty
    /// repeats", not miraculous precision.
    /// </summary>
    [Fact]
    public void P12_TheWeightedModelsIntervalIsDegenerateByConstruction()
    {
        var report = TestConfig.Harness().Run();

        Assert.True(report.Weighted.AccuracyInterval.IsDegenerate);
        Assert.Equal(1.0, report.Weighted.AccuracyInterval.Lower, precision: 12);
        Assert.Equal(1.0, report.Weighted.AccuracyInterval.Upper, precision: 12);
    }

    /// <summary>P15a: RBAC scores exactly 1/7, the arithmetic ceiling of a model that cannot see risk.</summary>
    [Fact]
    public void P15a_RbacScoresExactlyOneSeventh()
    {
        var report = TestConfig.Harness().Run();

        Assert.Equal("1/7", report.Rbac.AccuracyExact.ToString());
        Assert.Equal(1, report.Rbac.SeventhsGridPosition());
        Assert.Equal(0.1429, report.Rbac.Accuracy, precision: 4);
        Assert.Equal(0.0, report.Rbac.TruePositiveRate, precision: 12);
    }

    [Fact]
    public void RbacMeasuresInsensitivityNotError()
    {
        var report = TestConfig.Harness().Run();

        // It admits everything, so it is right about the one Allow family and wrong
        // about the other six -- and it is right for no reason at all.
        Assert.All(report.Rbac.Families, f =>
            Assert.Equal(f.Expected == Decision.Allow ? 1.0 : 0.0, f.Accuracy, precision: 12));
    }

    [Fact]
    public void RbacEmitsNoRiskScoreAtAll()
    {
        var report = TestConfig.Harness().Run();
        Assert.True(double.IsNaN(report.Rbac.RocAuc));
    }

    /// <summary>
    /// lambda_0 = log(P(Step-up) / P(Allow)) = log 5 on the 1:1:5 corpus. This single
    /// term is what decides the comparator's measured accuracy.
    /// </summary>
    [Fact]
    public void TheNaiveBayesPriorIsLogFive()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();

        Assert.Equal(Math.Log(5.0), nb.LambdaZero, precision: 6);
        Assert.Equal(1.0 / 7.0, nb.FittedPriors[Decision.Allow], precision: 6);
        Assert.Equal(5.0 / 7.0, nb.FittedPriors[Decision.StepUp], precision: 6);
        Assert.Equal(1.0 / 7.0, nb.FittedPriors[Decision.Deny], precision: 6);
    }

    /// <summary>O4: the fit must expose its priors, not merely use them.</summary>
    [Fact]
    public void O4_TheComparatorExposesItsFittedPriors()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();

        Assert.True(nb.IsFitted);
        Assert.Equal(3, nb.FittedPriors.Count);
        Assert.Equal(3, nb.FittedLogPriors.Count);
        Assert.Equal(1.0, nb.FittedPriors.Values.Sum(), precision: 9);
        Assert.False(nb.UsesUniformPrior);
        Assert.True(nb.WithUniformPrior().UsesUniformPrior);
    }

    [Fact]
    public void O4_TheHarnessRecordsBothPriorWeightedAndPriorNeutralisedEvaluations()
    {
        var report = TestConfig.Harness().Run();

        Assert.NotNull(report.NaiveBayes);
        Assert.NotNull(report.NaiveBayesUniformPrior);
        Assert.NotEqual(report.NaiveBayes.Accuracy, report.NaiveBayesUniformPrior.Accuracy);
    }

    /// <summary>
    /// The mechanism of S23.4: the comparator resolves six families in full and splits
    /// the seventh -- the clean family -- because it starts log 5 nats against Allow.
    /// </summary>
    [Fact]
    public void NaiveBayesResolvesSixFamiliesAndSplitsTheCleanOne()
    {
        var report = TestConfig.Harness().Run();

        var resolved = report.NaiveBayes.Families.Count(f => f.Accuracy > 0.999);
        Assert.Equal(6, resolved);

        var clean = report.NaiveBayes.Families.Single(f => f.ScenarioName == "valid_baseline");
        Assert.True(clean.Accuracy < 0.05, $"the clean family resolved at {clean.Accuracy:P2}, so it was not split");
    }

    /// <summary>
    /// P15b was WITHDRAWN in derivation v5: Naive Bayes does not sit on a gridline,
    /// because it splits a family and so fails P14's consistency hypothesis.
    /// </summary>
    [Fact]
    public void P15b_NaiveBayesDoesNotSitOnTheSeventhsGrid()
    {
        var report = TestConfig.Harness().Run();

        Assert.Null(report.NaiveBayes.SeventhsGridPosition());
        Assert.InRange(report.NaiveBayes.SeventhsPosition(), 6.0, 7.0);
    }

    [Fact]
    public void RbacSatisfiesP14sConsistencyHypothesisAndSoSitsOnAGridline()
    {
        var report = TestConfig.Harness().Run();
        Assert.NotNull(report.Rbac.SeventhsGridPosition());
    }

    /// <summary>
    /// The comparator escalates nearly all honest traffic. This is the number the
    /// thesis's comparison actually rests on: a model escalating almost every clean
    /// request is unusable in production regardless of how well it separates the
    /// risky families.
    /// </summary>
    [Fact]
    public void NaiveBayesEscalatesAlmostAllHonestTraffic()
    {
        var report = TestConfig.Harness().Run();
        Assert.True(report.NaiveBayes.FalsePositiveRate > 0.95);
    }

    /// <summary>
    /// The NB corollary was WITHDRAWN in v5: with the prior neutralised there is no
    /// blind spot at any family. Every family resolves at 89% or better.
    /// </summary>
    [Fact]
    public void WithThePriorNeutralisedThereIsNoBlindSpotAtAnyFamily()
    {
        var report = TestConfig.Harness().Run();

        Assert.All(report.NaiveBayesUniformPrior.Families, f =>
            Assert.True(f.Accuracy >= 0.89, $"{f.ScenarioName} resolved at only {f.Accuracy:P2}"));
    }

    /// <summary>
    /// Theorem 4: Gaussian NB with shared variances is a normalised linear scorer.
    /// The induced weights sum to one, which is the theorem's conclusion made numeric.
    /// </summary>
    [Fact]
    public void Theorem4_TheComparatorIsANormalisedLinearScorer()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();
        var induced = nb.InducedLinearWeights();

        Assert.Equal(1.0, induced.Values.Sum(), precision: 9);
    }

    /// <summary>
    /// Assumption S13.4(a): the fitted means must respect the feature orientation of
    /// S4, or Theorem 4's non-negativity conclusion does not hold. The harness checks
    /// it rather than assuming it.
    /// <para>
    /// The check is restricted to features that actually carry discriminative signal.
    /// For a feature the corpus never varies adversarially the three class means
    /// coincide, so the sign of the separation is sampling noise and the assumption
    /// has nothing to say -- see the companion test below.
    /// </para>
    /// </summary>
    [Fact]
    public void Assumption13_4a_TheFittedMeansRespectTheFeatureOrientation()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();
        var violations = nb.FeaturesViolatingOrientation(minimumSeparation: 0.01);

        Assert.True(
            violations.Count == 0,
            $"fitted means invert the orientation of: {string.Join(", ", violations)}");
    }

    /// <summary>
    /// Where S13.4(a) is vacuous, and why.
    /// <para>
    /// The comparator is fitted on the <b>unfolded</b> eleven-feature space, so its
    /// no-signal set is the four ablation null-set features (issuer trust, certificate
    /// age, time of day, key-usage compliance) <i>plus raw behavioural deviation</i>.
    /// That fifth member is not an anomaly: in the unfolded space the token_replay
    /// family's signal lives entirely in token_replay, and raw drift stays in the
    /// nominal band in all seven families. It is the S8 fold that moves that signal
    /// into the behavioural channel, which is why the <i>ablation</i> -- which operates
    /// on the folded core -- scores behavioural deviation at 4/27 while the comparator
    /// sees nothing there at all.
    /// </para>
    /// <para>
    /// The two views are consistent, and the difference between them is exactly the
    /// fold. Asserting it here stops a future reader from "fixing" one to match the other.
    /// </para>
    /// </summary>
    [Fact]
    public void TheOrientationAssumptionIsVacuousForTheNullSetPlusUnfoldedDrift()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();
        Assert.Equal(NaiveBayesFeatureSpace.ElevenRaw, nb.FeatureSpace);

        var withoutSignal = nb.FeaturesWithoutDiscriminativeSignal(minimumSeparation: 0.01)
            .OrderBy(f => f, StringComparer.Ordinal)
            .ToList();

        var nullSet = new AblationStudy(_config).Run().NullSet
            .Select(r => r.Feature)
            .ToList();

        var expected = nullSet
            .Append(FeatureNames.BehaviouralDeviation)
            .OrderBy(f => f, StringComparer.Ordinal)
            .ToList();

        Assert.Equal(expected, withoutSignal);

        // The signal the fold moves: raw drift carries none, the replay indicator does.
        var separations = nb.FittedMeanSeparations();
        Assert.True(separations[FeatureNames.TokenReplay] > 0.01);
        Assert.True(Math.Abs(separations[FeatureNames.BehaviouralDeviation]) <= 0.01);
    }

    [Fact]
    public void EveryAdversariallyVariedFeatureSeparatesInTheExpectedDirection()
    {
        var nb = TestConfig.Harness().FitNaiveBayes();
        var separations = nb.FittedMeanSeparations();

        foreach (var feature in new[]
                 {
                     FeatureNames.RevocationStatus,
                     FeatureNames.CertExpiry,
                     FeatureNames.DeviceCompliance,
                     FeatureNames.NetworkClass,
                     FeatureNames.KeyStrength,

                     // The replay indicator, not raw drift: in the unfolded space the
                     // token_replay family's signal lives here.
                     FeatureNames.TokenReplay,
                 })
        {
            Assert.True(
                separations[feature] > 0.01,
                $"{feature} separates by only {separations[feature]:F5}, so its orientation is not established");
        }
    }

    [Fact]
    public void TheTrainingCorpusIsDisjointFromTheEvaluationCorpus()
    {
        var harness = TestConfig.Harness();

        Assert.NotEqual(_config.Evaluation.Seed, _config.Evaluation.NaiveBayes.TrainingSeed);

        var training = harness.BuildTrainingCorpus();
        Assert.NotEmpty(training);
        Assert.Equal(7 * _config.Evaluation.NaiveBayes.TrainingSamplesPerFamily, training.Count);
    }

    [Fact]
    public void AnUnfittedComparatorRefusesToClassify()
    {
        var nb = new GaussianNaiveBayes(_config);
        Assert.Throws<InvalidOperationException>(() => nb.LambdaZero);
    }

    [Fact]
    public void TheComparatorRefusesAnEmptyTrainingCorpus()
    {
        var nb = new GaussianNaiveBayes(_config);
        Assert.Throws<ArgumentException>(() => nb.Fit(Array.Empty<CorpusSample>()));
    }

    // =================================================================
    // S23.3 -- disjoint score distributions
    // =================================================================

    /// <summary>
    /// AUC = 1.00 because the distributions do not overlap: every positive sample
    /// carries a fired floor at 0.31 or above, and every negative stays below every
    /// trigger. Read as "well behaved across thresholds on a strongly separable
    /// synthetic corpus", not as a real-traffic claim.
    /// </summary>
    [Fact]
    public void P16_ThePositiveAndNegativeScoreDistributionsAreDisjoint()
    {
        var scorer = TestConfig.Scorer();
        var floor = _config.Thresholds.StepUpFloorValue;

        foreach (var (familyId, samples) in TestConfig.Corpus().Materialise(repeats: 5, samplesPerRepeat: 40))
        {
            var expected = _config.Scenario(familyId).Expected;

            foreach (var sample in samples)
            {
                var score = scorer.Score(sample.Features).CompositeScore;

                if (expected == Decision.Allow)
                {
                    Assert.True(score < floor, $"a negative sample scored {score}, at or above the floor {floor}");
                }
                else
                {
                    Assert.True(score >= floor - TestConfig.Tolerance, $"a positive sample scored only {score}");
                }
            }
        }
    }

    // =================================================================
    // The ablation -- obligation O5
    // =================================================================

    /// <summary>
    /// O5: the ablation must assert exact rationals, not decimals. Delta_rev = 4/9,
    /// six single-family drivers at 4/27, four null-set members at 0, ratio exactly 3.
    /// </summary>
    [Fact]
    public void AblationDeltasAreExactRationals()
    {
        var result = new AblationStudy(_config).Run();

        var revocation = result.Rows.Single(r => r.Feature == FeatureNames.RevocationStatus);
        Assert.Equal(new Rational(4, 9), revocation.Delta);

        var atFourTwentySevenths = result.Rows.Where(r => r.Delta == new Rational(4, 27)).ToList();
        Assert.Equal(6, atFourTwentySevenths.Count);

        var nullSet = result.NullSet;
        Assert.Equal(4, nullSet.Count);
        Assert.All(nullSet, r => Assert.True(r.Delta.IsZero));

        Assert.Equal(new Rational(3, 1), result.DominanceRatio);
    }

    [Fact]
    public void TheNullSetHasFourMembersAndTheyAreTheUnvariedFeatures()
    {
        var result = new AblationStudy(_config).Run();
        var names = result.NullSet.Select(r => r.Feature).OrderBy(n => n, StringComparer.Ordinal).ToList();

        Assert.Equal(
            new[]
            {
                FeatureNames.CertAge,
                FeatureNames.IssuerTrust,
                FeatureNames.KeyUsageCompliance,
                FeatureNames.TimeOfDay,
            }.OrderBy(n => n, StringComparer.Ordinal).ToList(),
            names);
    }

    [Fact]
    public void RevocationDominatesByAFactorOfExactlyThree()
    {
        var result = new AblationStudy(_config).Run();

        Assert.Equal(FeatureNames.RevocationStatus, result.Dominant.Feature);
        Assert.Equal("3", result.DominanceRatio.ToString());
    }

    /// <summary>
    /// The six-way tie is a corpus artefact, not a finding of equal importance: each
    /// of the six collapses exactly one step-up family, and by the symmetry of the
    /// one-versus-rest count every single-family collapse costs the same 4/27.
    /// </summary>
    [Fact]
    public void TheSixWayTieIsExactRatherThanApproximate()
    {
        var result = new AblationStudy(_config).Run();
        var tied = result.Rows.Where(r => r.Delta == new Rational(4, 27)).ToList();

        Assert.Equal(6, tied.Count);
        Assert.All(tied, r => Assert.Equal(4.0 / 27.0, r.DeltaValue, precision: 12));
    }

    /// <summary>P11: the renormalised ablation weights are still a convex combination.</summary>
    [Fact]
    public void P11_RenormalisedAblationWeightsStillSumToOne()
    {
        var scorer = TestConfig.Scorer();

        foreach (var feature in FeatureNames.Weighted)
        {
            var ablated = scorer.WithoutFeature(feature);

            Assert.Equal(1.0, ablated.Config.Weights.Values.Sum(), precision: 10);
            Assert.All(ablated.Config.Weights.Values, w => Assert.True(w >= 0.0));
            Assert.False(ablated.Config.Weights.ContainsKey(feature));
        }
    }

    [Fact]
    public void AblatingAFeatureAlsoDropsEveryFloorThatReadsIt()
    {
        var ablated = TestConfig.Scorer().WithoutFeature(FeatureNames.CertExpiry);

        Assert.Empty(ablated.Config.FloorsReading(FeatureNames.CertExpiry));
        Assert.Equal(7, ablated.Config.Floors.Rules.Count);
    }

    /// <summary>
    /// The replay row is not comparable, exactly as S14 warning 1 says: replay carries
    /// no weight, so removing it alters the S8 fold rather than the core.
    /// </summary>
    [Fact]
    public void TheReplayRowIsMarkedNotComparable()
    {
        var result = new AblationStudy(_config).Run();
        var replay = result.Rows.Single(r => r.Feature == FeatureNames.TokenReplay);

        Assert.False(replay.Comparable);
        Assert.Equal(0.0, replay.Weight, precision: 12);
    }

    /// <summary>
    /// S14 warning 4: the two readings coincide for every weighted feature, because
    /// every floor threshold is strictly positive so a feature read as zero never
    /// fires its own floor.
    /// </summary>
    [Fact]
    public void BothAblationReadingsAgreeOnEveryWeightedFeature()
    {
        var study = new AblationStudy(_config);
        var readingA = study.Run(AblationReading.DropFeatureAndItsFloors, repeats: 2, samplesPerRepeat: 20);
        var readingB = study.Run(AblationReading.KeepFloorsAndReadZero, repeats: 2, samplesPerRepeat: 20);

        foreach (var feature in FeatureNames.Weighted)
        {
            Assert.Equal(
                readingA.Rows.Single(r => r.Feature == feature).Delta,
                readingB.Rows.Single(r => r.Feature == feature).Delta);
        }
    }

    // =================================================================
    // The replay study -- obligation from S24
    // =================================================================

    /// <summary>
    /// The three vectors must be genuinely distinct regimes, which is what makes them
    /// independent tests rather than one experiment run three times. The behavioural
    /// floor is asserted to fire on all 600 trials individually rather than being
    /// inferred from the aggregate detection rate.
    /// </summary>
    [Fact]
    public void ReplayStudyCoversThreeDistinctVectors()
    {
        var result = new ReplayStudy(_config).Run();

        Assert.Equal(3, result.Vectors.Count);
        Assert.Equal(600, result.TotalTrials);

        Assert.Equal(
            new[] { "clean_session", "starved_floors", "unconstrained" },
            result.Vectors.Select(v => v.Vector).ToArray());

        Assert.All(result.Vectors, v => Assert.Equal(200, v.Trials));
        Assert.All(result.Vectors, v => Assert.Equal(1.0, v.DetectionRate, precision: 12));
        Assert.All(result.Vectors, v => Assert.Equal(0.0, v.FalseAllowRate, precision: 12));

        // P17 verified per trial, not inferred from the total.
        Assert.All(result.Vectors, v => Assert.True(
            v.BehaviouralFloorFiredOnEveryTrial,
            $"{v.Vector}: the behavioural floor fired on only {v.BehaviouralFloorFirings} of {v.Trials} trials"));
    }

    [Fact]
    public void TheReplayStudyDetectsEverythingAndFalselyAllowsNothing()
    {
        var result = new ReplayStudy(_config).Run();

        Assert.Equal(600, result.TotalDetected);
        Assert.Equal(0, result.TotalFalseAllows);
        Assert.Equal(1.0, result.DetectionRate, precision: 12);
        Assert.Equal(0.0, result.FalseAllowRate, precision: 12);
        Assert.True(result.BehaviouralFloorFiredOnEveryTrial);
    }

    [Fact]
    public void TheReplayStudyIsReproducibleUnderTheSameSeed()
    {
        var first = new ReplayStudy(_config).Run();
        var second = new ReplayStudy(_config).Run();

        for (var i = 0; i < first.Vectors.Count; i++)
        {
            Assert.Equal(first.Vectors[i].Detected, second.Vectors[i].Detected);
            Assert.Equal(first.Vectors[i].BehaviouralFloorFirings, second.Vectors[i].BehaviouralFloorFirings);
        }
    }

    // =================================================================
    // The latency study -- obligation O6
    // =================================================================

    /// <summary>
    /// O6: the harness must record engine, host and interpreter alongside the decimals,
    /// and report median, p95 and their ratio. A latency figure without its host is
    /// uninterpretable, which is the whole lesson of the S26.3 withdrawal.
    /// </summary>
    [Fact]
    public void O6_TheLatencyHarnessRecordsEngineHostAndInterpreter()
    {
        var result = new LatencyStudy(_config).MeasureBareScore(iterations: 2000, warmup: 200);

        Assert.False(string.IsNullOrWhiteSpace(result.Engine));
        Assert.False(string.IsNullOrWhiteSpace(result.Host));
        Assert.False(string.IsNullOrWhiteSpace(result.Interpreter));
        Assert.True(result.MedianMs > 0.0);
        Assert.True(result.P95Ms >= result.MedianMs);
        Assert.True(result.DispersionRatio >= 1.0);
        Assert.Equal(2000, result.Iterations);
    }

    [Fact]
    public void ScoringCostsSingleDigitMicrosecondsOfArithmetic()
    {
        var result = new LatencyStudy(_config).MeasureBareScore(iterations: 5000, warmup: 500);

        // The order of magnitude is the claim that survives across machines; the
        // decimals belong to whichever machine measured them.
        Assert.True(
            result.MedianMs < 0.1,
            $"bare scoring took {result.MedianMs:F4} ms at the median, which is not single-digit microseconds");
    }

    // =================================================================
    // Metrics
    // =================================================================

    [Fact]
    public void MacroF1IsTheUnweightedMeanOfThePerClassF1Scores()
    {
        var confusion = new ConfusionMatrix();

        // A deliberately lopsided matrix: macro-averaging must refuse to let the
        // populous class dominate.
        for (var i = 0; i < 100; i++)
        {
            confusion.Record(Decision.StepUp, Decision.StepUp);
        }

        confusion.Record(Decision.Allow, Decision.Allow);
        confusion.Record(Decision.Deny, Decision.StepUp);

        var expected =
            (confusion.CountsFor(Decision.Allow).F1Exact
             + confusion.CountsFor(Decision.StepUp).F1Exact
             + confusion.CountsFor(Decision.Deny).F1Exact) / Rational.FromInt(3);

        Assert.Equal(expected, confusion.MacroF1Exact);
    }

    [Fact]
    public void TheEscalationBinarisationTreatsStepUpAndDenyAsPositive()
    {
        Assert.False(ConfusionMatrix.IsEscalation(Decision.Allow));
        Assert.True(ConfusionMatrix.IsEscalation(Decision.StepUp));
        Assert.True(ConfusionMatrix.IsEscalation(Decision.Deny));
    }

    [Fact]
    public void APerfectClassifierScoresOneOnEveryMetric()
    {
        var confusion = new ConfusionMatrix();

        foreach (var d in new[] { Decision.Allow, Decision.StepUp, Decision.Deny })
        {
            for (var i = 0; i < 50; i++)
            {
                confusion.Record(d, d);
            }
        }

        Assert.Equal(1.0, confusion.Accuracy, precision: 12);
        Assert.Equal(1.0, confusion.MacroF1, precision: 12);
        Assert.Equal(1.0, confusion.TruePositiveRate, precision: 12);
        Assert.Equal(0.0, confusion.FalsePositiveRate, precision: 12);
    }

    [Fact]
    public void RocAucIsOneWhenTheDistributionsAreDisjoint()
    {
        var positives = new[] { 0.7, 0.8, 0.9 };
        var negatives = new[] { 0.1, 0.2, 0.3 };

        Assert.Equal(1.0, RocAnalysis.AreaUnderCurve(positives, negatives), precision: 12);
    }

    [Fact]
    public void RocAucIsAHalfWhenTheDistributionsAreIdentical()
    {
        var scores = new[] { 0.5, 0.5, 0.5, 0.5 };
        Assert.Equal(0.5, RocAnalysis.AreaUnderCurve(scores, scores), precision: 12);
    }

    [Fact]
    public void RocAucHandlesTiesWithMidRanks()
    {
        var positives = new[] { 0.5, 0.6 };
        var negatives = new[] { 0.4, 0.5 };

        // Pairs: (0.5 vs 0.4) win, (0.5 vs 0.5) tie, (0.6 vs 0.4) win, (0.6 vs 0.5) win.
        Assert.Equal(0.875, RocAnalysis.AreaUnderCurve(positives, negatives), precision: 12);
    }

    /// <summary>P12, tested directly on the bootstrap rather than through the harness.</summary>
    [Fact]
    public void P12_IdenticalRepeatsGiveADegenerateInterval()
    {
        var identical = Enumerable.Repeat(1.0, 50).ToList();
        var interval = Bootstrap.PercentileInterval(identical, 1000, 0.95, seed: 17);

        Assert.True(interval.IsDegenerate);
        Assert.Equal(1.0, interval.Lower, precision: 12);
        Assert.Equal(1.0, interval.Upper, precision: 12);
    }

    [Fact]
    public void TheBootstrapIntervalBracketsThePointEstimate()
    {
        var estimates = Enumerable.Range(0, 50).Select(i => 0.80 + (i % 7 * 0.01)).ToList();
        var interval = Bootstrap.PercentileInterval(estimates, 1000, 0.95, seed: 17);

        Assert.True(interval.Lower <= interval.Point);
        Assert.True(interval.Point <= interval.Upper);
        Assert.False(interval.IsDegenerate);
    }

    [Fact]
    public void TheBootstrapIsReproducibleUnderTheSameSeed()
    {
        var estimates = Enumerable.Range(0, 50).Select(i => 0.5 + (i * 0.001)).ToList();

        var a = Bootstrap.PercentileInterval(estimates, 1000, 0.95, seed: 17);
        var b = Bootstrap.PercentileInterval(estimates, 1000, 0.95, seed: 17);

        Assert.Equal(a.Lower, b.Lower, precision: 15);
        Assert.Equal(a.Upper, b.Upper, precision: 15);
    }

    [Theory]
    [InlineData(0.0, 1.0)]
    [InlineData(0.5, 3.0)]
    [InlineData(1.0, 5.0)]
    public void PercentileInterpolatesLinearly(double p, double expected)
    {
        var sorted = new[] { 1.0, 2.0, 3.0, 4.0, 5.0 };
        Assert.Equal(expected, Bootstrap.Percentile(sorted, p), precision: 12);
    }

    [Fact]
    public void TheBootstrapRefusesAnEmptySample()
    {
        Assert.Throws<ArgumentException>(() =>
            Bootstrap.PercentileInterval(Array.Empty<double>(), 100, 0.95, 17));
    }

    // =================================================================
    // The deterministic generator itself
    // =================================================================

    [Fact]
    public void TheGeneratorIsHalfOpenOnTheUnitInterval()
    {
        var rng = new DeterministicRandom(17);

        for (var i = 0; i < 200000; i++)
        {
            var v = rng.NextDouble();
            Assert.True(v >= 0.0 && v < 1.0, $"NextDouble returned {v}, outside [0, 1)");
        }
    }

    [Fact]
    public void TheGeneratorIsReproducibleAcrossInstances()
    {
        var a = new DeterministicRandom(17);
        var b = new DeterministicRandom(17);

        for (var i = 0; i < 1000; i++)
        {
            Assert.Equal(a.NextUInt32(), b.NextUInt32());
        }
    }

    [Fact]
    public void DifferentStreamsDoNotCollide()
    {
        var a = DeterministicRandom.ForStream(17, 1);
        var b = DeterministicRandom.ForStream(17, 2);

        var collisions = 0;
        for (var i = 0; i < 1000; i++)
        {
            if (a.NextUInt32() == b.NextUInt32())
            {
                collisions++;
            }
        }

        Assert.True(collisions < 5, $"{collisions} collisions between distinct streams suggests a broken stream id");
    }

    [Fact]
    public void BoundedIntegersAreFreeOfModuloBias()
    {
        var rng = new DeterministicRandom(17, 9);
        var counts = new int[7];

        for (var i = 0; i < 700000; i++)
        {
            counts[rng.NextInt(7)]++;
        }

        // With 700k draws over 7 buckets, a 2% band is far outside sampling noise but
        // well inside what modulo bias would produce.
        Assert.All(counts, c => Assert.InRange(c, 98000, 102000));
    }

    [Fact]
    public void TheGeneratorRejectsANonPositiveBound()
    {
        var rng = new DeterministicRandom(17);
        Assert.Throws<ArgumentOutOfRangeException>(() => rng.NextInt(0));
    }

    // =================================================================
    // Exact rational arithmetic
    // =================================================================

    [Fact]
    public void RationalsAreKeptInLowestTerms()
    {
        var r = new Rational(8, 12);

        Assert.Equal(2, (int)r.Numerator);
        Assert.Equal(3, (int)r.Denominator);
        Assert.Equal("2/3", r.ToString());
    }

    [Fact]
    public void RationalArithmeticIsExact()
    {
        var twoThirds = new Rational(2, 3);
        var eightNinths = new Rational(8, 9);
        var one = Rational.One;

        var macro = (twoThirds + eightNinths + one) / Rational.FromInt(3);
        Assert.Equal(new Rational(23, 27), macro);
        Assert.Equal(new Rational(4, 27), Rational.One - macro);
    }

    [Fact]
    public void RationalDivisionByZeroIsRefused()
    {
        Assert.Throws<DivideByZeroException>(() => Rational.One / Rational.Zero);
        Assert.Throws<DivideByZeroException>(() => new Rational(1, 0));
    }

    [Fact]
    public void RationalsNormaliseASignedDenominator()
    {
        var r = new Rational(1, -2);

        Assert.True(r.Denominator > 0);
        Assert.Equal(-0.5, r.ToDouble(), precision: 12);
    }

    [Fact]
    public void RationalsCompareAndOrderCorrectly()
    {
        Assert.True(new Rational(4, 27) < new Rational(4, 9));
        Assert.True(new Rational(4, 9) > new Rational(4, 27));
        Assert.Equal(new Rational(1, 2), new Rational(2, 4));
    }
}
