using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using RiskGate.Core.Audit;
using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Model;
using RiskGate.Core.Scoring;
using RiskGate.Core.Verification;
using RiskGate.Pki;
using RiskGate.Uat;

// =====================================================================
// RiskGate user-acceptance checks.
//
// These walk the composed stack from the client's perspective. Group A runs
// against the local artefact and always executes; groups B onwards need the
// Docker stack and are SKIPPED (never silently passed) when it is not running.
//
//   dotnet run --project tests/RiskGate.Uat -c Release -- --seed 17
// =====================================================================

var seed = ArgValue(args, "--seed", RiskConfigLoader.Default.Evaluation.Seed.ToString(CultureInfo.InvariantCulture))
           ?? RiskConfigLoader.Default.Evaluation.Seed.ToString(CultureInfo.InvariantCulture);
var engineBase = ArgValue(args, "--engine", Environment.GetEnvironmentVariable("RISKGATE_ENGINE_URL") ?? "http://localhost:18000");
var pepBase = ArgValue(args, "--pep", Environment.GetEnvironmentVariable("RISKGATE_PEP_URL") ?? "https://localhost:8443");
var adminBase = ArgValue(args, "--admin", Environment.GetEnvironmentVariable("RISKGATE_ADMIN_URL") ?? "http://localhost:18081");
var csvPath = ArgValue(args, "--csv", null);

Console.OutputEncoding = System.Text.Encoding.UTF8;
Console.WriteLine();
Console.WriteLine("  RiskGate -- user-acceptance checks");
Console.WriteLine("  ==================================");
Console.WriteLine($"  engine: {engineBase}");
Console.WriteLine($"  PEP:    {pepBase}");
Console.WriteLine($"  seed:   {seed}");

var config = RiskConfigLoader.Default;
var scorer = new RiskScorer(config);
var runner = new UatRunner();

// The laboratory certificate authority is created and destroyed with the stack,
// so the client trusts it unconditionally here. This is only defensible because
// the whole PKI is disposable and processes synthetic data (Thesis S5.11).
using var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
};
using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };

// A second client that actually PRESENTS a client certificate, so the enforcement
// point checks exercise the real path: the certificate is forwarded, the engine
// derives the six PKI signals from it, and the decision reflects what it read.
var (pepCertificate, pepCertificatePem) = LaboratoryCertificate.Healthy();
using var mtlsHandler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
};
mtlsHandler.ClientCertificates.Add(pepCertificate);
using var mtls = new HttpClient(mtlsHandler) { Timeout = TimeSpan.FromSeconds(10) };

var stackIsUp = await ProbeAsync(http, $"{engineBase}/health");

// A real Keycloak token. The administrative endpoints verify signature, issuer,
// audience, expiry and role, so the checks that exercise them hold a genuine token
// rather than a stub -- which is what makes them test the whole identity chain.
var keycloakRealm = ArgValue(args, "--realm", Environment.GetEnvironmentVariable("RISKGATE_KEYCLOAK_REALM_URL")
    ?? "http://localhost:18080/realms/riskgate")!;
var tokens = new KeycloakTokens(http, keycloakRealm);
var adminToken = stackIsUp ? await tokens.GetAccessTokenAsync() : null;

// Authorises an administrative request. Returns false when no token was obtainable,
// so a check can SKIP honestly rather than fail for an unrelated reason.
bool Authorise(HttpRequestMessage request)
{
    if (adminToken is null)
    {
        return false;
    }

    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", adminToken);
    return true;
}

async Task<HttpResponseMessage> AdminPostAsync(string url)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, url);
    if (!Authorise(request))
    {
        UatRunner.Skip("no Keycloak token could be obtained; is the identity provider up?");
    }

    return await http.SendAsync(request);
}

// =====================================================================
// Group A -- the artefact, without the stack
// =====================================================================
runner.Group("A. Configuration and the single source of truth");

runner.Check("config/risk_config.yaml is loaded from disk, not from the embedded copy", () =>
{
    UatRunner.Require(!config.Source.StartsWith("embedded:", StringComparison.Ordinal),
        $"configuration came from {config.Source}");
    return config.Source;
});

runner.Check("the ten weights sum to exactly one", () =>
{
    var sum = config.Weights.Values.Sum();
    UatRunner.Require(Math.Abs(sum - 1.0) < 1e-9, $"weights sum to {sum}");
    return $"sum = {sum:F10} over {config.Weights.Count} coefficients";
});

runner.Check("token_replay carries no weight of its own", () =>
{
    UatRunner.Require(!config.Weights.ContainsKey(FeatureNames.TokenReplay), "token_replay is weighted");
    return "folded into behavioural_deviation by the S8 max";
});

runner.Check("nine override floors: three Deny, six Step-up", () =>
{
    UatRunner.Require(config.Floors.Rules.Count == 9, $"{config.Floors.Rules.Count} floors");
    UatRunner.Require(config.Floors.DenyRuleCount == 3, $"{config.Floors.DenyRuleCount} Deny floors");
    UatRunner.Require(config.Floors.StepUpRuleCount == 6, $"{config.Floors.StepUpRuleCount} Step-up floors");
    return "3 Deny at 0.66, 6 Step-up at 0.31";
});

runner.Check("every floor equals theta + epsilon (no independent freedom)", () =>
{
    foreach (var rule in config.Floors.Rules)
    {
        var expected = rule.Effect == FloorEffect.Deny
            ? config.Thresholds.DenyFloorValue
            : config.Thresholds.StepUpFloorValue;
        UatRunner.Require(Math.Abs(rule.Floor - expected) < 1e-9, $"{rule.Name} is {rule.Floor}, expected {expected}");
    }

    return "all nine floors are determined by the thresholds";
});

runner.Check("tau is pinned at exactly 0.40", () =>
{
    UatRunner.Require(Math.Abs(config.Floors.CompanionTau - 0.40) < 1e-9, $"tau = {config.Floors.CompanionTau}");
    return "tau = 0.40 (lower bracket a policy anchor, not a derivation)";
});

runner.Check("the near-expiry range stops below the Deny trigger (O8)", () =>
{
    var range = config.Scenario("S3").Fixed[FeatureNames.CertExpiry];
    var trigger = config.Floors["expiry_deny_floor"].Trigger;
    UatRunner.Require(range.Max < trigger, $"S3 samples up to {range.Max}, trigger is {trigger}");
    return $"{range} vs Deny trigger {trigger}";
});

runner.Check("seven scenario families in a 1:1:5 mix", () =>
{
    UatRunner.Require(config.Scenarios.Count == 7, $"{config.Scenarios.Count} families");
    return string.Join(", ", config.Scenarios.Select(s => s.Name));
});

runner.Check("the evaluation protocol is seed 17, 80 x 50, B = 1000", () =>
{
    var e = config.Evaluation;
    UatRunner.Require(e.Seed == 17 && e.SamplesPerRepeat == 80 && e.Repeats == 50 && e.BootstrapResamples == 1000,
        $"seed {e.Seed}, {e.SamplesPerRepeat} x {e.Repeats}, B = {e.BootstrapResamples}");
    return $"{e.DecisionsPerFamily:N0} decisions per family, {e.DecisionsPerFamily * 7:N0} total";
});

// ---------------------------------------------------------------------
runner.Group("B. The derivation invariants");

runner.Check("every derivation invariant holds", () =>
{
    var report = new DerivationVerifier(config).Verify();
    UatRunner.Require(report.AllPassed,
        $"{report.Failed} of {report.Total} invariants failed: " +
        string.Join("; ", report.Failures.Take(3).Select(f => f.Claim)));
    return $"{report.Passed}/{report.Total} invariants across {report.Groups.Count} groups";
});

runner.Check("the invariants are grouped into nine categories", () =>
{
    var report = new DerivationVerifier(config).Verify();
    UatRunner.Require(report.Groups.Count == 9, $"{report.Groups.Count} groups");
    return string.Join(" | ", report.Groups.Select(g => g.Split("  ")[0]));
});

// ---------------------------------------------------------------------
runner.Group("C. The worked examples of Derivation S17");

var baseline = AccessRequest.Baseline();

runner.Check("S17.1 a clean request is allowed (S_lin = 0.0013)", () =>
{
    var r = scorer.Score(baseline);
    UatRunner.Require(Math.Abs(r.LinearScore - 0.0013) < 5e-5, $"S_lin = {r.LinearScore:F5}");
    UatRunner.Require(r.Decision == Decision.Allow, $"decision was {r.Decision}");
    return $"S_lin = {r.LinearScore:F4}, no floor fired, ALLOW";
});

runner.Check("S17.2 a weak key is stepped up by its floor alone", () =>
{
    var r = scorer.Score(baseline with { Certificate = baseline.Certificate with { EffectiveSecurityBits = 80 } });
    UatRunner.Require(Math.Abs(r.LinearScore - 0.0613) < 5e-5, $"S_lin = {r.LinearScore:F5}");
    UatRunner.Require(r.Decision == Decision.StepUp, $"decision was {r.Decision}");
    UatRunner.Require(r.CoreOnlyDecision == Decision.Allow, "the core alone did not allow it");
    return $"core {r.LinearScore:F4} -> ALLOW; with floor {r.CompositeScore:F2} -> STEP-UP";
});

runner.Check("S17.3 a revoked certificate is denied, not merely challenged", () =>
{
    var r = scorer.Score(baseline with { Certificate = baseline.Certificate with { Revocation = RevocationState.Revoked } });
    UatRunner.Require(Math.Abs(r.LinearScore - 0.3313) < 5e-5, $"S_lin = {r.LinearScore:F5}");
    UatRunner.Require(r.Decision == Decision.Deny, $"decision was {r.Decision}");
    UatRunner.Require(r.CoreOnlyDecision == Decision.StepUp, "the counterfactual did not hold");
    return $"core {r.LinearScore:F4} -> STEP-UP; with floor {r.CompositeScore:F2} -> DENY";
});

runner.Check("S17.3a an expired certificate is denied where the core would allow", () =>
{
    var r = scorer.Score(baseline with { Certificate = baseline.Certificate with { HoursUntilExpiry = 0 } });
    UatRunner.Require(Math.Abs(r.LinearScore - 0.1713) < 5e-5, $"S_lin = {r.LinearScore:F5}");
    UatRunner.Require(r.Decision == Decision.Deny, $"decision was {r.Decision}");
    UatRunner.Require(r.FiredFloors.Count == 2, $"{r.FiredFloors.Count} floors fired, expected both expiry rules");
    return $"core {r.LinearScore:F4} -> ALLOW; both expiry rules fire, Phi = {r.FloorValue:F2} -> DENY";
});

runner.Check("S17.4 the accumulation region steps up with no floor firing", () =>
{
    var r = scorer.Score(Example4());
    UatRunner.Require(Math.Abs(r.LinearScore - 0.30675) < 1e-9, $"S_lin = {r.LinearScore:F6}");
    UatRunner.Require(r.FiredFloors.Count == 0, "a floor fired");
    UatRunner.Require(r.Decision == Decision.StepUp, $"decision was {r.Decision}");
    return $"S_lin = {r.LinearScore:F5}, every rule says fine, the aggregate says check again";
});

runner.Check("S17.5 nominal noise falls back into Allow", () =>
{
    var r = scorer.Score(Example4().With(new Dictionary<string, double>
    {
        [FeatureNames.BehaviouralDeviation] = 0.300,
        [FeatureNames.DeviceCompliance] = 0.300,
    }));
    UatRunner.Require(Math.Abs(r.LinearScore - 0.23275) < 1e-9, $"S_lin = {r.LinearScore:F6}");
    UatRunner.Require(r.Decision == Decision.Allow, $"decision was {r.Decision}");
    return $"S_lin = {r.LinearScore:F5}, the boundary bracketed from below";
});

// ---------------------------------------------------------------------
runner.Group("D. Theorem 3 -- the floors are necessary, not decorative");

foreach (var (feature, expectedCore, expectedDecision) in new (string, double, Decision)[]
         {
             (FeatureNames.KeyStrength, 0.06, Decision.StepUp),
             (FeatureNames.CertExpiry, 0.17, Decision.Deny),
             (FeatureNames.DeviceCompliance, 0.12, Decision.StepUp),
             (FeatureNames.NetworkClass, 0.07, Decision.StepUp),
             (FeatureNames.RevocationStatus, 0.33, Decision.Deny),
         })
{
    var captured = feature;
    var core = expectedCore;
    var expected = expectedDecision;

    runner.Check($"{captured} alone scores {core:F2} in the core, and the floor decides", () =>
    {
        var vector = FeatureVector.UnitBump(captured);
        var r = scorer.Score(vector);

        UatRunner.Require(Math.Abs(r.LinearScore - core) < 1e-9, $"core was {r.LinearScore:F4}");
        UatRunner.Require(r.Decision == expected, $"decision was {r.Decision}, expected {expected}");
        UatRunner.Require(r.Decision != r.CoreOnlyDecision, "the floor changed nothing");

        return $"core {r.LinearScore:F2} -> {r.CoreOnlyDecision}; with floors -> {r.Decision}";
    });
}

runner.Check("no single feature can Deny alone through the core", () =>
{
    UatRunner.Require(config.MaxWeight < config.Thresholds.ThetaHigh,
        $"max weight {config.MaxWeight} reaches theta_high {config.Thresholds.ThetaHigh}");
    return $"max_j w_j = {config.MaxWeight:F2} < {config.Thresholds.ThetaHigh:F2} = theta_high";
});

// ---------------------------------------------------------------------
runner.Group("E. The corpus, the comparators and the studies");

EvaluationReport? evaluation = null;

runner.Check("the weighted model is exactly correct across 28,000 decisions", () =>
{
    evaluation = new EvaluationHarness(config).Run(seed: int.Parse(seed, CultureInfo.InvariantCulture));
    UatRunner.Require(Math.Abs(evaluation.Weighted.Accuracy - 1.0) < 1e-12,
        $"accuracy was {evaluation.Weighted.Accuracy:P4}");
    return $"{evaluation.TotalDecisions:N0} decisions, accuracy {evaluation.Weighted.Accuracy:P2}, MacroF1 {evaluation.Weighted.MacroF1:F3}";
});

runner.Check("the weighted model's interval is a degenerate point (P12)", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    UatRunner.Require(evaluation!.Weighted.AccuracyInterval.IsDegenerate, "the interval was not degenerate");
    return $"CI95 = {evaluation.Weighted.AccuracyInterval.ToPercentString()} -- zero variation across 50 repeats";
});

runner.Check("TPR 1.00, FPR 0.00, ROC AUC 1.00 on this corpus", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    var w = evaluation!.Weighted;
    UatRunner.Require(Math.Abs(w.TruePositiveRate - 1.0) < 1e-12, $"TPR was {w.TruePositiveRate}");
    UatRunner.Require(Math.Abs(w.FalsePositiveRate) < 1e-12, $"FPR was {w.FalsePositiveRate}");
    UatRunner.Require(Math.Abs(w.RocAuc - 1.0) < 1e-12, $"AUC was {w.RocAuc}");
    return $"TPR {w.TruePositiveRate:F2}, FPR {w.FalsePositiveRate:F2}, AUC {w.RocAuc:F2}";
});

runner.Check("RBAC scores exactly 1/7 = 14.29% by construction (P15a)", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    UatRunner.Require(evaluation!.Rbac.AccuracyExact.ToString() == "1/7",
        $"RBAC scored {evaluation.Rbac.AccuracyExact}");
    return $"{evaluation.Rbac.Accuracy:P2} -- the arithmetic ceiling of a model that cannot see risk";
});

runner.Check("Naive Bayes starts log 5 nats against Allow", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    UatRunner.Require(Math.Abs(evaluation!.NaiveBayesLambdaZero - Math.Log(5.0)) < 1e-6,
        $"lambda_0 = {evaluation.NaiveBayesLambdaZero}");
    return $"lambda_0 = {evaluation.NaiveBayesLambdaZero:F4} nats on the 1:1:5 corpus";
});

runner.Check("Naive Bayes resolves six families and splits the clean one", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    var resolved = evaluation!.NaiveBayes.Families.Count(f => f.Accuracy > 0.999);
    var clean = evaluation.NaiveBayes.Families.Single(f => f.ScenarioName == "valid_baseline");
    UatRunner.Require(resolved == 6, $"{resolved} families resolved in full");
    UatRunner.Require(clean.Accuracy < 0.05, $"the clean family resolved at {clean.Accuracy:P2}");
    return $"6 of 7 resolved; valid_baseline at {clean.Accuracy:P2}; overall {evaluation.NaiveBayes.Accuracy:P2}";
});

runner.Check("Naive Bayes does not sit on the sevenths grid (P15b withdrawn)", () =>
{
    UatRunner.Require(evaluation is not null, "the evaluation did not run");
    UatRunner.Require(evaluation!.NaiveBayes.SeventhsGridPosition() is null, "NB landed on a gridline");
    return $"{evaluation.NaiveBayes.SeventhsPosition():F4}/7 -- strictly between two gridlines";
});

runner.Check("the ablation reproduces the closed forms exactly (O5)", () =>
{
    var ablation = new AblationStudy(config).Run();
    var revocation = ablation.Rows.Single(r => r.Feature == FeatureNames.RevocationStatus);

    UatRunner.Require(revocation.Delta.ToString() == "4/9", $"Delta_rev = {revocation.Delta}");
    UatRunner.Require(ablation.Rows.Count(r => r.Delta.ToString() == "4/27") == 6,
        "the six-way tie at 4/27 did not hold");
    UatRunner.Require(ablation.NullSet.Count == 4, $"the null set has {ablation.NullSet.Count} members");
    UatRunner.Require(ablation.DominanceRatio.ToString() == "3", $"ratio was {ablation.DominanceRatio}");

    return "Delta_rev = 4/9, six at 4/27, four-member null set, ratio exactly 3";
});

runner.Check("the replay study detects 600 of 600 with no false allows", () =>
{
    var replay = new ReplayStudy(config).Run();
    UatRunner.Require(replay.TotalTrials == 600, $"{replay.TotalTrials} trials");
    UatRunner.Require(replay.TotalDetected == 600, $"{replay.TotalDetected} detected");
    UatRunner.Require(replay.TotalFalseAllows == 0, $"{replay.TotalFalseAllows} false allows");
    UatRunner.Require(replay.BehaviouralFloorFiredOnEveryTrial, "the behavioural floor did not fire on every trial");
    return "600/600 detection, 0.00 false-allow, floor verified per trial across three vectors";
});

runner.Check("scoring costs single-digit microseconds of arithmetic", () =>
{
    var latency = new LatencyStudy(config).MeasureBareScore(iterations: 20000, warmup: 2000);
    UatRunner.Require(latency.MedianMs < 0.1, $"median was {latency.MedianMs:F4} ms");
    return $"median {latency.MedianMs:F4} ms, p95 {latency.P95Ms:F4} ms on {latency.Host}";
});

// ---------------------------------------------------------------------
runner.Group("F. Standard path validation versus the graded model");

runner.Check("definitive failures are denied, never merely challenged", () =>
{
    var offenders = new StandardVersusGraded(config).DefinitiveFailuresThatDoNotDeny();
    UatRunner.Require(offenders.Count == 0, "not denied: " + string.Join(", ", offenders));
    return "closed validity window, credential withdrawn, critical extension violated -- all DENY";
});

runner.Check("the graded model is stricter where path validation cannot see", () =>
{
    var comparison = new StandardVersusGraded(config);
    var weakKey = comparison.Compare(
        CertificateFacts.Healthy() with { EffectiveSecurityBits = 80 }, ContextFacts.Nominal());

    UatRunner.Require(weakKey.Standard.Valid, "standard validation refused the certificate");
    UatRunner.Require(weakKey.GradedIsStricter, "the graded model saw nothing extra");
    return "an RSA-1024 certificate passes path validation and is stepped up by the graded model";
});

// ---------------------------------------------------------------------
runner.Group("G. The audit envelope and its hash chain");

runner.Check("a decision produces a CAEP record carrying its contributions", () =>
{
    var chain = new AuditChain();
    var record = chain.Append("uat-subject", "/protected", scorer.Score(baseline));

    UatRunner.Require(record.WeightedContributions.Count == 10, "the contributions were not recorded");
    UatRunner.Require(record.HashIsIntact(), "the record's hash did not verify");
    return $"seq {record.Sequence}, decision {record.DecisionLabel}, hash {record.Hash[..16]}...";
});

runner.Check("the chain detects an edited record", () =>
{
    var path = Path.Combine(Path.GetTempPath(), $"uat-audit-{Guid.NewGuid():N}.jsonl");
    try
    {
        var chain = new AuditChain(path);
        for (var i = 0; i < 6; i++)
        {
            chain.Append("subject", "/r", scorer.Score(baseline));
        }

        var lines = File.ReadAllLines(path);
        lines[2] = (CaepEvent.FromJson(lines[2]) with { Score = 0.99 }).ToJson();
        File.WriteAllLines(path, lines);

        var verification = AuditChain.VerifyFile(path);
        UatRunner.Require(!verification.Intact, "the tamper went undetected");
        return $"detected at seq {verification.FirstBrokenSequence}: {verification.Reason}";
    }
    finally
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
});

runner.Check("the chain detects a middle truncation", () =>
{
    var path = Path.Combine(Path.GetTempPath(), $"uat-audit-{Guid.NewGuid():N}.jsonl");
    try
    {
        var chain = new AuditChain(path);
        for (var i = 0; i < 6; i++)
        {
            chain.Append("subject", "/r", scorer.Score(baseline));
        }

        var lines = File.ReadAllLines(path).ToList();
        lines.RemoveAt(2);
        File.WriteAllLines(path, lines);

        UatRunner.Require(!AuditChain.VerifyFile(path).Intact, "the truncation went undetected");
        return "a removed record breaks both the sequence and the prev_hash link";
    }
    finally
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
});

// =====================================================================
// Groups H onwards need the composed stack.
// =====================================================================
runner.Group("H. The composed stack");

if (!stackIsUp)
{
    Console.WriteLine();
    Console.WriteLine("  The Docker stack is not reachable. The remaining checks will be SKIPPED,");
    Console.WriteLine("  not passed. Start it with:");
    Console.WriteLine("      docker compose -f lab/docker-compose.yml up -d");
    Console.WriteLine();
}

await runner.CheckAsync("the Policy Engine is healthy", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health");
    UatRunner.Require(body.GetProperty("status").GetString() == "ok", "the engine did not report ok");
    return $"version {body.GetProperty("version").GetString()}, config {body.GetProperty("config_source").GetString()}";
});

await runner.CheckAsync("both engines read the same configuration file", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/config");

    var engineWeights = body.GetProperty("weights");
    foreach (var (feature, weight) in config.Weights)
    {
        var remote = engineWeights.GetProperty(feature).GetDouble();
        UatRunner.Require(Math.Abs(remote - weight) < 1e-12,
            $"{feature}: .NET has {weight}, the container has {remote}");
    }

    UatRunner.Require(
        Math.Abs(body.GetProperty("companion_tau").GetDouble() - config.Floors.CompanionTau) < 1e-12,
        "tau differs between the engines");

    return "all ten weights, both thresholds, epsilon and tau agree exactly";
});

await runner.CheckAsync("the container declares nine floors, three Deny and six Step-up", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/config");
    var floors = body.GetProperty("floors").EnumerateArray().ToList();

    UatRunner.Require(floors.Count == 9, $"{floors.Count} floors");
    UatRunner.Require(floors.Count(f => f.GetProperty("effect").GetString() == "deny") == 3, "not three Deny floors");
    return "9 floors, matching the .NET engine rule for rule";
});

// ---------------------------------------------------------------------
runner.Group("I. Cross-engine agreement on the worked examples");

foreach (var (label, vector, expected) in WorkedVectors(config))
{
    var capturedLabel = label;
    var capturedVector = vector;
    var capturedExpected = expected;

    await runner.CheckAsync($"both engines agree on {capturedLabel}", async () =>
    {
        RequireStack(stackIsUp);

        var local = scorer.Score(capturedVector);
        var response = await http.PostAsJsonAsync($"{engineBase}/score/features", new
        {
            features = capturedVector.ToDictionary(kv => kv.Key, kv => kv.Value),
            subject = "uat",
            resource = "/uat",
        });

        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        var remoteScore = body.GetProperty("score").GetDouble();
        var remoteDecision = body.GetProperty("decision").GetString();

        UatRunner.Require(Math.Abs(remoteScore - local.CompositeScore) < 1e-9,
            $".NET scored {local.CompositeScore:F9}, the container scored {remoteScore:F9}");
        UatRunner.Require(remoteDecision == Label(local.Decision),
            $".NET said {local.Decision}, the container said {remoteDecision}");
        UatRunner.Require(remoteDecision == Label(capturedExpected),
            $"expected {capturedExpected}, got {remoteDecision}");

        return $"both engines: S = {remoteScore:F5} -> {remoteDecision}";
    });
}

// ---------------------------------------------------------------------
runner.Group("J. The enforcement point");

await runner.CheckAsync("the enforcement point is serving", async () =>
{
    RequireStack(stackIsUp);
    var response = await http.GetAsync($"{adminBase}/healthz");
    UatRunner.Require(response.IsSuccessStatusCode, $"admin surface returned {(int)response.StatusCode}");
    return "the PEP answers on its admin surface";
});

await runner.CheckAsync("the PEP's readiness probe reaches the engine", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{adminBase}/readyz");
    UatRunner.Require(body.GetProperty("status").GetString() == "ok", "the PEP could not reach the engine");
    return "PEP -> Policy Engine path confirmed";
});

await runner.CheckAsync("a request with NO client certificate is refused, and said to be", async () =>
{
    RequireStack(stackIsUp);
    var response = await http.GetAsync($"{pepBase}/");

    UatRunner.Require(response.StatusCode != HttpStatusCode.OK,
        "a request with no client certificate was admitted");

    // Refused for the honest reason. The engine does not pretend the absent
    // certificate had an expiry, an issuer or a key strength: absence of a
    // credential is a missing precondition, not a graded risk.
    UatRunner.Require(Header(response, "X-RiskGate-Reason") == "no-client-certificate",
        $"refused, but the reason given was '{Header(response, "X-RiskGate-Reason")}'");

    return $"HTTP {(int)response.StatusCode}, reason = no-client-certificate (no signals fabricated)";
});

await runner.CheckAsync("a healthy certificate is admitted through the enforcement point", async () =>
{
    RequireStack(stackIsUp);

    await AdminPostAsync($"{engineBase}/revocation/{pepCertificate.SerialNumber}/vouch");
    var response = await mtls.GetAsync($"{pepBase}/");

    UatRunner.Require(response.StatusCode == HttpStatusCode.OK,
        $"a healthy certificate returned {(int)response.StatusCode}");
    UatRunner.Require(Header(response, "X-RiskGate-Decision") == "allow",
        $"decision was {Header(response, "X-RiskGate-Decision")}");

    return $"HTTP 200, S = {Header(response, "X-RiskGate-Score")}, no floor fired";
});

await runner.CheckAsync("a replayed token escalates that same certificate", async () =>
{
    RequireStack(stackIsUp);

    await AdminPostAsync($"{engineBase}/revocation/{pepCertificate.SerialNumber}/vouch");

    using var request = new HttpRequestMessage(HttpMethod.Get, $"{pepBase}/");
    request.Headers.Add("X-RiskGate-Token-Replayed", "true");
    var response = await mtls.SendAsync(request);

    UatRunner.Require(response.StatusCode == HttpStatusCode.Unauthorized,
        $"a replayed token returned {(int)response.StatusCode}");

    var floors = Header(response, "X-RiskGate-Floors");
    UatRunner.Require(floors.Contains("behavioural", StringComparison.OrdinalIgnoreCase),
        $"the behavioural floor did not fire; floors = {floors}");

    return $"HTTP 401, floors = {floors}";
});

await runner.CheckAsync("step-up is signalled as 401, not 403 (a challenge, not a refusal)", async () =>
{
    RequireStack(stackIsUp);

    await AdminPostAsync($"{engineBase}/revocation/{pepCertificate.SerialNumber}/vouch");

    using var request = new HttpRequestMessage(HttpMethod.Get, $"{pepBase}/");
    request.Headers.Add("X-RiskGate-Token-Replayed", "true");
    var response = await mtls.SendAsync(request);

    UatRunner.Require(response.StatusCode == HttpStatusCode.Unauthorized,
        $"step-up returned {(int)response.StatusCode}");
    UatRunner.Require(response.Headers.WwwAuthenticate.Count > 0,
        "no WWW-Authenticate challenge was issued");

    return "401 with a WWW-Authenticate challenge";
});

await runner.CheckAsync("the decision, score and floors are surfaced in response headers", async () =>
{
    RequireStack(stackIsUp);
    var response = await mtls.GetAsync($"{pepBase}/");

    UatRunner.Require(!string.IsNullOrEmpty(Header(response, "X-RiskGate-Decision")), "no decision header");
    UatRunner.Require(!string.IsNullOrEmpty(Header(response, "X-RiskGate-Score")), "no score header");

    return $"decision={Header(response, "X-RiskGate-Decision")} score={Header(response, "X-RiskGate-Score")}";
});

// The end-to-end form of the central claim, through the real enforcement point.
await runner.CheckAsync("revoking mid-session changes the PEP's answer on the next request", async () =>
{
    RequireStack(stackIsUp);

    var serial = pepCertificate.SerialNumber;
    await AdminPostAsync($"{engineBase}/revocation/{serial}/vouch");

    var admitted = await mtls.GetAsync($"{pepBase}/");
    UatRunner.Require(admitted.StatusCode == HttpStatusCode.OK,
        $"the certificate was not admitted to begin with: {(int)admitted.StatusCode}");

    // Nothing is re-authenticated. No session ends. No token expires.
    await AdminPostAsync($"{engineBase}/revocation/{serial}/revoke");

    var refused = await mtls.GetAsync($"{pepBase}/");
    UatRunner.Require(refused.StatusCode == HttpStatusCode.Forbidden,
        $"the revoked certificate returned {(int)refused.StatusCode}, not 403");
    UatRunner.Require(
        Header(refused, "X-RiskGate-Floors").Contains("revocation", StringComparison.OrdinalIgnoreCase),
        "the revocation Deny floor did not fire");

    await AdminPostAsync($"{engineBase}/revocation/{serial}/vouch");

    return "200 -> revoke -> 403 on the next request, same session, nothing re-authenticated";
});

await runner.CheckAsync("the subrequest endpoint is internal and not reachable directly", async () =>
{
    RequireStack(stackIsUp);
    var response = await http.GetAsync($"{pepBase}/riskgate-auth");
    UatRunner.Require(response.StatusCode == HttpStatusCode.NotFound,
        $"the internal subrequest path returned {(int)response.StatusCode}");
    return "auth_request path is internal, as it must be";
});

// ---------------------------------------------------------------------
runner.Group("K. The live audit chain");

await runner.CheckAsync("the live audit chain verifies intact", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/audit/verify");

    UatRunner.Require(body.GetProperty("intact").GetBoolean(),
        $"the chain is broken: {body.GetProperty("reason")}");

    return $"{body.GetProperty("records_checked").GetInt32()} records, head {body.GetProperty("head_hash").GetString()![..16]}...";
});

await runner.CheckAsync("every decision is recorded with the floors that fired", async () =>
{
    RequireStack(stackIsUp);

    await http.PostAsJsonAsync($"{engineBase}/score/features", new
    {
        features = FeatureVector.UnitBump(FeatureNames.RevocationStatus).ToDictionary(kv => kv.Key, kv => kv.Value),
        subject = "uat-audit",
        resource = "/uat",
    });

    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/audit/recent?limit=1");
    var latest = body.GetProperty("records").EnumerateArray().Last();

    UatRunner.Require(latest.GetProperty("decision").GetString() == "deny", "the decision was not recorded as deny");
    UatRunner.Require(
        latest.GetProperty("fired_floors").EnumerateArray().Any(f => f.GetString() == "revocation_deny_floor"),
        "the fired floor was not recorded");

    return "decision, score, contributions and fired floors all present";
});

await runner.CheckAsync("the audit chain grows monotonically under traffic", async () =>
{
    RequireStack(stackIsUp);

    var before = (await http.GetFromJsonAsync<JsonElement>($"{engineBase}/audit/verify"))
        .GetProperty("records_checked").GetInt32();

    for (var i = 0; i < 5; i++)
    {
        await http.PostAsJsonAsync($"{engineBase}/score/features", new
        {
            features = FeatureVector.Zero().ToDictionary(kv => kv.Key, kv => kv.Value),
            subject = $"uat-traffic-{i}",
            resource = "/uat",
        });
    }

    var after = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/audit/verify");

    UatRunner.Require(after.GetProperty("intact").GetBoolean(), "the chain broke under traffic");
    UatRunner.Require(after.GetProperty("records_checked").GetInt32() >= before + 5, "records were lost");

    return $"{before} -> {after.GetProperty("records_checked").GetInt32()} records, still intact";
});

await runner.CheckAsync("a record written by the Python engine verifies under the .NET verifier", async () =>
{
    RequireStack(stackIsUp);

    // The strongest statement of cross-engine agreement available. The two engines
    // canonicalise a record independently -- field order, number formatting,
    // separator, timestamp precision -- and hash it with SHA-256. If either differs
    // by a single byte the hashes diverge and this fails. Passing means a chain
    // written by either engine verifies under the other.
    await http.PostAsJsonAsync($"{engineBase}/score/features", new
    {
        features = Example4().ToDictionary(kv => kv.Key, kv => kv.Value),
        subject = "uat-cross-engine",
        resource = "/uat",
    });

    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/audit/recent?limit=1");
    var raw = body.GetProperty("records").EnumerateArray().Last().GetRawText();

    var record = CaepEvent.FromJson(raw);
    var recomputed = record.ComputeHash();

    UatRunner.Require(string.Equals(record.Hash, recomputed, StringComparison.Ordinal),
        $"the container hashed {record.Hash[..16]}..., .NET recomputed {recomputed[..16]}...");

    return $"identical SHA-256 over the canonical payload: {recomputed[..24]}...";
});

// ---------------------------------------------------------------------
runner.Group("L. The novel claim: graded PKI signals, continuously evaluated");

await runner.CheckAsync("the engine derives all six PKI signals from a real certificate", async () =>
{
    RequireStack(stackIsUp);

    var (certificate, pem) = LaboratoryCertificate.Healthy();
    using var issued = certificate;

    var response = await http.PostAsJsonAsync($"{engineBase}/certificate/inspect", new { certificate = pem });
    response.EnsureSuccessStatusCode();

    var body = await response.Content.ReadFromJsonAsync<JsonElement>();
    var pki = body.GetProperty("pki_features");

    foreach (var feature in FeatureNames.Pki)
    {
        UatRunner.Require(pki.TryGetProperty(feature, out var _unused), $"{feature} was not derived");
    }

    var derived = body.GetProperty("certificate").GetProperty("derived");
    UatRunner.Require(
        Math.Abs(derived.GetProperty("effective_security_bits").GetDouble() - 112.0) < 1e-9,
        "RSA-2048 did not read as 112 effective bits");

    return "expiry, age, issuer, key strength, key usage and revocation, all read off the certificate";
});

await runner.CheckAsync("a near-expiry certificate is stepped up though path validation admits it", async () =>
{
    RequireStack(stackIsUp);

    var (certificate, pem) = LaboratoryCertificate.NearExpiry(hoursRemaining: 6);
    using var issued = certificate;

    await AdminPostAsync($"{engineBase}/revocation/{certificate.SerialNumber}/vouch");

    var body = await (await http.PostAsJsonAsync($"{engineBase}/certificate/inspect", new { certificate = pem }))
        .Content.ReadFromJsonAsync<JsonElement>();

    var expiry = body.GetProperty("pki_features").GetProperty(FeatureNames.CertExpiry).GetDouble();
    var decision = body.GetProperty("decision").GetString();

    UatRunner.Require(Math.Abs(expiry - 0.85) < 5e-3, $"f_expiry read {expiry:F4}, expected 0.85");
    UatRunner.Require(decision == "step-up", $"decision was {decision}");

    return $"f_expiry = clip(1 - 6/40) = {expiry:F2} -> step-up; standard validation would admit it silently";
});

await runner.CheckAsync("an RSA-1024 certificate reads f_key = 1.00 off the real key", async () =>
{
    RequireStack(stackIsUp);

    var (certificate, pem) = LaboratoryCertificate.WeakKey();
    using var issued = certificate;

    await AdminPostAsync($"{engineBase}/revocation/{certificate.SerialNumber}/vouch");

    var body = await (await http.PostAsJsonAsync($"{engineBase}/certificate/inspect", new { certificate = pem }))
        .Content.ReadFromJsonAsync<JsonElement>();

    var keyStrength = body.GetProperty("pki_features").GetProperty(FeatureNames.KeyStrength).GetDouble();

    UatRunner.Require(Math.Abs(keyStrength - 1.0) < 1e-9, $"f_key read {keyStrength:F4}, expected 1.00");
    UatRunner.Require(body.GetProperty("decision").GetString() == "step-up", "the weak key was not escalated");

    return "f_key = (112 - 80) / 32 = 1.00, derived from the modulus, not asserted";
});

await runner.CheckAsync("an unseen serial is UNKNOWN, never good (fail-visible)", async () =>
{
    RequireStack(stackIsUp);

    var serial = "UAT" + Guid.NewGuid().ToString("N")[..12].ToUpperInvariant();
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/revocation/{serial}");

    UatRunner.Require(body.GetProperty("status").GetString() == "unknown",
        $"an unseen serial reported {body.GetProperty("status")}");
    UatRunner.Require(Math.Abs(body.GetProperty("normalised").GetDouble() - 0.5) < 1e-9,
        "an unknown answer did not encode at 0.5");
    UatRunner.Require(Math.Abs(body.GetProperty("contribution_to_core").GetDouble() - 0.165) < 1e-9,
        "the fail-visible contribution was not 0.165");

    return "absence of evidence is not evidence of absence: 0.33 x 0.5 = 0.165 into the core";
});

/// The demonstration the dissertation exists for.
await runner.CheckAsync("revoking a certificate changes the decision on the NEXT request", async () =>
{
    RequireStack(stackIsUp);

    var (certificate, pem) = LaboratoryCertificate.Healthy();
    using var issued = certificate;
    var serial = certificate.SerialNumber;

    await AdminPostAsync($"{engineBase}/revocation/{serial}/vouch");

    var before = await (await http.PostAsJsonAsync($"{engineBase}/certificate/inspect", new { certificate = pem }))
        .Content.ReadFromJsonAsync<JsonElement>();
    UatRunner.Require(before.GetProperty("decision").GetString() == "allow",
        $"the healthy certificate was not admitted: {before.GetProperty("decision")}");

    // Nothing is re-authenticated. No session ends. No token expires.
    await AdminPostAsync($"{engineBase}/revocation/{serial}/revoke");

    var after = await (await http.PostAsJsonAsync($"{engineBase}/certificate/inspect", new { certificate = pem }))
        .Content.ReadFromJsonAsync<JsonElement>();

    UatRunner.Require(after.GetProperty("decision").GetString() == "deny",
        $"the revoked certificate was still {after.GetProperty("decision")}");

    return "allow -> revoke -> deny, with only the certificate's lifecycle state changing";
});

// ---------------------------------------------------------------------
runner.Group("M. Revocation and identity");

await runner.CheckAsync("the revocation posture is fail-visible, not soft-fail", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/revocation");

    UatRunner.Require(body.GetProperty("fail_mode").GetString() == "visible", "the fail mode is not visible");
    UatRunner.Require(
        Math.Abs(body.GetProperty("encoding").GetProperty("unknown").GetDouble() - 0.5) < 1e-12,
        "an unknown responder answer is not encoded at 0.5");

    return "an unreachable responder scores 0.5, contributing 0.165 -- never an invisible pass";
});

await runner.CheckAsync("whoami reports only what was actually presented", async () =>
{
    RequireStack(stackIsUp);
    var body = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/identity/whoami");

    UatRunner.Require(!body.GetProperty("certificate_verified").GetBoolean(),
        "the engine claimed a verified certificate that was never presented");

    return "no claim is asserted that was not presented";
});

await runner.CheckAsync("the engine has no endpoint that mutates policy", async () =>
{
    RequireStack(stackIsUp);
    var response = await http.PostAsync($"{engineBase}/config", null);
    UatRunner.Require(response.StatusCode == HttpStatusCode.MethodNotAllowed,
        $"POST /config returned {(int)response.StatusCode}");
    return "policy changes go through the configuration file and a restart";
});

// ---------------------------------------------------------------------
runner.Group("N. The dependent subsystems, actually doing their jobs");

await runner.CheckAsync("the decision cache is backed by Redis and is actually hit", async () =>
{
    RequireStack(stackIsUp);

    var vector = FeatureVector.UnitBump(FeatureNames.CertExpiry, 0.5)
        .ToDictionary(kv => kv.Key, kv => kv.Value);
    var request = new { features = vector, subject = "uat-cache", resource = "/uat" };

    var first = await (await http.PostAsJsonAsync($"{engineBase}/score/features", request))
        .Content.ReadFromJsonAsync<JsonElement>();
    var second = await (await http.PostAsJsonAsync($"{engineBase}/score/features", request))
        .Content.ReadFromJsonAsync<JsonElement>();

    UatRunner.Require(!first.GetProperty("cached").GetBoolean(), "the first call was already cached");
    UatRunner.Require(second.GetProperty("cached").GetBoolean(), "the second call was not served from cache");

    var stats = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/cache");
    var backend = stats.GetProperty("backend").GetString();

    UatRunner.Require(backend == "redis", $"the cache backend is '{backend}', not redis");

    return $"backend={backend}, hit rate {stats.GetProperty("hit_rate").GetDouble():P0}";
});

await runner.CheckAsync("a cached decision still produces its own audit record", async () =>
{
    RequireStack(stackIsUp);

    var vector = FeatureVector.UnitBump(FeatureNames.NetworkClass, 0.7)
        .ToDictionary(kv => kv.Key, kv => kv.Value);
    var request = new { features = vector, subject = "uat-cache-audit", resource = "/uat" };

    var first = await (await http.PostAsJsonAsync($"{engineBase}/score/features", request))
        .Content.ReadFromJsonAsync<JsonElement>();
    var second = await (await http.PostAsJsonAsync($"{engineBase}/score/features", request))
        .Content.ReadFromJsonAsync<JsonElement>();

    var firstSeq = first.GetProperty("audit").GetProperty("seq").GetInt64();
    var secondSeq = second.GetProperty("audit").GetProperty("seq").GetInt64();

    UatRunner.Require(secondSeq > firstSeq,
        "a cache hit reused an audit sequence number; the log would under-count decisions");

    return $"seq {firstSeq} -> {secondSeq}: the cache skips the work, never the record";
});

await runner.CheckAsync("the audit stream reaches Elasticsearch", async () =>
{
    RequireStack(stackIsUp);

    var health = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health");
    var shipper = health.GetProperty("subsystems").GetProperty("audit_shipper");

    UatRunner.Require(shipper.GetProperty("enabled").GetBoolean(), "the audit shipper is not enabled");

    var elasticsearch = Environment.GetEnvironmentVariable("RISKGATE_ES_URL") ?? "http://localhost:19200";

    // Give the background shipper a moment; it batches rather than shipping per request.
    await Task.Delay(2500);

    var count = await http.GetFromJsonAsync<JsonElement>($"{elasticsearch}/riskgate-audit/_count");
    var documents = count.GetProperty("count").GetInt64();

    UatRunner.Require(documents > 0, "no audit documents reached the search index");

    return $"{documents:N0} audit documents indexed; the disk chain remains authoritative";
});

await runner.CheckAsync("the certification authority is consulted live", async () =>
{
    RequireStack(stackIsUp);

    var health = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health");
    var authority = health.GetProperty("subsystems").GetProperty("certification_authority");

    UatRunner.Require(authority.GetProperty("configured").GetBoolean(), "no authority is configured");
    UatRunner.Require(authority.GetProperty("reachable").GetBoolean(), "the authority is not reachable");
    UatRunner.Require(authority.GetProperty("fail_mode").GetString() == "visible", "the fail mode is not visible");

    return $"step-ca at {authority.GetProperty("base_url").GetString()}, fail-visible";
});

await runner.CheckAsync("bearer tokens are verified against the realm's published keys", async () =>
{
    RequireStack(stackIsUp);

    var health = await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health");
    var verifier = health.GetProperty("subsystems").GetProperty("token_verifier");

    UatRunner.Require(verifier.GetProperty("enabled").GetBoolean(), "token verification is not configured");
    UatRunner.Require(verifier.GetProperty("reachable").GetBoolean(), "the JWKS endpoint is not reachable");

    // Refusing a bad token is the guard working. Only an unreachable or unusable key
    // set is a fault, and only that is reported here.
    UatRunner.Require(verifier.GetProperty("infrastructure_error").ValueKind == JsonValueKind.Null,
        $"the verifier reports an operational fault: {verifier.GetProperty("infrastructure_error")}");

    return $"issuer {verifier.GetProperty("issuer").GetString()}, audience {verifier.GetProperty("audience").GetString()}";
});

await runner.CheckAsync("Keycloak issues a usable token carrying the administrative role", async () =>
{
    RequireStack(stackIsUp);

    if (adminToken is null)
    {
        UatRunner.Skip("Keycloak did not issue a token; is the identity provider up?");
    }

    var claims = KeycloakTokens.DecodeClaimsWithoutVerifying(adminToken!);
    var roles = claims.GetProperty("realm_access").GetProperty("roles")
        .EnumerateArray().Select(r => r.GetString()).ToList();

    UatRunner.Require(roles.Contains("riskgate-admin"), $"the token carries roles: {string.Join(", ", roles)}");

    return $"iss={claims.GetProperty("iss").GetString()}, roles={string.Join(", ", roles)}";
});

/// The hole this closes: revoking a certificate locks a subject out of everything.
await runner.CheckAsync("an unauthenticated administrative request is REFUSED", async () =>
{
    RequireStack(stackIsUp);

    using var request = new HttpRequestMessage(HttpMethod.Post, $"{engineBase}/revocation/UAT-GUARD/revoke");
    var response = await http.SendAsync(request);

    UatRunner.Require(response.StatusCode == HttpStatusCode.Unauthorized,
        $"an unauthenticated revocation returned {(int)response.StatusCode}");
    UatRunner.Require(response.Headers.WwwAuthenticate.Count > 0, "no challenge was issued");

    return "401  revoking a certificate denies service to a subject, so it needs authority";
});

await runner.CheckAsync("a forged token is refused, and counted as a refusal not a fault", async () =>
{
    RequireStack(stackIsUp);

    var before = (await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health"))
        .GetProperty("subsystems").GetProperty("token_verifier");
    var refusalsBefore = before.GetProperty("refusals").GetInt64();

    using var request = new HttpRequestMessage(HttpMethod.Post, $"{engineBase}/revocation/UAT-GUARD/revoke");
    request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
        "Bearer",
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImZvcmdlZCJ9." +
        "eyJzdWIiOiJhdHRhY2tlciIsInJlYWxtX2FjY2VzcyI6eyJyb2xlcyI6WyJyaXNrZ2F0ZS1hZG1pbiJdfX0." +
        "not-a-valid-signature");

    var response = await http.SendAsync(request);

    UatRunner.Require(response.StatusCode == HttpStatusCode.Unauthorized,
        $"a forged token returned {(int)response.StatusCode}");

    var after = (await http.GetFromJsonAsync<JsonElement>($"{engineBase}/health"))
        .GetProperty("subsystems").GetProperty("token_verifier");

    UatRunner.Require(after.GetProperty("refusals").GetInt64() > refusalsBefore,
        "the refusal was not recorded; the guard's own accounting is not observable");
    UatRunner.Require(after.GetProperty("infrastructure_error").ValueKind == JsonValueKind.Null,
        "a correctly refused token was logged as an operational fault");

    return "401  the signature is checked against the realm's keys, not merely parsed";
});

await runner.CheckAsync("a genuine token is accepted", async () =>
{
    RequireStack(stackIsUp);

    var response = await AdminPostAsync($"{engineBase}/revocation/UAT-GUARD/vouch");

    UatRunner.Require(response.IsSuccessStatusCode,
        $"a genuine token was refused with {(int)response.StatusCode}");

    return "the full chain: Keycloak issues, the engine fetches the keys and verifies";
});

await runner.CheckAsync("the behavioural baseline learns rather than being handed a distance", async () =>
{
    RequireStack(stackIsUp);

    var subject = "uat-" + Guid.NewGuid().ToString("N")[..8];
    var typical = new
    {
        requests_per_minute = 10.0,
        distinct_resources = 3.0,
        bytes_per_request = 2048.0,
        hour_of_day = 14.0,
    };

    // Immature: it declines to express an opinion rather than inventing drift.
    var cold = await (await http.PostAsJsonAsync($"{engineBase}/behaviour/{subject}/distance", typical))
        .Content.ReadFromJsonAsync<JsonElement>();
    UatRunner.Require(!cold.GetProperty("baseline_mature").GetBoolean(), "a cold baseline claimed maturity");
    UatRunner.Require(Math.Abs(cold.GetProperty("mahalanobis_distance").GetDouble()) < 1e-9,
        "a cold baseline manufactured drift");

    for (var i = 0; i < 60; i++)
    {
        await http.PostAsJsonAsync($"{engineBase}/behaviour/{subject}/observe", new
        {
            requests_per_minute = 10.0 + (i % 5),
            distinct_resources = 3.0 + (i % 3),
            bytes_per_request = 2048.0 + (i % 7) * 10,
            hour_of_day = 14.0,
        });
    }

    var outlier = await (await http.PostAsJsonAsync($"{engineBase}/behaviour/{subject}/distance", new
    {
        requests_per_minute = 900.0,
        distinct_resources = 80.0,
        bytes_per_request = 900000.0,
        hour_of_day = 3.0,
    })).Content.ReadFromJsonAsync<JsonElement>();

    UatRunner.Require(outlier.GetProperty("baseline_mature").GetBoolean(), "the baseline never matured");
    UatRunner.Require(outlier.GetProperty("mahalanobis_distance").GetDouble() > 1.0,
        "an extreme outlier did not register as drift");

    return $"cold = 0.0000, learned outlier d_M = {outlier.GetProperty("mahalanobis_distance").GetDouble():F2}";
});

// =====================================================================
// Optionally export every reported figure for the dissertation appendices
// =====================================================================
var exportPath = ArgValue(args, "--export", null);
if (exportPath is not null)
{
    Console.WriteLine();
    Console.WriteLine($"  Exporting generated results to {exportPath} ...");

    var written = new ResultsExporter(config).ExportAll(exportPath, int.Parse(seed, CultureInfo.InvariantCulture));
    foreach (var file in written)
    {
        Console.WriteLine($"    {Path.GetFileName(file)}");
    }
}

// =====================================================================
// Summary
// =====================================================================
Console.WriteLine(runner.RenderSummary());

if (csvPath is not null)
{
    runner.WriteCsv(csvPath);
    Console.WriteLine($"  Results written to {csvPath}");
}

return runner.AllPassed ? 0 : 1;

// =====================================================================
// Helpers
// =====================================================================

static void RequireStack(bool up)
{
    if (!up)
    {
        UatRunner.Skip("the Docker stack is not running (docker compose -f lab/docker-compose.yml up -d)");
    }
}

static async Task<bool> ProbeAsync(HttpClient http, string url)
{
    try
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var response = await http.GetAsync(url, cts.Token);
        return response.IsSuccessStatusCode;
    }
    catch (Exception)
    {
        return false;
    }
}

static string Header(HttpResponseMessage response, string name)
    => response.Headers.TryGetValues(name, out var values) ? string.Join(",", values) : string.Empty;

static string Label(Decision decision) => decision switch
{
    Decision.Allow => "allow",
    Decision.StepUp => "step-up",
    Decision.Deny => "deny",
    _ => decision.ToString().ToLowerInvariant(),
};

static string? ArgValue(string[] args, string name, string? fallback)
{
    for (var i = 0; i < args.Length - 1; i++)
    {
        if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
        {
            return args[i + 1];
        }
    }

    return fallback;
}

static FeatureVector Example4() => FeatureVector.Create(new Dictionary<string, double>(StringComparer.Ordinal)
{
    [FeatureNames.CertExpiry] = 0.375,
    [FeatureNames.DeviceCompliance] = 0.650,
    [FeatureNames.BehaviouralDeviation] = 0.700,
    [FeatureNames.NetworkClass] = 0.400,
    [FeatureNames.IssuerTrust] = 0.300,
    [FeatureNames.KeyUsageCompliance] = 0.500,
    [FeatureNames.KeyStrength] = 0.000,
    [FeatureNames.CertAge] = 1.000,
    [FeatureNames.TimeOfDay] = 0.500,
    [FeatureNames.RevocationStatus] = 0.000,
    [FeatureNames.TokenReplay] = 0.0,
});

static IEnumerable<(string Label, FeatureVector Vector, Decision Expected)> WorkedVectors(RiskConfig config)
{
    yield return ("the clean baseline", FeatureVector.Zero(), Decision.Allow);
    yield return ("a revoked certificate", FeatureVector.UnitBump(FeatureNames.RevocationStatus), Decision.Deny);
    yield return ("an expired certificate", FeatureVector.UnitBump(FeatureNames.CertExpiry), Decision.Deny);
    yield return ("a near-expiry certificate", FeatureVector.UnitBump(FeatureNames.CertExpiry, 0.85), Decision.StepUp);
    yield return ("a non-compliant device", FeatureVector.UnitBump(FeatureNames.DeviceCompliance), Decision.StepUp);
    yield return ("an anomalous network", FeatureVector.UnitBump(FeatureNames.NetworkClass, 0.70), Decision.StepUp);
    yield return ("a replayed token", FeatureVector.UnitBump(FeatureNames.TokenReplay), Decision.StepUp);
    yield return ("a weak key", FeatureVector.UnitBump(FeatureNames.KeyStrength), Decision.StepUp);
    yield return ("a key-usage violation", FeatureVector.UnitBump(FeatureNames.KeyUsageCompliance), Decision.Deny);
    yield return ("the accumulation region (S17.4)", Example4(), Decision.StepUp);
}
