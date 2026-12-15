using System.Collections.ObjectModel;
using System.Globalization;
using System.Reflection;
using YamlDotNet.RepresentationModel;

namespace RiskGate.Core.Configuration;

/// Loads and validates config/risk_config.yaml  the single source of truth
/// read by both the .NET engine and the containerised Python engine.
/// Validation is fail-fast and total: a configuration that violates a required
/// mathematical relationship (weights summing to one, floors equal to theta + epsilon,
/// epsilon within its admissible bound, the nominal sampling range stopping below the
/// Deny trigger) is rejected at load rather than producing wrong decisions at runtime.
public static class RiskConfigLoader
{
    /// Environment variable that overrides configuration discovery.
    public const string PathEnvironmentVariable = "RISKGATE_CONFIG";

    private const string EmbeddedResourceName = "RiskGate.Core.risk_config.yaml";
    private const double Tolerance = 1e-9;

    private static readonly Lazy<RiskConfig> DefaultInstance = new(() => Load(), isThreadSafe: true);

    /// The process-wide configuration, discovered once and cached. Prefer this
    /// everywhere except tests that deliberately load a mutated configuration.
    public static RiskConfig Default => DefaultInstance.Value;

    /// Resolves the configuration path. Order of precedence:
    ///   - the RISKGATE_CONFIG environment variable;
    ///   - config/risk_config.yaml found by walking up from the entry assembly;
    ///   - config/risk_config.yaml found by walking up from the current directory;
    ///   - the copy embedded in RiskGate.Core (never stale -- it is embedded from the same file at build time).
    public static string? DiscoverPath()
    {
        var fromEnv = Environment.GetEnvironmentVariable(PathEnvironmentVariable);
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            var expanded = Path.GetFullPath(fromEnv);
            if (File.Exists(expanded))
            {
                return expanded;
            }

            throw new RiskConfigException(
                $"{PathEnvironmentVariable} is set to '{fromEnv}' but no file exists there.");
        }

        var seeds = new List<string?>
        {
            Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location),
            Path.GetDirectoryName(Assembly.GetEntryAssembly()?.Location),
            Directory.GetCurrentDirectory(),
            AppContext.BaseDirectory,
        };

        foreach (var seed in seeds.Where(s => !string.IsNullOrEmpty(s)))
        {
            var found = WalkUpFor(seed!, Path.Combine("config", "risk_config.yaml"));
            if (found is not null)
            {
                return found;
            }
        }

        return null;
    }

    private static string? WalkUpFor(string start, string relative)
    {
        var dir = new DirectoryInfo(start);
        for (var depth = 0; dir is not null && depth < 12; depth++, dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate))
            {
                return Path.GetFullPath(candidate);
            }
        }

        return null;
    }

    /// Loads from the discovered path, falling back to the embedded copy.
    public static RiskConfig Load()
    {
        var path = DiscoverPath();
        if (path is not null)
        {
            return LoadFromFile(path);
        }

        using var stream = typeof(RiskConfigLoader).Assembly.GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new RiskConfigException(
                "config/risk_config.yaml was not found on disk and the embedded copy is missing. " +
                $"Set {PathEnvironmentVariable} to the configuration path.");

        using var reader = new StreamReader(stream);
        return LoadFromYaml(reader.ReadToEnd(), $"embedded:{EmbeddedResourceName}");
    }

    public static RiskConfig LoadFromFile(string path)
    {
        if (!File.Exists(path))
        {
            throw new RiskConfigException($"Configuration file not found: {path}");
        }

        return LoadFromYaml(File.ReadAllText(path), Path.GetFullPath(path));
    }

    public static RiskConfig LoadFromYaml(string yaml, string source)
    {
        YamlMappingNode root;
        try
        {
            var stream = new YamlStream();
            stream.Load(new StringReader(yaml));
            if (stream.Documents.Count == 0)
            {
                throw new RiskConfigException($"Configuration at '{source}' is empty.");
            }

            root = (YamlMappingNode)stream.Documents[0].RootNode;
        }
        catch (Exception ex) when (ex is not RiskConfigException)
        {
            throw new RiskConfigException($"Configuration at '{source}' is not valid YAML: {ex.Message}", ex);
        }

        var config = Parse(root, source);
        Validate(config);
        return config;
    }

    // ---------------------------------------------------------------------
    // Parsing
    // ---------------------------------------------------------------------
    private static RiskConfig Parse(YamlMappingNode root, string source)
    {
        var schemaVersion = (int)Scalar(root, "schema_version", 1.0);
        var derivationVersion = (int)Scalar(root, "derivation_version", 13.0);
        var thesisVersion = (int)Scalar(root, "thesis_version", 13.0);

        var thresholdsNode = Map(root, "thresholds");
        var thresholds = new ThresholdConfig(
            Scalar(thresholdsNode, "allow_max"),
            Scalar(thresholdsNode, "stepup_max"),
            Scalar(thresholdsNode, "epsilon"));

        var weightsNode = Map(root, "weights");
        var weights = new ReadOnlyDictionary<string, double>(
            weightsNode.Children.ToDictionary(
                kv => Key(kv.Key),
                kv => ToDouble(kv.Value, $"weights.{Key(kv.Key)}"),
                StringComparer.Ordinal));

        var features = ParseFeatures(Map(root, "features"));
        var floors = ParseFloors(Map(root, "floors"));
        var evaluation = ParseEvaluation(Map(root, "evaluation"));
        var scenarios = ParseScenarios(Sequence(root, "scenarios"));

        var supplementaryNode = OptionalMap(root, "supplementary_scenarios");
        var supplementary = supplementaryNode is null
            ? new SupplementaryScenarioConfig(false, new ReadOnlyCollection<ScenarioDefinition>(Array.Empty<ScenarioDefinition>()))
            : new SupplementaryScenarioConfig(
                Boolean(supplementaryNode, "enabled", false),
                supplementaryNode.Children.TryGetValue(new YamlScalarNode("scenarios"), out var suppNode)
                    ? ParseScenarios((YamlSequenceNode)suppNode)
                    : new ReadOnlyCollection<ScenarioDefinition>(Array.Empty<ScenarioDefinition>()));

        var rbacNode = Map(root, "rbac");
        var rbac = new RbacConfig(
            String(rbacNode, "required_role"),
            Boolean(rbacNode, "role_present_in_every_scenario", true));

        var auditNode = Map(root, "audit");
        var audit = new AuditConfig(
            String(auditNode, "format"),
            String(auditNode, "hash_algorithm"),
            Boolean(auditNode, "chain", true),
            Boolean(auditNode, "emit_contributions", true),
            Boolean(auditNode, "emit_fired_floors", true),
            String(auditNode, "log_path"));

        return new RiskConfig(
            schemaVersion, derivationVersion, thesisVersion, thresholds, weights, features,
            floors, evaluation, scenarios, supplementary, rbac, audit, source);
    }

    private static FeatureConfig ParseFeatures(YamlMappingNode node)
    {
        var expiryReference = Scalar(Map(node, "cert_expiry"), "reference_hours");

        var keyNode = Map(node, "key_strength");
        var algorithmBits = new ReadOnlyDictionary<string, double>(
            Map(keyNode, "algorithm_bits").Children.ToDictionary(
                kv => Key(kv.Key),
                kv => ToDouble(kv.Value, "features.key_strength.algorithm_bits"),
                StringComparer.OrdinalIgnoreCase));
        var keyStrength = new KeyStrengthConfig(
            Scalar(keyNode, "sigma_min"),
            Scalar(keyNode, "sigma_fail"),
            algorithmBits);

        var timeNode = Map(node, "time_of_day");
        var timeOfDay = new TimeOfDayConfig(
            (int)Scalar(timeNode, "business_hours_start"),
            (int)Scalar(timeNode, "business_hours_end"),
            Scalar(timeNode, "normaliser_hours"),
            Scalar(timeNode, "attainable_max"));

        return new FeatureConfig(
            expiryReference,
            keyStrength,
            timeOfDay,
            Levels(node, "issuer_trust"),
            Levels(node, "network_class"),
            Levels(node, "key_usage_compliance"),
            Levels(node, "revocation_status"));
    }

    private static ReadOnlyDictionary<string, double> Levels(YamlMappingNode featuresNode, string feature)
    {
        var levels = Map(Map(featuresNode, feature), "levels");
        return new ReadOnlyDictionary<string, double>(
            levels.Children.ToDictionary(
                kv => Key(kv.Key),
                kv => ToDouble(kv.Value, $"features.{feature}.levels"),
                StringComparer.OrdinalIgnoreCase));
    }

    private static FloorConfig ParseFloors(YamlMappingNode node)
    {
        var tau = Scalar(node, "companion_tau");
        var rules = new List<FloorRule>();

        foreach (var entry in Sequence(node, "rules").Cast<YamlMappingNode>())
        {
            var companion = entry.Children.TryGetValue(new YamlScalarNode("companion"), out var c)
                            && Boolean((YamlMappingNode)c, "required", false);

            rules.Add(new FloorRule(
                String(entry, "name"),
                String(entry, "feature"),
                Scalar(entry, "trigger"),
                Scalar(entry, "floor"),
                ParseEffect(String(entry, "effect")),
                companion,
                entry.Children.TryGetValue(new YamlScalarNode("derivation"), out var d) ? d.ToString() : string.Empty));
        }

        return new FloorConfig(tau, new ReadOnlyCollection<FloorRule>(rules));
    }

    private static FloorEffect ParseEffect(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "deny" => FloorEffect.Deny,
        "stepup" or "step-up" or "step_up" => FloorEffect.StepUp,
        _ => throw new RiskConfigException($"Unknown floor effect '{raw}'. Expected 'deny' or 'stepup'."),
    };

    private static EvaluationConfig ParseEvaluation(YamlMappingNode node)
    {
        var nominal = Sequence(node, "nominal_range");
        if (nominal.Children.Count != 2)
        {
            throw new RiskConfigException("evaluation.nominal_range must have exactly two entries [min, max].");
        }

        var replayNode = Map(node, "replay_study");
        var replay = new ReplayStudyConfig(
            (int)Scalar(replayNode, "trials_per_vector"),
            new ReadOnlyCollection<string>(Sequence(replayNode, "vectors").Select(v => v.ToString()).ToList()));

        var latencyNode = Map(node, "latency_study");
        var latency = new LatencyStudyConfig(
            (int)Scalar(latencyNode, "iterations"),
            (int)Scalar(latencyNode, "warmup_iterations"));

        var nbNode = Map(node, "naive_bayes");
        var naiveBayes = new NaiveBayesConfig(
            (int)Scalar(nbNode, "training_seed"),
            (int)Scalar(nbNode, "training_samples_per_family"),
            Scalar(nbNode, "variance_floor"),
            ParseFeatureSpace(nbNode.Children.TryGetValue(new YamlScalarNode("feature_space"), out var fs)
                ? fs.ToString()
                : "eleven_raw"));

        return new EvaluationConfig(
            (int)Scalar(node, "seed"),
            (int)Scalar(node, "samples_per_repeat"),
            (int)Scalar(node, "repeats"),
            (int)Scalar(node, "bootstrap_resamples"),
            Scalar(node, "confidence_level"),
            ToDouble(nominal.Children[0], "evaluation.nominal_range[0]"),
            ToDouble(nominal.Children[1], "evaluation.nominal_range[1]"),
            Scalar(node, "nominal_design_bound"),
            replay,
            latency,
            naiveBayes);
    }

    private static NaiveBayesFeatureSpace ParseFeatureSpace(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "eleven_raw" or "eleven" or "raw" => NaiveBayesFeatureSpace.ElevenRaw,
        "ten_folded" or "ten" or "folded" => NaiveBayesFeatureSpace.TenFolded,
        _ => throw new RiskConfigException(
            $"Unknown evaluation.naive_bayes.feature_space '{raw}'. Expected 'eleven_raw' or 'ten_folded'."),
    };

    private static ReadOnlyCollection<ScenarioDefinition> ParseScenarios(YamlSequenceNode node)
    {
        var scenarios = new List<ScenarioDefinition>();

        foreach (var entry in node.Cast<YamlMappingNode>())
        {
            var fixedRanges = new Dictionary<string, SamplingRange>(StringComparer.Ordinal);
            if (entry.Children.TryGetValue(new YamlScalarNode("fixed"), out var fixedNode)
                && fixedNode is YamlMappingNode fixedMap)
            {
                foreach (var kv in fixedMap.Children)
                {
                    var feature = Key(kv.Key);
                    if (!FeatureNames.IsKnown(feature))
                    {
                        throw new RiskConfigException(
                            $"Scenario '{String(entry, "name")}' fixes unknown feature '{feature}'.");
                    }

                    var pair = (YamlSequenceNode)kv.Value;
                    if (pair.Children.Count != 2)
                    {
                        throw new RiskConfigException(
                            $"Scenario '{String(entry, "name")}' range for '{feature}' must be [min, max].");
                    }

                    fixedRanges[feature] = new SamplingRange(
                        ToDouble(pair.Children[0], $"{feature}.min"),
                        ToDouble(pair.Children[1], $"{feature}.max"));
                }
            }

            scenarios.Add(new ScenarioDefinition(
                String(entry, "id"),
                String(entry, "name"),
                ParseDecision(String(entry, "expected")),
                entry.Children.TryGetValue(new YamlScalarNode("exercises"), out var ex) ? ex.ToString() : string.Empty,
                new ReadOnlyDictionary<string, SamplingRange>(fixedRanges)));
        }

        return new ReadOnlyCollection<ScenarioDefinition>(scenarios);
    }

    private static Decision ParseDecision(string raw) => raw.Trim().ToLowerInvariant() switch
    {
        "allow" => Decision.Allow,
        "stepup" or "step-up" or "step_up" => Decision.StepUp,
        "deny" => Decision.Deny,
        _ => throw new RiskConfigException($"Unknown expected decision '{raw}'."),
    };

    // ---------------------------------------------------------------------
    // Validation -- every check corresponds to a required relationship
    // ---------------------------------------------------------------------
    private static void Validate(RiskConfig c)
    {
        var t = c.Thresholds;

        // The weights must form a convex combination: non-negative, summing to one.
        //
        // The token_replay check comes FIRST, before the arity check. Declaring a
        // weight for replay is a specific, likely and recoverable mistake, and
        // "token_replay must not carry a weight, it is folded into behaviour" is a
        // far more useful diagnostic than "expected exactly 10 weighted features, found 11".
        if (c.Weights.ContainsKey(FeatureNames.TokenReplay))
        {
            throw new RiskConfigException(
                "token_replay must NOT carry a weight -- it is folded into behavioural_deviation instead.");
        }

        if (c.Weights.Count != 10)
        {
            throw new RiskConfigException(
                $"Expected exactly 10 weighted features; found {c.Weights.Count}.");
        }

        foreach (var (name, w) in c.Weights)
        {
            if (!FeatureNames.IsKnown(name))
            {
                throw new RiskConfigException($"Weight declared for unknown feature '{name}'.");
            }

            if (w < 0.0)
            {
                throw new RiskConfigException($"Weight for '{name}' is negative ({w}); weights must satisfy w_i >= 0.");
            }
        }

        var sum = c.Weights.Values.Sum();
        if (Math.Abs(sum - 1.0) > 1e-9)
        {
            throw new RiskConfigException(
                FormattableString.Invariant($"Weights sum to {sum:R}, not 1."));
        }

        // Ordering: every weighted feature must be present exactly once.
        foreach (var f in FeatureNames.Weighted)
        {
            if (!c.Weights.ContainsKey(f))
            {
                throw new RiskConfigException($"Missing weight for '{f}'.");
            }
        }

        // Band ordering and the admissible range for epsilon.
        if (!(t.ThetaLow > 0.0 && t.ThetaLow < t.ThetaHigh && t.ThetaHigh < 1.0))
        {
            throw new RiskConfigException(
                FormattableString.Invariant(
                    $"Thresholds must satisfy 0 < theta_low ({t.ThetaLow}) < theta_high ({t.ThetaHigh}) < 1."));
        }

        if (t.Epsilon <= 0.0)
        {
            throw new RiskConfigException("epsilon must be > 0.");
        }

        if (t.Epsilon > t.EpsilonUpperBound + Tolerance)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"epsilon = {t.Epsilon} exceeds min(theta_high - theta_low, 1 - theta_high) = {t.EpsilonUpperBound}."));
        }

        // No single feature may reach Deny authority through the linear core alone --
        // that is reserved for the override floors.
        if (c.MaxWeight >= t.ThetaHigh)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"max_j w_j = {c.MaxWeight} must be < theta_high = {t.ThetaHigh}."));
        }

        // Floor values have no independent freedom: they are fixed at theta + epsilon.
        if (c.Floors.Rules.Count != 9)
        {
            throw new RiskConfigException(
                $"Expected exactly 9 floor rules; found {c.Floors.Rules.Count}.");
        }

        if (c.Floors.DenyRuleCount != 3 || c.Floors.StepUpRuleCount != 6)
        {
            throw new RiskConfigException(
                $"Expected 3 Deny and 6 Step-up floors; found {c.Floors.DenyRuleCount} and {c.Floors.StepUpRuleCount}.");
        }

        foreach (var rule in c.Floors.Rules)
        {
            if (!FeatureNames.IsKnown(rule.Feature))
            {
                throw new RiskConfigException($"Floor '{rule.Name}' reads unknown feature '{rule.Feature}'.");
            }

            var expected = rule.Effect == FloorEffect.Deny ? t.DenyFloorValue : t.StepUpFloorValue;
            if (Math.Abs(rule.Floor - expected) > 1e-9)
            {
                throw new RiskConfigException(FormattableString.Invariant(
                    $"Floor '{rule.Name}' is {rule.Floor}, but {rule.Effect} floors must equal theta + epsilon = {expected} -- floor values have no independent freedom."));
            }

            if (rule.Trigger <= 0.0 || rule.Trigger > 1.0)
            {
                throw new RiskConfigException(FormattableString.Invariant(
                    $"Floor '{rule.Name}' trigger {rule.Trigger} must lie in (0, 1]."));
            }

            // A Deny floor represents a definitive failure -- it fires only at unity.
            if (rule.Effect == FloorEffect.Deny && Math.Abs(rule.Trigger - 1.0) > 1e-9)
            {
                throw new RiskConfigException(FormattableString.Invariant(
                    $"Deny floor '{rule.Name}' triggers at {rule.Trigger}; Deny rules fire only at f = 1.0."));
            }
        }

        // Exactly one two-clause predicate is allowed, and it must be the issuer conjunction.
        var companionRules = c.Floors.Rules.Where(r => r.RequiresCompanion).ToList();
        if (companionRules.Count != 1 || companionRules[0].Feature != FeatureNames.IssuerTrust)
        {
            throw new RiskConfigException(
                "Exactly one floor rule may require a companion signal, and it must be the issuer conjunction.");
        }

        // tau's upper bracket: tau <= the smallest single-feature step-up trigger.
        var smallestStepUpTrigger = c.Floors.Rules
            .Where(r => r.Effect == FloorEffect.StepUp && !r.RequiresCompanion)
            .Min(r => r.Trigger);
        if (c.Floors.CompanionTau > smallestStepUpTrigger + Tolerance)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"tau = {c.Floors.CompanionTau} exceeds the smallest single-feature step-up trigger {smallestStepUpTrigger}; the conjunction could then fire on a request no single feature would escalate."));
        }

        // Expiry carries exactly two floors -- a step-up floor and a deny floor.
        var expiryRules = c.FloorsReading(FeatureNames.CertExpiry);
        if (expiryRules.Count != 2 ||
            expiryRules.Count(r => r.Effect == FloorEffect.Deny) != 1 ||
            expiryRules.Count(r => r.Effect == FloorEffect.StepUp) != 1)
        {
            throw new RiskConfigException(
                "cert_expiry must carry exactly two floors: a Step-up at f >= 0.4 and a Deny at f = 1.0.");
        }

        // The issuer ladder must leave f_issuer >= 0.5 reachable only via `unknown`.
        var issuerAtOrAboveHalf = c.Features.IssuerTrustLevels
            .Where(kv => kv.Value >= 0.5)
            .Select(kv => kv.Key)
            .ToList();
        if (issuerAtOrAboveHalf.Count != 1 || !issuerAtOrAboveHalf[0].Equals("unknown", StringComparison.OrdinalIgnoreCase))
        {
            throw new RiskConfigException(
                "f_issuer >= 0.5 must be reachable only through the 'unknown' category.");
        }

        // The network ladder must straddle the step-up trigger.
        var networkTrigger = c.Floors["network_stepup_floor"].Trigger;
        if (!(c.Features.NetworkClassLevels["remote"] < networkTrigger &&
              c.Features.NetworkClassLevels["public"] > networkTrigger))
        {
            throw new RiskConfigException(
                "The network ladder must place 'remote' below and 'public' above the network step-up trigger.");
        }

        // The key-strength deficit needs a positive span.
        if (c.Features.KeyStrength.Span <= 0.0)
        {
            throw new RiskConfigException("features.key_strength requires sigma_min > sigma_fail.");
        }

        // q_ref is solved, not chosen: f(24) must equal the expiry step-up trigger.
        var expiryStepUpTrigger = c.Floors["expiry_stepup_floor"].Trigger;
        var fAt24 = 1.0 - (24.0 / c.Features.ExpiryReferenceHours);
        if (Math.Abs(fAt24 - expiryStepUpTrigger) > 1e-9)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"q_ref = {c.Features.ExpiryReferenceHours} h gives f(24 h) = {fAt24}, but the expiry step-up trigger is {expiryStepUpTrigger}. q_ref is solved from f(24) = trigger."));
        }

        // Scenario set: exactly seven families, one per behaviour.
        if (c.Scenarios.Count != 7)
        {
            throw new RiskConfigException(
                $"Expected exactly 7 scenario families; found {c.Scenarios.Count}.");
        }

        if (c.Scenarios.Count(s => s.Expected == Decision.Allow) != 1 ||
            c.Scenarios.Count(s => s.Expected == Decision.Deny) != 1 ||
            c.Scenarios.Count(s => s.Expected == Decision.StepUp) != 5)
        {
            throw new RiskConfigException(
                "The scenario mix must be 1 Allow, 1 Deny and 5 Step-up.");
        }

        foreach (var s in c.Scenarios.Concat(c.SupplementaryScenarios.Scenarios))
        {
            foreach (var (feature, range) in s.Fixed)
            {
                if (range.Min > range.Max)
                {
                    throw new RiskConfigException(
                        $"Scenario '{s.Name}' range for '{feature}' is inverted: {range}.");
                }

                if (range.Min < 0.0 || range.Max > 1.0)
                {
                    throw new RiskConfigException(
                        $"Scenario '{s.Name}' range for '{feature}' leaves [0, 1]: {range}.");
                }
            }
        }

        // Rule O8: a Step-up family must not be able to draw a sample that trips a Deny floor.
        ValidateStepUpFamilyRangesCannotReachADenyFloor(c);

        // Protocol constants must be usable.
        var e = c.Evaluation;
        if (e.SamplesPerRepeat <= 0 || e.Repeats <= 0 || e.BootstrapResamples <= 0)
        {
            throw new RiskConfigException("evaluation sample counts, repeats and resamples must all be positive.");
        }

        if (!(e.NominalMin >= 0.0 && e.NominalMax > e.NominalMin && e.NominalMax <= 1.0))
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"evaluation.nominal_range {e.NominalMin}..{e.NominalMax} must satisfy 0 <= min < max <= 1."));
        }

        // The design condition on nominal traffic: it must sit below the smallest score
        // any floor-free request could reach.
        var designBound = c.Thresholds.ThetaLow * (1.0 - c.MaxWeight);
        if (Math.Abs(designBound - e.NominalDesignBound) > 1e-9)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"evaluation.nominal_design_bound is {e.NominalDesignBound} but theta_low * (1 - max w_j) = {designBound}."));
        }

        // The nominal band must not itself trip any floor, or the valid-baseline family
        // would not reliably resolve to Allow.
        var smallestTrigger = c.Floors.Rules.Min(r => r.Trigger);
        if (e.NominalMax >= smallestTrigger)
        {
            throw new RiskConfigException(FormattableString.Invariant(
                $"The nominal upper bound {e.NominalMax} reaches the smallest floor trigger {smallestTrigger}; the valid_baseline family could then escalate."));
        }

        if (e.ReplayStudy.TrialsPerVector <= 0 || e.ReplayStudy.Vectors.Count == 0)
        {
            throw new RiskConfigException("evaluation.replay_study requires positive trials and at least one vector.");
        }

        if (e.ReplayStudy.Vectors.Distinct(StringComparer.Ordinal).Count() != e.ReplayStudy.Vectors.Count)
        {
            throw new RiskConfigException("evaluation.replay_study.vectors must be distinct.");
        }
    }

    /// Rule O8: a family whose expected verdict is Step-up must not be able to
    /// draw a sample that trips a Deny floor. This makes the family's expected verdict a
    /// property of the configuration rather than an accident of the generator being half-open.
    private static void ValidateStepUpFamilyRangesCannotReachADenyFloor(RiskConfig c)
    {
        var denyRules = c.Floors.Rules.Where(r => r.Effect == FloorEffect.Deny).ToList();

        foreach (var scenario in c.Scenarios.Where(s => s.Expected == Decision.StepUp))
        {
            foreach (var rule in denyRules)
            {
                if (!scenario.Fixed.TryGetValue(rule.Feature, out var range))
                {
                    // Unlisted features are drawn from the nominal band, which cannot reach any trigger.
                    continue;
                }

                if (range.Max >= rule.Trigger)
                {
                    throw new RiskConfigException(FormattableString.Invariant(
                        $"Scenario '{scenario.Name}' expects Step-up but samples '{rule.Feature}' up to {range.Max}, which reaches the Deny trigger {rule.Trigger} of '{rule.Name}'. Tighten the range (rule O8)."));
                }
            }
        }
    }

    // ---------------------------------------------------------------------
    // YAML helpers
    // ---------------------------------------------------------------------
    private static string Key(YamlNode node) => ((YamlScalarNode)node).Value ?? string.Empty;

    private static YamlMappingNode Map(YamlMappingNode parent, string key)
        => OptionalMap(parent, key)
           ?? throw new RiskConfigException($"Configuration is missing the required '{key}' section.");

    private static YamlMappingNode? OptionalMap(YamlMappingNode parent, string key)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node) && node is YamlMappingNode m ? m : null;

    private static YamlSequenceNode Sequence(YamlMappingNode parent, string key)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node) && node is YamlSequenceNode s
            ? s
            : throw new RiskConfigException($"Configuration is missing the required '{key}' list.");

    private static string String(YamlMappingNode parent, string key)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node)
            ? node.ToString()
            : throw new RiskConfigException($"Configuration is missing the required '{key}' value.");

    private static bool Boolean(YamlMappingNode parent, string key, bool fallback)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node)
            ? bool.Parse(node.ToString())
            : fallback;

    private static double Scalar(YamlMappingNode parent, string key)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node)
            ? ToDouble(node, key)
            : throw new RiskConfigException($"Configuration is missing the required '{key}' value.");

    private static double Scalar(YamlMappingNode parent, string key, double fallback)
        => parent.Children.TryGetValue(new YamlScalarNode(key), out var node) ? ToDouble(node, key) : fallback;

    private static double ToDouble(YamlNode node, string context)
    {
        var raw = node.ToString();
        if (double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out var value))
        {
            return value;
        }

        throw new RiskConfigException($"Value '{raw}' for '{context}' is not a number.");
    }
}
