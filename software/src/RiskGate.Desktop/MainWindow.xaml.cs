using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using RiskGate.Core.Configuration;
using RiskGate.Core.Evaluation;
using RiskGate.Core.Features;
using RiskGate.Core.Scoring;
using RiskGate.Core.Verification;

namespace RiskGate.Desktop;

/// The client's single window. Six views over the artefact: stack lifecycle,
/// evaluation, the scenario explorer, ablation, derivation verification and audit.
public partial class MainWindow : Window
{
    private readonly RiskConfig _config;
    private readonly DockerStackController _docker;
    private readonly EngineClient _engine;
    private readonly string _repositoryRoot;

    private readonly Dictionary<string, Slider> _sliders = new(StringComparer.Ordinal);
    private VerificationReport? _lastVerification;
    private bool _suppressSliderEvents;

    // Guards against out-of-order scoring replies while a slider is being dragged.
    // See ScoreCurrentVectorAsync.
    private CancellationTokenSource? _scoreCts;
    private int _scoreGeneration;

    // The engine lamp polls rather than sampling once at startup. The stack takes
    // tens of seconds to become healthy, and a container can restart underneath a
    // running client, so a single probe at Loaded reports whatever happened to be
    // true in that instant and then stays wrong -- showing "NOT reachable, start
    // the stack" against an engine that is up and answering. Five seconds is short
    // enough that the lamp tracks reality and long enough to cost nothing.
    private readonly DispatcherTimer _engineWatch = new() { Interval = TimeSpan.FromSeconds(5) };
    private int _engineProbeInFlight;

    public MainWindow()
    {
        InitializeComponent();

        _repositoryRoot = DockerStackController.DiscoverRepositoryRoot();
        _docker = new DockerStackController(_repositoryRoot);

        try
        {
            _config = RiskConfigLoader.Default;
        }
        catch (RiskConfigException ex)
        {
            // A configuration that fails validation is not something to work around:
            // it means the shipped artefact would be scoring with a policy that
            // violates a required invariant. Say so plainly and stop.
            MessageBox.Show(
                $"The configuration could not be loaded:\n\n{ex.Message}",
                "RiskGate -- configuration error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);

            Application.Current.Shutdown();
            throw;
        }

        var engineUrl = Environment.GetEnvironmentVariable("RISKGATE_ENGINE_URL") ?? "http://localhost:18000";
        _engine = new EngineClient(engineUrl, _config);

        ConfigSourceText.Text = $"config: {_config.Source}";

        BuildScenarioPresets();
        BuildFeatureSliders();

        _engineWatch.Tick += async (_, _) => await RefreshEngineStatusAsync();

        Loaded += async (_, _) =>
        {
            await RefreshEngineStatusAsync();
            _engineWatch.Start();
        };

        Closed += (_, _) =>
        {
            _engineWatch.Stop();
            _engine.Dispose();
        };
    }

    // =================================================================
    // Stack
    // =================================================================

    private async void OnStackUp(object sender, RoutedEventArgs e)
        => await RunDockerAsync("Starting the stack", StackOutput,
            progress => _docker.UpAsync(progress));

    private async void OnStackDown(object sender, RoutedEventArgs e)
        => await RunDockerAsync("Stopping the stack", StackOutput,
            progress => _docker.DownAsync(progress));

    private async void OnStackStatus(object sender, RoutedEventArgs e)
        => await RunDockerAsync("Querying service status", StackOutput,
            progress => _docker.StatusAsync(progress));

    private async void OnRunPytest(object sender, RoutedEventArgs e)
        => await RunDockerAsync("Running the containerised pytest suite", StackOutput,
            progress => _docker.RunPytestAsync(progress));

    private async void OnEngineHealth(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Asking the engine for its health", async () =>
        {
            var health = await _engine.HealthAsync();
            if (health is null)
            {
                StackOutput.Text =
                    $"The Policy Engine at {_engine.BaseUrl} is not reachable.{Environment.NewLine}" +
                    $"{Environment.NewLine}Start the stack, or set RISKGATE_ENGINE_URL if it is published elsewhere.";
                return;
            }

            var config = await _engine.ConfigAsync();
            var sb = new StringBuilder();
            sb.AppendLine("Policy Engine health");
            sb.AppendLine("--------------------");
            sb.AppendLine(JsonSerializer.Serialize(health, new JsonSerializerOptions { WriteIndented = true }));

            if (config is not null)
            {
                sb.AppendLine();
                sb.AppendLine("Loaded configuration");
                sb.AppendLine("--------------------");
                sb.AppendLine(JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true }));
            }

            StackOutput.Text = sb.ToString();
        });

        await RefreshEngineStatusAsync();
    }

    // =================================================================
    // Evaluation
    // =================================================================

    private async void OnRunEvaluation(object sender, RoutedEventArgs e)
    {
        var (repeats, samples, label) = SelectedCorpusSize();
        var seed = ParsedSeed();

        await WithBusyAsync($"Running the evaluation ({label})", async () =>
        {
            var report = await Task.Run(() => new EvaluationHarness(_config).Run(seed, repeats, samples));

            var sb = new StringBuilder();
            sb.AppendLine("Table 6 -- per-scenario decisions");
            sb.AppendLine();
            sb.AppendLine(EvaluationHarness.RenderPerScenarioTable(report));
            sb.AppendLine();
            sb.AppendLine("Table 7 -- headline accuracy");
            sb.AppendLine();
            sb.AppendLine(EvaluationHarness.RenderHeadlineTable(report));
            sb.AppendLine();
            sb.AppendLine("Per-family accuracy");
            sb.AppendLine();
            sb.AppendLine("  family                  weighted   naive Bayes   NB (uniform prior)");
            sb.AppendLine("  --------------------------------------------------------------------");

            for (var i = 0; i < report.Weighted.Families.Count; i++)
            {
                var w = report.Weighted.Families[i];
                var nb = report.NaiveBayes.Families[i];
                var nbu = report.NaiveBayesUniformPrior.Families[i];

                sb.AppendLine(FormattableString.Invariant(
                    $"  {w.ScenarioName,-22} {w.Accuracy * 100,8:F2}%  {nb.Accuracy * 100,11:F2}%  {nbu.Accuracy * 100,18:F2}%"));
            }

            sb.AppendLine();
            sb.AppendLine("  Confusion matrix -- weighted model");
            sb.AppendLine();
            sb.AppendLine(report.Weighted.Confusion.Render());

            EvaluationOutput.Text = sb.ToString();
        });
    }

    private async void OnRunReplay(object sender, RoutedEventArgs e)
    {
        // Read the seed HERE, on the UI thread. ParsedSeed() reads SeedBox.Text, and a
        // WPF control may only be touched by the thread that owns it -- calling it from
        // inside the Task.Run below threw "The calling thread cannot access this object
        // because a different thread owns it" and failed the study outright.
        var seed = ParsedSeed();

        await WithBusyAsync("Running the 600-trial replay study", async () =>
        {
            var result = await Task.Run(() => new ReplayStudy(_config).Run(seed));

            var sb = new StringBuilder();
            sb.AppendLine("Token-replay study");
            sb.AppendLine();
            sb.AppendLine(result.Render());
            sb.AppendLine();
            sb.AppendLine("  A replay cannot land in Allow. f_replay = 1 forces f_behav = 1 >= 0.95 through");
            sb.AppendLine("  the replay fold, which fires the behavioural step-up floor, so Φ >= 0.31 and");
            sb.AppendLine("  therefore S >= 0.31 > θ_low. These are not sample statistics: the monotone");
            sb.AppendLine("  floor construction makes them certainties for ANY values of the other ten");
            sb.AppendLine("  features. The three vectors differ in the regime those ten are drawn from,");
            sb.AppendLine("  which is what makes them independent tests rather than one experiment thrice.");

            EvaluationOutput.Text = sb.ToString();
        });
    }

    private async void OnRunLatency(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Measuring latency", async () =>
        {
            var results = await Task.Run(() => new LatencyStudy(_config).RunAll());
            EvaluationOutput.Text = LatencyStudy.Render(results);
        });
    }

    // =================================================================
    // Scenario explorer
    // =================================================================

    private void BuildScenarioPresets()
    {
        ScenarioPresetBox.Items.Add(" custom ");
        foreach (var scenario in _config.Scenarios)
        {
            ScenarioPresetBox.Items.Add($"{scenario.Id}  {scenario.Name}  (expects {Label(scenario.Expected)})");
        }

        ScenarioPresetBox.Items.Add("Accumulation region (no single floor fires)");
        ScenarioPresetBox.SelectedIndex = 0;
    }

    private void BuildFeatureSliders()
    {
        foreach (var feature in FeatureNames.All)
        {
            var panel = new StackPanel { Margin = new Thickness(0, 0, 8, 14) };

            var weight = _config.WeightOf(feature);
            var header = new TextBlock
            {
                Text = weight > 0
                    ? FormattableString.Invariant($"{feature}   (w = {weight:F2})")
                    : $"{feature}   (no weight -- folded into behavioural deviation)",
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
            };

            var valueText = new TextBlock
            {
                Text = "0.000",
                FontSize = 11,
                Foreground = (Brush)FindResource("InkMuted"),
                Margin = new Thickness(0, 1, 0, 3),
            };

            var slider = new Slider
            {
                Minimum = 0.0,
                Maximum = 1.0,
                Value = 0.0,
                TickFrequency = 0.05,
                IsSnapToTickEnabled = false,
                SmallChange = 0.01,
                LargeChange = 0.1,
            };

            // Mark every floor trigger that reads this feature, so the slider shows
            // where the decision will change rather than making the user hunt for it.
            var triggers = _config.FloorsReading(feature);
            if (triggers.Count > 0)
            {
                slider.Ticks = new System.Windows.Media.DoubleCollection(triggers.Select(t => t.Trigger));
                slider.TickPlacement = System.Windows.Controls.Primitives.TickPlacement.BottomRight;

                valueText.Text = FormattableString.Invariant(
                    $"0.000    triggers at {string.Join(", ", triggers.Select(t => t.Trigger.ToString("0.##", CultureInfo.InvariantCulture)))}");
            }

            slider.ValueChanged += async (_, _) =>
            {
                var suffix = triggers.Count > 0
                    ? FormattableString.Invariant(
                        $"    triggers at {string.Join(", ", triggers.Select(t => t.Trigger.ToString("0.##", CultureInfo.InvariantCulture)))}")
                    : string.Empty;

                valueText.Text = FormattableString.Invariant($"{slider.Value:F3}{suffix}");

                if (!_suppressSliderEvents)
                {
                    ScenarioPresetBox.SelectedIndex = 0;
                    await ScoreCurrentVectorAsync();
                }
            };

            panel.Children.Add(header);
            panel.Children.Add(valueText);
            panel.Children.Add(slider);

            _sliders[feature] = slider;
            FeatureSliders.Items.Add(panel);
        }
    }

    private async void OnScenarioPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (ScenarioPresetBox.SelectedIndex <= 0 || _sliders.Count == 0)
        {
            return;
        }

        _suppressSliderEvents = true;
        try
        {
            foreach (var slider in _sliders.Values)
            {
                slider.Value = 0.0;
            }

            var index = ScenarioPresetBox.SelectedIndex - 1;

            if (index < _config.Scenarios.Count)
            {
                foreach (var (feature, range) in _config.Scenarios[index].Fixed)
                {
                    _sliders[feature].Value = range.Max;
                }
            }
            else
            {
                // The accumulation region: every rule says fine, the aggregate says
                // check again.
                foreach (var (feature, value) in new (string, double)[]
                         {
                             (FeatureNames.CertExpiry, 0.375),
                             (FeatureNames.DeviceCompliance, 0.650),
                             (FeatureNames.BehaviouralDeviation, 0.700),
                             (FeatureNames.NetworkClass, 0.400),
                             (FeatureNames.IssuerTrust, 0.300),
                             (FeatureNames.KeyUsageCompliance, 0.500),
                             (FeatureNames.CertAge, 1.000),
                             (FeatureNames.TimeOfDay, 0.500),
                         })
                {
                    _sliders[feature].Value = value;
                }
            }
        }
        finally
        {
            _suppressSliderEvents = false;
        }

        await ScoreCurrentVectorAsync();
    }

    /// Score the current slider positions and display the result.
    /// Dragging a slider raises ValueChanged many times a second, and each one starts
    /// an HTTP round trip. Without the guards below those replies race: a reply for an
    /// earlier slider position can arrive after a later one and overwrite it, leaving
    /// the screen showing a decision that does not belong to the sliders the user is
    /// looking at. For an artefact whose entire claim is that a displayed decision is
    /// traceable to the features that produced it, that is not a cosmetic problem.
    /// Two guards, because either alone leaves a gap. Cancellation stops the superseded
    /// request; the generation counter discards any reply that still arrives, since a
    /// response already in flight cannot be recalled.
    private async Task ScoreCurrentVectorAsync()
    {
        var generation = Interlocked.Increment(ref _scoreGeneration);

        var superseded = _scoreCts;
        var cts = new CancellationTokenSource();
        _scoreCts = cts;

        if (superseded is not null)
        {
            superseded.Cancel();
            superseded.Dispose();
        }

        var values = _sliders.ToDictionary(kv => kv.Key, kv => kv.Value.Value, StringComparer.Ordinal);
        var vector = FeatureVector.Create(values);

        try
        {
            var result = await _engine.ScoreAsync(vector, cts.Token);

            if (generation == Volatile.Read(ref _scoreGeneration))
            {
                RenderDecision(result);
            }
        }
        catch (OperationCanceledException)
        {
            // The user moved on. Nothing to show and nothing wrong.
        }
    }

    private void RenderDecision(DesktopScore result)
    {
        DecisionText.Text = Label(result.Decision).ToUpperInvariant();
        DecisionText.Foreground = (Brush)FindResource(result.Decision switch
        {
            Decision.Allow => "AllowBrush",
            Decision.StepUp => "StepUpBrush",
            _ => "DenyBrush",
        });

        ScoreText.Text = FormattableString.Invariant(
            $"S = {result.CompositeScore:F5}     S_lin = {result.LinearScore:F5}     Φ = {result.FloorValue:F2}");

        OriginText.Text = result.Origin == ScoreOrigin.Engine
            ? $"decided by the Policy Engine at {_engine.BaseUrl}"
            : "⚠ the engine was unreachable -- decided by the LOCAL model, shown for continuity only";

        OriginText.Foreground = result.Origin == ScoreOrigin.Engine
            ? (Brush)FindResource("InkMuted")
            : (Brush)FindResource("DenyBrush");

        var sb = new StringBuilder();
        sb.AppendLine("Stage 1  linear core");
        sb.AppendLine();

        foreach (var feature in FeatureNames.Weighted)
        {
            var contribution = result.Contributions.TryGetValue(feature, out var c) ? c : 0.0;
            var bar = new string('█', (int)Math.Round(contribution * 120));
            sb.AppendLine(FormattableString.Invariant(
                $"  {feature,-24} w={_config.WeightOf(feature):F2}  ->  {contribution:F5}  {bar}"));
        }

        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant($"  S_lin = {result.LinearScore:F5}"));
        sb.AppendLine();
        sb.AppendLine("Stage 2  override floors");
        sb.AppendLine();

        if (result.FiredFloors.Count == 0)
        {
            sb.AppendLine("  No floor fired. Φ = 0, so S = S_lin exactly:");
            sb.AppendLine("  on nominal traffic the score is the auditable weighted sum, with no hidden floor.");
        }
        else
        {
            foreach (var floor in result.FiredFloors)
            {
                var rule = _config.Floors.Rules.First(r => r.Name == floor);
                sb.AppendLine(FormattableString.Invariant(
                    $"  {rule.Name,-34} {rule.Feature} >= {rule.Trigger:F2}  ->  Φ = {rule.Floor:F2}  [{rule.Effect}]"));
            }

            sb.AppendLine();
            sb.AppendLine(FormattableString.Invariant(
                $"  Φ = max of the fired floors = {result.FloorValue:F2}"));
            sb.AppendLine(FormattableString.Invariant(
                $"  S = clip(max(S_lin, Φ)) = {result.CompositeScore:F5}"));
            sb.AppendLine();
            sb.AppendLine($"  The core alone would have returned: {Label(result.CoreOnlyDecision).ToUpperInvariant()}");

            if (result.CoreOnlyDecision != result.Decision)
            {
                sb.AppendLine("  The floor was decisive -- the linear core alone would not have reached this verdict.");
            }
        }

        sb.AppendLine();
        sb.AppendLine(FormattableString.Invariant(
            $"Bands:  Allow ≤ {_config.Thresholds.ThetaLow:F2}  <  Step-up ≤ {_config.Thresholds.ThetaHigh:F2}  <  Deny"));

        ScenarioOutput.Text = sb.ToString();
    }

    // =================================================================
    // PKI signals -- the novel claim, made visible
    // =================================================================

    private string? _lastInspectedSerial;

    private async void OnInspectHealthy(object sender, RoutedEventArgs e)
        => await InspectAsync(
            "A healthy RSA-2048 client certificate",
            "Nothing wrong with it. Expected: allow.",
            DesktopCertificates.Healthy);

    private async void OnInspectNearExpiry(object sender, RoutedEventArgs e)
        => await InspectAsync(
            "A NEAR-EXPIRY certificate, valid in every other respect",
            "Six hours from expiry. No TLS stack anywhere objects to this.",
            () => DesktopCertificates.NearExpiry(hoursRemaining: 6));

    private async void OnInspectWeakKey(object sender, RoutedEventArgs e)
        => await InspectAsync(
            "An RSA-1024 certificate, valid in every other respect",
            "80 effective bits against a policy minimum of 112.",
            DesktopCertificates.WeakKey);

    private async Task InspectAsync(string title, string note, Func<(string Serial, string Pem)> issue)
    {
        await WithBusyAsync("Reading the six PKI signals off a real certificate", async () =>
        {
            var (serial, pem) = issue();
            _lastInspectedSerial = serial;
            SerialText.Text = $"serial {serial}";

            var body = await _engine.InspectCertificateAsync(pem);
            if (body is null)
            {
                PkiOutput.Text =
                    $"The Policy Engine at {_engine.BaseUrl} is not reachable.{Environment.NewLine}" +
                    "Start the stack from the Stack tab.";
                return;
            }

            PkiOutput.Text = RenderInspection(title, note, body.Value);
        });
    }

    private string RenderInspection(string title, string note, JsonElement body)
    {
        var sb = new StringBuilder();
        sb.AppendLine(title);
        sb.AppendLine(new string('=', Math.Max(title.Length, 60)));
        sb.AppendLine(note);
        sb.AppendLine();

        var certificate = body.GetProperty("certificate");
        sb.AppendLine("What was presented");
        sb.AppendLine($"  subject   : {certificate.GetProperty("subject").GetString()}");
        sb.AppendLine($"  issuer    : {certificate.GetProperty("issuer").GetString()}");
        sb.AppendLine($"  serial    : {certificate.GetProperty("serial").GetString()}");
        sb.AppendLine($"  not after : {certificate.GetProperty("not_after").GetString()}");
        sb.AppendLine($"  key       : {certificate.GetProperty("public_key_algorithm").GetString()}");
        sb.AppendLine();

        sb.AppendLine("Standard path validation would say: VALID");
        sb.AppendLine("  It chains, it is inside its window, it is not revoked. There is");
        sb.AppendLine("  nothing further a binary handshake check can express.");
        sb.AppendLine();

        sb.AppendLine("The six signals RiskGate read off it");
        var pki = body.GetProperty("pki_features");
        foreach (var feature in FeatureNames.Pki)
        {
            var value = pki.GetProperty(feature).GetDouble();
            var weight = _config.WeightOf(feature);
            var triggers = _config.FloorsReading(feature);

            var marker = triggers.Any(t => value >= t.Trigger) ? "  <-- trips its floor" : string.Empty;
            var bar = new string('#', (int)Math.Round(value * 40));

            sb.AppendLine(FormattableString.Invariant(
                $"  {feature,-24} {value:F4}  (w = {weight:F2})  {bar}{marker}"));
        }

        sb.AppendLine();
        var revocation = body.GetProperty("revocation");
        sb.AppendLine("Revocation -- the one signal not carried on the certificate");
        sb.AppendLine($"  status : {revocation.GetProperty("status").GetString()}");
        sb.AppendLine($"  detail : {revocation.GetProperty("detail").GetString()}");
        sb.AppendLine("  fail mode: visible -- an unreachable responder registers in the score");
        sb.AppendLine("             rather than becoming an invisible pass.");
        sb.AppendLine();

        var decision = body.GetProperty("decision").GetString() ?? "?";
        var score = body.GetProperty("score").GetDouble();
        var floors = body.GetProperty("fired_floors").EnumerateArray()
            .Select(f => f.GetString()).ToList();

        sb.AppendLine("The graded model says");
        sb.AppendLine(FormattableString.Invariant($"  {decision.ToUpperInvariant()}   S = {score:F5}"));
        sb.AppendLine($"  floors fired: {(floors.Count == 0 ? "none" : string.Join(", ", floors))}");

        return sb.ToString();
    }

    private async void OnVouch(object sender, RoutedEventArgs e) => await SetRevocationAsync(revoked: false);

    private async void OnRevoke(object sender, RoutedEventArgs e) => await SetRevocationAsync(revoked: true);

    private async Task SetRevocationAsync(bool revoked)
    {
        if (_lastInspectedSerial is null)
        {
            PkiOutput.Text = "Inspect a certificate first, then revoke or vouch for it.";
            return;
        }

        await WithBusyAsync(revoked ? "Revoking the certificate" : "Vouching for the certificate", async () =>
        {
            var outcome = await _engine.SetRevocationAsync(_lastInspectedSerial, revoked);

        if (!outcome.Succeeded)
        {
            // The specific reason, not a blanket "unreachable". These endpoints are
            // guarded, so the likeliest failure is a refusal by a perfectly healthy
            // engine -- and reporting that as an outage sends the reader to the wrong
            // service entirely.
            PkiOutput.Text = outcome.Failure;
            return;
        }

        var status = outcome.Body!.Value.GetProperty("status").GetString();
        var lines = new[]
        {
            $"serial {_lastInspectedSerial} is now {status}.",
            string.Empty,
            "Effective on the NEXT request. Nothing has been re-authenticated, no session",
            "has ended and no token has expired -- only the certificate's lifecycle state",
            "has changed. Inspect the same certificate again to see the decision move.",
        };

        PkiOutput.Text = string.Join(Environment.NewLine, lines);
        });
    }

    // =================================================================
    // Ablation
    // =================================================================

    private async void OnRunAblation(object sender, RoutedEventArgs e)
    {
        var (repeats, samples, label) = SelectedCorpusSize();
        var seed = ParsedSeed();   // on the UI thread: SeedBox belongs to it

        await WithBusyAsync($"Running the ablation ({label})", async () =>
        {
            var result = await Task.Run(() => new AblationStudy(_config).Run(seed, repeats, samples));

            var sb = new StringBuilder();
            sb.AppendLine("Figure 3 -- leave-one-feature-out ablation");
            sb.AppendLine();
            sb.AppendLine(result.Render());
            sb.AppendLine();
            sb.AppendLine("  How to read both tails:");
            sb.AppendLine();
            sb.AppendLine("  The four-member null set is exact BY CONSTRUCTION. None of those features is");
            sb.AppendLine("  varied adversarially anywhere in the scenario set, so an ablation conducted over");
            sb.AppendLine("  that set cannot detect their influence. The null reflects the design of the");
            sb.AppendLine("  scenarios, not the intrinsic importance of the features.");
            sb.AppendLine();
            sb.AppendLine("  The six-way tie is likewise a corpus artefact. Removing any one of those six");
            sb.AppendLine("  collapses exactly one step-up family, and by the symmetry of the one-versus-rest");
            sb.AppendLine("  count every single-family collapse costs the same 4/27 whichever family it is.");
            sb.AppendLine();
            sb.AppendLine("  The ablation on this corpus can rank revocation against the rest, and nothing finer.");

            AblationOutput.Text = sb.ToString();
        });
    }

    private async void OnCompareReadings(object sender, RoutedEventArgs e)
    {
        // On the UI thread, and read ONCE: both readings must run against the same seed
        // or the comparison would not be a comparison.
        var seed = ParsedSeed();

        await WithBusyAsync("Comparing the two readings of \"remove a feature\"", async () =>
        {
            var study = new AblationStudy(_config);

            var readingA = await Task.Run(() =>
                study.Run(AblationReading.DropFeatureAndItsFloors, seed, 5, 40));
            var readingB = await Task.Run(() =>
                study.Run(AblationReading.KeepFloorsAndReadZero, seed, 5, 40));

            var sb = new StringBuilder();
            sb.AppendLine("The two readings of \"remove a feature\"");
            sb.AppendLine();
            sb.AppendLine("  (a) drop the feature AND every floor predicate that reads it");
            sb.AppendLine("  (b) keep the floor table, evaluate the missing feature as 0 (after the replay fold)");
            sb.AppendLine();
            sb.AppendLine("  feature                  reading (a)   reading (b)   agree?");
            sb.AppendLine("  -------------------------------------------------------------");

            foreach (var rowA in readingA.Rows.OrderByDescending(r => r.Delta))
            {
                var rowB = readingB.Rows.Single(r => r.Feature == rowA.Feature);
                var agree = rowA.Delta == rowB.Delta;

                sb.AppendLine(FormattableString.Invariant(
                    $"  {rowA.Feature,-24} {rowA.Delta.ToString(),-13} {rowB.Delta.ToString(),-13} {(agree ? "yes" : "NO")}"));
            }

            sb.AppendLine();
            sb.AppendLine("  They coincide for all ten WEIGHTED features: every floor threshold is strictly");
            sb.AppendLine("  positive (the smallest is 0.4), so a feature read as zero never fires its own");
            sb.AppendLine("  floor.");
            sb.AppendLine();
            sb.AppendLine("  They do NOT coincide on token_replay, and cannot. Replay carries no weight and");
            sb.AppendLine("  no floor of its own, so reading (b) changes nothing at all and scores Δ = 0,");
            sb.AppendLine("  whereas reading (a) removes the replay fold and collapses the token_replay");
            sb.AppendLine("  family for Δ = 4/27 -- the replay row is simply not comparable with the rest.");

            AblationOutput.Text = sb.ToString();
        });
    }

    // =================================================================
    // Verification
    // =================================================================

    private async void OnRunVerifier(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Verifying the derivation invariants", async () =>
        {
            _lastVerification = await Task.Run(() => new DerivationVerifier(_config).Verify());

            var sb = new StringBuilder();
            sb.AppendLine(FormattableString.Invariant(
                $"{_lastVerification.Passed}/{_lastVerification.Total} invariants hold across {_lastVerification.Groups.Count} groups."));
            sb.AppendLine(_lastVerification.Render());

            VerificationOutput.Text = sb.ToString();
        });
    }

    private void OnShowFailuresOnly(object sender, RoutedEventArgs e)
    {
        if (_lastVerification is null)
        {
            VerificationOutput.Text = "Run the verifier first.";
            return;
        }

        VerificationOutput.Text = _lastVerification.Failed == 0
            ? FormattableString.Invariant(
                $"No failures. All {_lastVerification.Total} invariants hold across {_lastVerification.Groups.Count} groups.")
            : _lastVerification.Render(failuresOnly: true);
    }

    // Regenerates the result set from this process, using the same ResultsExporter the
    // acceptance runner calls -- so what appears here is what the artefact produces,
    // not a second rendering that could drift from it. Seed 17 is the seed every
    // reported figure was measured under.
    //
    // It writes to docs\results\generated\<run>, never over docs\results itself. Two of
    // the nine outputs -- latency.csv and the latency rows of RESULTS.md -- are timed on
    // the machine doing the run, so they differ every time by construction. The copies
    // in docs\results are the published reference figures, and a button that overwrote
    // them would silently move a published result. That is not hypothetical: the UI
    // smoke test invokes every button it can find, and did exactly that.
    private async void OnExportResults(object sender, RoutedEventArgs e)
    {
        EvaluationOutput.Text = "Regenerating the result set from the model…";

        await WithSenderBusyAsync(sender, "Regenerating results", async () =>
        {
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            var target = System.IO.Path.Combine(_repositoryRoot, "docs", "results", "generated", stamp);
            var written = await Task.Run(() => new ResultsExporter(_config).ExportAll(target, seed: 17));

            var sb = new StringBuilder();
            sb.AppendLine($"Regenerated {written.Count} files, seed 17.");
            sb.AppendLine($"Written to docs\\results\\generated\\{stamp}");
            sb.AppendLine();
            foreach (var file in written)
            {
                sb.AppendLine("  " + System.IO.Path.GetFileName(file));
            }

            sb.AppendLine();
            sb.AppendLine("docs\\results itself is left untouched: it holds the published measured set,");
            sb.AppendLine("and latency is timed live so it cannot be reproduced byte-for-byte on another");
            sb.AppendLine("machine or another run.");

            EvaluationOutput.Text = sb.ToString();
        });
    }

    // Redraws the five published figures from docs\results\*.csv, by running the
    // repository's own generator in the container it pins.
    //
    // Not reimplemented in C#, deliberately. run.sh pins matplotlib==3.9.2 so the same data
    // redraws the same image, and the five published PNGs came out of that pinned
    // generator -- regenerating them here reproduces them byte for byte. Any redraw
    // through a different graphics stack would produce figures that no longer match
    // the published ones, which is the opposite of what a "regenerate the figures"
    // button is for.
    //
    //   Figure 1  figure-4-1-architecture.png        eight-layer reference architecture
    //   Figure 2  figure-6-1-roc.png                 ROC, three comparators
    //   Figure 3  figure-6-2-ablation.png            leave-one-feature-out ablation
    //   Figure 4  figure-6-3-real-certificates.png   nine certificates over real TLS
    //   Figure 5  figure-6-4-per-family.png          shortfall by scenario family
    private async void OnDrawFigures(object sender, RoutedEventArgs e)
    {
        EvaluationOutput.Text = "Redrawing the five figures from docs\\results…";

        await WithSenderBusyAsync(sender, "Redrawing the figures", async () =>
        {
            var info = new ProcessStartInfo("docker")
            {
                Arguments = $"run --rm -v \"{_repositoryRoot.TrimEnd('\\')}:/w\" -w /w python:3.12-slim sh docs/figures/run.sh",
                WorkingDirectory = _repositoryRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(info);
            if (process is null)
            {
                EvaluationOutput.Text = "Could not start docker. Is Docker Desktop running?";
                return;
            }

            var output = await process.StandardOutput.ReadToEndAsync();
            var errors = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            var sb = new StringBuilder();
            sb.AppendLine(output.TrimEnd());

            if (process.ExitCode != 0)
            {
                sb.AppendLine(errors.TrimEnd());
                sb.AppendLine($"[figures: exit code {process.ExitCode}]");
                EvaluationOutput.Text = sb.ToString();
                return;
            }

            var drawn = System.IO.Directory.Exists(System.IO.Path.Combine(_repositoryRoot, "docs", "figures"))
                ? System.IO.Directory.GetFiles(System.IO.Path.Combine(_repositoryRoot, "docs", "figures"), "*.png")
                : [];

            sb.AppendLine();
            sb.AppendLine($"{drawn.Length} figures written to docs\\figures, matplotlib pinned:");
            foreach (var file in drawn.OrderBy(f => f, StringComparer.Ordinal))
            {
                sb.AppendLine(FormattableString.Invariant(
                    $"  {System.IO.Path.GetFileName(file),-38} {new System.IO.FileInfo(file).Length / 1024,5:N0} KB"));
            }

            EvaluationOutput.Text = sb.ToString();
        });
    }

    // Builds docs\results\RiskGate-Figures.xlsx: every figure's data on its own sheet,
    // with a native Excel chart bound to those cells. Same four CSVs the PNGs are drawn
    // from, so the workbook, the images and the published tables cannot disagree.
    //
    // It is an addition, not a replacement. The published report embeds the PNGs, and
    // a workbook cannot be embedded in a page; what it gives a reader is the ability to
    // sort, filter and re-plot the numbers behind a figure without leaving the file.
    private async void OnBuildWorkbook(object sender, RoutedEventArgs e)
    {
        EvaluationOutput.Text = "Building the figure workbook from docs\\results…";

        await WithSenderBusyAsync(sender, "Building the figure workbook", async () =>
        {
            var info = new ProcessStartInfo("docker")
            {
                Arguments = $"run --rm -v \"{_repositoryRoot.TrimEnd('\\')}:/w\" -w /w python:3.12-slim sh docs/figures/run-workbook.sh",
                WorkingDirectory = _repositoryRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(info);
            if (process is null)
            {
                EvaluationOutput.Text = "Could not start docker. Is Docker Desktop running?";
                return;
            }

            var output = await process.StandardOutput.ReadToEndAsync();
            var errors = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            var sb = new StringBuilder();
            sb.AppendLine(output.TrimEnd());

            if (process.ExitCode != 0)
            {
                sb.AppendLine(errors.TrimEnd());
                sb.AppendLine($"[workbook: exit code {process.ExitCode}]");
                EvaluationOutput.Text = sb.ToString();
                return;
            }

            var book = System.IO.Path.Combine(_repositoryRoot, "docs", "results", "RiskGate-Figures.xlsx");
            if (System.IO.File.Exists(book))
            {
                sb.AppendLine();
                sb.AppendLine(FormattableString.Invariant(
                    $"docs\\results\\RiskGate-Figures.xlsx  {new System.IO.FileInfo(book).Length / 1024:N0} KB"));
                sb.AppendLine("One sheet per figure, each with the measured rows and a chart bound to them.");
            }

            EvaluationOutput.Text = sb.ToString();
        });
    }

    // Runs the xUnit suite and reports what it actually returned. Shelling out to the
    // SDK rather than hosting the test framework in-process: the published number is
    // the number `dotnet test` prints, and a bespoke in-process runner could count
    // differently while looking authoritative.
    private async void OnRunUnitTests(object sender, RoutedEventArgs e)
    {
        EvaluationOutput.Text = "Running the xUnit suite. This takes about ninety seconds…";

        await WithSenderBusyAsync(sender, "Running the xUnit suite", async () =>
        {
            var info = new ProcessStartInfo("dotnet")
            {
                Arguments = "test tests\\RiskGate.Tests -c Release --nologo",
                WorkingDirectory = _repositoryRoot,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };

            using var process = Process.Start(info);
            if (process is null)
            {
                EvaluationOutput.Text = "Could not start dotnet. Is the .NET SDK on PATH?";
                return;
            }

            var output = await process.StandardOutput.ReadToEndAsync();
            var errors = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            EvaluationOutput.Text = process.ExitCode == 0
                ? output + Environment.NewLine + "[unit tests: passed]"
                : output + errors + Environment.NewLine + $"[unit tests: exit code {process.ExitCode}]";
        });
    }

    // The real-certificate window is a separate executable rather than a seventh tab,
    // and opening it this way keeps it that way. It has to run with no laboratory at
    // all -- an examiner can score a live host on a machine that has never had Docker
    // installed -- so folding it into this client would tie it to a stack it does not
    // need. No model logic is duplicated by either surface: both call the same
    // HostProbe, which is why the window and the published CSV cannot disagree.
    //
    // A published, self-contained deployment places both executables in one directory,
    // so a sibling file is the normal case; the other two paths are the development
    // tree, where the projects build side by side under src\.
    private void OnOpenRealCertificateCheck(object sender, RoutedEventArgs e)
    {
        if (Process.GetProcessesByName("RiskGate.ProbeUi").Length > 0)
        {
            PkiOutput.Text = "The real-certificate window is already open.";
            return;
        }

        // Fully qualified: in a WPF project System.Windows.Shapes.Path is in scope, so an
        // unqualified Path here would be the shape rather than the file-system helper.
        var candidates = new[]
        {
            System.IO.Path.Combine(AppContext.BaseDirectory, "RiskGate.ProbeUi.exe"),
            System.IO.Path.Combine(_repositoryRoot, "src", "RiskGate.ProbeUi", "bin", "Release", "net8.0-windows", "RiskGate.ProbeUi.exe"),
            System.IO.Path.Combine(_repositoryRoot, "src", "RiskGate.ProbeUi", "bin", "Debug", "net8.0-windows", "RiskGate.ProbeUi.exe"),
        };

        var exe = candidates.FirstOrDefault(System.IO.File.Exists);
        if (exe is null)
        {
            PkiOutput.Text = "RiskGate.ProbeUi.exe was not found. Build it, or start it from the Start Menu.";
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });
            PkiOutput.Text =
                "Real-certificate window opened." + Environment.NewLine +
                Environment.NewLine +
                "It scores a live host, or a certificate file, against the same six PKI features" + Environment.NewLine +
                "used here -- beside the verdict Windows itself reaches. Its Back button returns" + Environment.NewLine +
                "to this window.";
        }
        catch (Exception ex)
        {
            PkiOutput.Text = $"Could not open the real-certificate window: {ex.Message}";
        }
    }

    private async void OnCompareEngines(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Comparing the .NET and Python engines", async () =>
        {
            var remote = await _engine.ConfigAsync();
            if (remote is null)
            {
                VerificationOutput.Text =
                    $"The Policy Engine at {_engine.BaseUrl} is not reachable, so the two engines" +
                    $" cannot be compared.{Environment.NewLine}Start the stack and try again.";
                return;
            }

            var sb = new StringBuilder();
            sb.AppendLine("Both engines read config/risk_config.yaml. This compares what each ACTUALLY loaded.");
            sb.AppendLine();
            sb.AppendLine($"  .NET   : {_config.Source}");
            sb.AppendLine($"  Python : {remote.Value.GetProperty("source").GetString()}");
            sb.AppendLine();
            sb.AppendLine("  feature                     .NET      container   agree?");
            sb.AppendLine("  -------------------------------------------------------------");

            var remoteWeights = remote.Value.GetProperty("weights");
            var allAgree = true;

            foreach (var feature in FeatureNames.Weighted)
            {
                var mine = _config.WeightOf(feature);
                var theirs = remoteWeights.GetProperty(feature).GetDouble();
                var agree = Math.Abs(mine - theirs) < 1e-12;
                allAgree &= agree;

                sb.AppendLine(FormattableString.Invariant(
                    $"  {feature,-24} {mine,8:F4}   {theirs,9:F4}   {(agree ? "yes" : "NO")}"));
            }

            var remoteThresholds = remote.Value.GetProperty("thresholds");
            foreach (var (name, mine, theirs) in new (string, double, double)[]
                     {
                         ("theta_low", _config.Thresholds.ThetaLow, remoteThresholds.GetProperty("allow_max").GetDouble()),
                         ("theta_high", _config.Thresholds.ThetaHigh, remoteThresholds.GetProperty("stepup_max").GetDouble()),
                         ("epsilon", _config.Thresholds.Epsilon, remoteThresholds.GetProperty("epsilon").GetDouble()),
                         ("tau", _config.Floors.CompanionTau, remote.Value.GetProperty("companion_tau").GetDouble()),
                     })
            {
                var agree = Math.Abs(mine - theirs) < 1e-12;
                allAgree &= agree;

                sb.AppendLine(FormattableString.Invariant(
                    $"  {name,-24} {mine,8:F4}   {theirs,9:F4}   {(agree ? "yes" : "NO")}"));
            }

            sb.AppendLine();
            sb.AppendLine(allAgree
                ? "  The two implementations agree on every value. They cannot drift apart without a"
                  + Environment.NewLine + "  configuration change, because there is only one configuration."
                : "  THE ENGINES DISAGREE. One of them is not reading config/risk_config.yaml.");

            VerificationOutput.Text = sb.ToString();
        });
    }

    // =================================================================
    // Audit
    // =================================================================

    private async void OnVerifyAudit(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Recomputing the audit chain", async () =>
        {
            var verification = await _engine.VerifyAuditAsync();

            AuditOutput.Text = verification is null
                ? $"The Policy Engine at {_engine.BaseUrl} is not reachable."
                : JsonSerializer.Serialize(verification, new JsonSerializerOptions { WriteIndented = true });
        });
    }

    private async void OnRecentAudit(object sender, RoutedEventArgs e)
    {
        await WithBusyAsync("Fetching recent audit records", async () =>
        {
            var records = await _engine.RecentAuditAsync(25);

            if (records.Count == 0)
            {
                AuditOutput.Text =
                    $"No records, or the Policy Engine at {_engine.BaseUrl} is not reachable.";
                return;
            }

            var sb = new StringBuilder();
            foreach (var record in records)
            {
                var sequence = record.GetProperty("seq").GetInt64();
                var decision = record.GetProperty("decision").GetString();
                var score = record.GetProperty("score").GetDouble();
                var subject = record.GetProperty("subject").GetString();

                sb.AppendLine(FormattableString.Invariant(
                    $"seq {sequence,-5} {decision,-9} S = {score:F5}   {subject}"));

                var floors = record.GetProperty("fired_floors").EnumerateArray()
                    .Select(f => f.GetString()).ToList();
                sb.AppendLine($"      floors: {(floors.Count == 0 ? "none" : string.Join(", ", floors))}");
                sb.AppendLine($"      hash:   {record.GetProperty("hash").GetString()}");
                sb.AppendLine();
            }

            AuditOutput.Text = sb.ToString();
        });
    }

    // =================================================================
    // Plumbing
    // =================================================================

    private (int Repeats, int Samples, string Label) SelectedCorpusSize() => CorpusSizeBox.SelectedIndex switch
    {
        0 => (5, 10, "smoke"),
        1 => (10, 40, "quick"),
        2 => (25, 80, "standard"),
        _ => (_config.Evaluation.Repeats, _config.Evaluation.SamplesPerRepeat, "full"),
    };

    /// The seed in the seed box, or the configured default when it is not a number.
    /// UI thread only. This reads a WPF control, so it must not be called from
    /// inside a Task.Run. Every study handler therefore reads the seed before
    /// starting background work and captures the value.
    /// The explicit System.Windows.Threading.DispatcherObject.VerifyAccess
    /// below is not redundant with the check WPF already performs. Without it the
    /// violation surfaces from wherever SeedBox.Text happens to be touched, as a
    /// bare "the calling thread cannot access this object" with no indication of which
    /// object or why -- which is exactly how this shipped, failing the replay study on a
    /// background thread. With it, the failure names this method.
    private int ParsedSeed()
    {
        VerifyAccess();

        return int.TryParse(SeedBox.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var seed)
            ? seed
            : _config.Evaluation.Seed;
    }

    private async Task RunDockerAsync(
        string activity, TextBox target, Func<IProgress<string>, Task<ProcessOutcome>> action)
    {
        if (!_docker.ComposeFileExists)
        {
            target.Text = $"lab/docker-compose.yml was not found under {_repositoryRoot}.";
            return;
        }

        await WithBusyAsync(activity, async () =>
        {
            target.Text = string.Empty;

            var progress = new Progress<string>(line =>
            {
                target.AppendText(line + Environment.NewLine);
                target.ScrollToEnd();
            });

            var outcome = await action(progress);

            target.AppendText(Environment.NewLine);
            target.AppendText(outcome.Succeeded
                ? $"[{activity}: completed]"
                : $"[{activity}: exit code {outcome.ExitCode}]");
            target.ScrollToEnd();
        });

        await RefreshEngineStatusAsync();
    }

    private async Task WithBusyAsync(string activity, Func<Task> work)
    {
        BusyText.Text = activity + "…";
        Cursor = System.Windows.Input.Cursors.AppStarting;
        SetButtonsEnabled(false);

        try
        {
            await work();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, $"RiskGate  {activity} failed", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            BusyText.Text = string.Empty;
            Cursor = System.Windows.Input.Cursors.Arrow;
            SetButtonsEnabled(true);
        }
    }

    /// Busy scope for a long action that must not freeze the rest of the window.
    /// WithBusyAsync disables every button in the client, which is right
    /// for an operation measured in seconds and wrong for one measured in minutes: the
    /// regeneration and the test suite both outlive any reasonable wait, and disabling
    /// the whole UI behind them makes every other view unusable -- and unreachable to
    /// the UI-driven test suite, which reads a disabled button as a failure rather than
    /// as a busy one. Only the button that started the work is disabled here.
    private async Task WithSenderBusyAsync(object sender, string activity, Func<Task> work)
    {
        var button = sender as Button;
        if (button is not null) { button.IsEnabled = false; }
        BusyText.Text = activity + "…";

        try
        {
            await work();
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, $"RiskGate  {activity} failed", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            BusyText.Text = string.Empty;
            if (button is not null) { button.IsEnabled = true; }
        }
    }

    private void SetButtonsEnabled(bool enabled)
    {
        foreach (var button in new[]
                 {
                     StackUpButton, StackDownButton, StackStatusButton, PytestButton, EngineHealthButton,
                     RunEvaluationButton, RunReplayButton, RunLatencyButton,
                     InspectHealthyButton, InspectNearExpiryButton, InspectWeakKeyButton,
                     VouchButton, RevokeButton,
                     RunAblationButton, CompareReadingsButton,
                     RunVerifierButton, ShowFailuresButton, CompareEnginesButton,
                     VerifyAuditButton, RecentAuditButton,
                 })
        {
            button.IsEnabled = enabled;
        }
    }

    private async Task RefreshEngineStatusAsync()
    {
        // The probe's timeout is longer than the poll interval, so a slow or hanging
        // engine would otherwise queue probes on top of each other. Only one at a time.
        if (Interlocked.Exchange(ref _engineProbeInFlight, 1) == 1)
        {
            return;
        }

        try
        {
            var reachable = await _engine.PingAsync();

            EngineLamp.Fill = reachable
                ? (Brush)FindResource("AllowBrush")
                : (Brush)FindResource("DenyBrush");

            EngineStatusText.Text = reachable
                ? $"Policy Engine: reachable at {_engine.BaseUrl}"
                : $"Policy Engine: NOT reachable at {_engine.BaseUrl}  start the stack (rechecking every 5s)";
        }
        finally
        {
            Volatile.Write(ref _engineProbeInFlight, 0);
        }
    }

    private static string Label(Decision decision) => decision switch
    {
        Decision.Allow => "allow",
        Decision.StepUp => "step-up",
        Decision.Deny => "deny",
        _ => decision.ToString().ToLowerInvariant(),
    };
}
