using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using RiskGate.Core.Configuration;
using RiskGate.Core.Model;
using RiskGate.Probe;

namespace RiskGate.ProbeUi;

/// Draws the two verdicts side by side. It contains no model logic: every number it
/// shows comes from HostProbe, which the console tool calls too, so this
/// window and the published CSV cannot disagree about a certificate.
public partial class MainWindow : Window
{
    private readonly RiskConfig _config = RiskConfigLoader.Default;

    public MainWindow()
    {
        InitializeComponent();
    }

    // ── input ───────────────────────────────────────────────────────────────

    private async void ExamineHost_Click(object sender, RoutedEventArgs e)
        => await ExamineHostAsync().ConfigureAwait(false);

    private async void HostBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            await ExamineHostAsync().ConfigureAwait(false);
        }
    }

    private void HostBox_TextChanged(object sender, TextChangedEventArgs e) => ClearValidation();

    private async Task ExamineHostAsync()
    {
        var (host, error) = ValidateHost(HostBox.Text);
        if (error is not null)
        {
            ShowValidation(error);
            return;
        }

        ClearValidation();
        SetBusy(true, $"opening a TLS connection to {host} …");
        try
        {
            // Fewer attempts than the console sweep. Someone watching a window wants an
            // answer, not a five-stage backoff; the sweep can afford to be patient.
            var outcome = await Task.Run(() => HostProbe.RunAsync(host, _config, attempts: 2))
                .ConfigureAwait(true);
            Render(outcome, $"{host}  certificate read from a live TLS handshake");
        }
        finally
        {
            SetBusy(false, null);
        }
    }

    private void LoadCertificate_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Choose a certificate",
            Filter = "Certificates (*.cer;*.crt;*.der;*.pem;*.pfx;*.p12)|*.cer;*.crt;*.der;*.pem;*.pfx;*.p12"
                     + "|All files (*.*)|*.*",
        };

        if (dialog.ShowDialog(this) == true)
        {
            LoadCertificate(dialog.FileName);
        }
    }

    // ── drag and drop ───────────────────────────────────────────────────────

    /// Anywhere on the window is a drop target. Confining it to the small strip beside
    /// the button would be tidier and worse: during a demonstration the file lands
    /// wherever the pointer happens to be.
    private void Window_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = DroppedFile(e) is not null ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        var path = DroppedFile(e);
        e.Handled = true;

        if (path is null)
        {
            ShowValidation("That is not a single file. Drop one certificate at a time.");
            return;
        }

        LoadCertificate(path);
    }

    private static string? DroppedFile(DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            return null;
        }

        return e.Data.GetData(DataFormats.FileDrop) is string[] { Length: 1 } paths && File.Exists(paths[0])
            ? paths[0]
            : null;
    }

    // ── shared file path ────────────────────────────────────────────────────

    private void LoadCertificate(string path)
    {
        var error = ValidateCertificateFile(path);
        if (error is not null)
        {
            ShowValidation(error);
            return;
        }

        ClearValidation();
        DropHint.Text = Path.GetFileName(path);

        SetBusy(true, $"reading {Path.GetFileName(path)} …");
        try
        {
            var outcome = HostProbe.FromFile(path, _config, PasswordBox.Password);

            // A PKCS#12 refused for want of a password is a fixable mistake, not a
            // property of the certificate, so it is said next to the input rather than
            // rendered as though the model had reached a verdict.
            if (!outcome.Reached && IsPkcs12(path) && PasswordBox.Password.Length == 0)
            {
                ShowValidation(
                    "This looks like a PKCS#12 container. Enter its password in the box on the "
                    + "right and choose the file again.");
            }

            Render(outcome, $"{Path.GetFileName(path)}  certificate read from a file");
        }
        finally
        {
            SetBusy(false, null);
        }
    }

    // ── validation ──────────────────────────────────────────────────────────

    /// Accepts what people actually paste. "https://example.com/login", "example.com:443"
    /// and "example.com" all name the same host, and a demonstration that rejected the
    /// first two would be answering a question nobody asked. What it will not do is
    /// send a malformed string to the network and report the resulting socket error as
    /// though it said something about the certificate.
    private static (string Host, string? Error) ValidateHost(string raw)
    {
        var text = raw.Trim();
        if (text.Length == 0)
        {
            return (string.Empty, "Enter a host name or URL -- for example revoked.badssl.com.");
        }

        if (Uri.TryCreate(text, UriKind.Absolute, out var absolute) && absolute.Host.Length > 0)
        {
            text = absolute.Host;
        }
        else
        {
            var cut = text.IndexOfAny(['/', ':', '?', '#']);
            if (cut >= 0)
            {
                text = text[..cut];
            }
        }

        text = text.Trim().TrimEnd('.');

        if (text.Length == 0)
        {
            return (string.Empty, "No host name could be found in that. Try example.com.");
        }

        // The framework's own parser, rather than a hand-written pattern: it already
        // knows about IPv4, IPv6 and internationalised names.
        if (Uri.CheckHostName(text) == UriHostNameType.Unknown)
        {
            return (string.Empty, $"\"{text}\" is not a valid host name.");
        }

        return (text, null);
    }

    private static string? ValidateCertificateFile(string path)
    {
        if (!File.Exists(path))
        {
            return $"There is no file at {path}.";
        }

        var info = new FileInfo(path);
        if (info.Length == 0)
        {
            return $"{info.Name} is empty.";
        }

        // A certificate is a few kilobytes. Anything of this size is something else,
        // and reading it would be a slow way to find that out.
        if (info.Length > 1024 * 1024)
        {
            return $"{info.Name} is {info.Length / 1024:N0} KB -- far too large to be a certificate.";
        }

        return null;
    }

    private static bool IsPkcs12(string path)
        => Path.GetExtension(path).Equals(".pfx", StringComparison.OrdinalIgnoreCase)
        || Path.GetExtension(path).Equals(".p12", StringComparison.OrdinalIgnoreCase);

    // Returns to the client. This window is built to be usable on a machine that has
    // never had Docker installed, so it cannot assume the client opened it: an existing
    // instance is brought forward, and if there is none the client is started. Either
    // way this window closes, because "back" should not leave two windows behind.
    private void OnBackToRiskGate(object sender, RoutedEventArgs e)
    {
        var running = Process.GetProcessesByName("RiskGate.Desktop").FirstOrDefault();
        if (running is not null)
        {
            if (running.MainWindowHandle != IntPtr.Zero)
            {
                SetForegroundWindow(running.MainWindowHandle);
            }

            Close();
            return;
        }

        var here = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(here, "RiskGate.Desktop.exe"),
            Path.Combine(here, @"..\..\..\..\RiskGate.Desktop\bin\Release\net8.0-windows\RiskGate.Desktop.exe"),
            Path.Combine(here, @"..\..\..\..\RiskGate.Desktop\bin\Debug\net8.0-windows\RiskGate.Desktop.exe"),
        };

        var exe = candidates.FirstOrDefault(File.Exists);
        if (exe is null)
        {
            ShowValidation("RiskGate.Desktop.exe was not found. Start the client from the Start Menu.");
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });
            Close();
        }
        catch (Exception ex)
        {
            ShowValidation($"Could not start the client: {ex.Message}");
        }
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr handle);

    private void ShowValidation(string message)
    {
        ValidationText.Text = message;
        ValidationText.Visibility = Visibility.Visible;
    }

    private void ClearValidation()
    {
        if (ValidationText is not null)
        {
            ValidationText.Visibility = Visibility.Collapsed;
        }
    }

    private void SetBusy(bool busy, string? message)
    {
        ExamineButton.IsEnabled = !busy;
        LoadButton.IsEnabled = !busy;
        Cursor = busy ? Cursors.Wait : Cursors.Arrow;

        if (message is not null)
        {
            StatusLine.Text = message;
            CertSummary.Text = string.Empty;
        }
    }

    // ── output ──────────────────────────────────────────────────────────────

    private void Render(HostProbe.Outcome o, string caption)
    {
        FeatureList.Items.Clear();

        if (!o.Reached)
        {
            StatusLine.Text = $"{o.Host}  no certificate was obtained";
            CertSummary.Text = o.Failure ?? "unknown failure";

            Verdict(OsVerdictBox, OsVerdict, "", Neutral);
            Verdict(GradedVerdictBox, GradedVerdict, "", Neutral);
            OsDetail.Text = "";
            LinearLine.Text = "S_lin  ";
            FloorLine.Text = "floor  ";
            CompositeLine.Text = "S      ";
            FloorNames.Text = string.Empty;

            DivergenceText.Text =
                "The host refused at the transport layer, before any certificate was presented. "
                + "Nothing about either verdict is being reported here -- there was nothing to judge.";
            return;
        }

        StatusLine.Text = caption;
        CertSummary.Text =
            $"subject   {o.Subject}\n" +
            $"issuer    {o.Issuer}\n" +
            $"valid     {o.NotBefore:yyyy-MM-dd} to {o.NotAfter:yyyy-MM-dd}\n" +
            $"key       {o.KeyAlgorithm}, {o.EffectiveBits:F0} effective bits";

        // The platform's answer.
        Verdict(
            OsVerdictBox, OsVerdict,
            o.OsValid ? "VALID" : "INVALID",
            o.OsValid ? Brush("AllowBrush") : Brush("DenyBrush"));
        OsDetail.Text = o.OsDetail;

        // The graded answer, feature by feature.
        foreach (var f in o.Features)
        {
            FeatureList.Items.Add(FeatureRow(f));
        }

        LinearLine.Text = $"S_lin  {o.LinearScore:F4}";
        FloorLine.Text = $"floor  {o.FloorValue:F4}";
        CompositeLine.Text = $"S      {o.CompositeScore:F4}";
        FloorNames.Text = o.FiredFloors.Count > 0
            ? "fired: " + string.Join(", ", o.FiredFloors)
            : "no floor fired";

        Verdict(
            GradedVerdictBox, GradedVerdict,
            o.Decision switch
            {
                Decision.Allow => "ALLOW",
                Decision.StepUp => "STEP-UP",
                _ => "DENY",
            },
            o.Decision switch
            {
                Decision.Allow => Brush("AllowBrush"),
                Decision.StepUp => Brush("StepUpBrush"),
                _ => Brush("DenyBrush"),
            });

        DivergenceText.Text = o.Divergence;
        DivergenceBox.Background = o.Agreed
            ? new SolidColorBrush(Color.FromRgb(0xF7, 0xF8, 0xFA))
            : new SolidColorBrush(Color.FromRgb(0xFF, 0xF8, 0xE8));
    }

    /// One feature: its name, a proportional bar, its value and what produced it.
    ///
    /// The bar is drawn with two star-weighted columns rather than a pixel width, so it
    /// stays correct when the window is resized. It is deliberately a single neutral
    /// colour: in this application colour means a decision, and a feature value is an
    /// input to one, not one itself.
    private FrameworkElement FeatureRow(HostProbe.FeatureReading f)
    {
        var row = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(88) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(58) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(140) });

        var name = new TextBlock
        {
            Text = f.Name,
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(name, 0);
        row.Children.Add(name);

        var track = new Grid
        {
            Height = 14,
            Margin = new Thickness(0, 0, 10, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Background = new SolidColorBrush(Color.FromRgb(0xEC, 0xEE, 0xF2)),
        };
        var value = Math.Clamp(f.Value, 0.0, 1.0);
        track.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(value, GridUnitType.Star) });
        track.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.0 - value, GridUnitType.Star) });

        var fill = new Border { Background = Brush("Accent") };
        Grid.SetColumn(fill, 0);
        track.Children.Add(fill);
        Grid.SetColumn(track, 1);
        row.Children.Add(track);

        var number = new TextBlock
        {
            Text = f.Value.ToString("F4"),
            FontFamily = (FontFamily)FindResource("MonoFont"),
            FontSize = 12,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(number, 2);
        row.Children.Add(number);

        var detail = new TextBlock
        {
            Text = f.Detail,
            FontSize = 11,
            Foreground = Brush("InkMuted"),
            TextTrimming = TextTrimming.CharacterEllipsis,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0),
        };
        Grid.SetColumn(detail, 3);
        row.Children.Add(detail);

        return row;
    }

    private static void Verdict(Border box, TextBlock label, string text, Brush colour)
    {
        label.Text = text;
        label.Foreground = colour;
        box.Background = colour is SolidColorBrush s
            ? new SolidColorBrush(Color.FromArgb(0x18, s.Color.R, s.Color.G, s.Color.B))
            : new SolidColorBrush(Color.FromRgb(0xF0, 0xF1, 0xF4));
    }

    private Brush Brush(string key) => (Brush)FindResource(key);

    private static Brush Neutral => new SolidColorBrush(Color.FromRgb(0x63, 0x6B, 0x7A));
}
