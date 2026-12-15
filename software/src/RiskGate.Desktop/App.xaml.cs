using System.Globalization;
using System.Windows;
using System.Windows.Threading;

namespace RiskGate.Desktop;

/// Application entry point.
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        // Console encoding is deliberately not set here, for two independent reasons.
        //
        // It would break startup. A WPF application launched the ordinary way -- from
        // Explorer, from a shortcut, or with F5 in Visual Studio -- has no console
        // attached, so assigning Console.OutputEncoding throws
        // IOException("The handle is invalid") before the first window is ever shown.
        //
        // It would also be redundant. A parent's console encoding does not govern a child
        // process; StandardOutputEncoding and StandardErrorEncoding on the ProcessStartInfo
        // do, and DockerStackController sets both. That is what keeps the Greek capital
        // delta in ablation output intact against Windows code-page defaults.

        // Determinism of DISPLAYED figures, without removing ICU from the runtime.
        //
        // InvariantGlobalization is deliberately left off. It does guarantee invariant
        // formatting -- by deleting the culture data WPF needs to lay out a single line of
        // text. Pinning the thread cultures achieves the same formatting guarantee and
        // leaves the font machinery intact, so a score reads "0.31000" on this machine and
        // on a machine configured for a locale that writes decimals with a comma.
        CultureInfo.DefaultThreadCurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.DefaultThreadCurrentUICulture = CultureInfo.InvariantCulture;
        Thread.CurrentThread.CurrentCulture = CultureInfo.InvariantCulture;
        Thread.CurrentThread.CurrentUICulture = CultureInfo.InvariantCulture;

        // A background failure must surface as a message the operator can act on,
        // not as a silent disappearance of a running study.
        DispatcherUnhandledException += OnUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
            {
                Report(ex);
            }
        };

        base.OnStartup(e);
    }

    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Report(e.Exception);
        e.Handled = true;
    }

    private static void Report(Exception exception)
    {
        MessageBox.Show(
            exception.ToString(),
            "RiskGate -- unhandled error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
    }
}
