using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace RiskGate.ProbeUi;

/// A window that vanishes without explanation is useless in front of an examiner, so
/// anything that escapes a handler is caught here, written down and shown. The log
/// sits beside the executable rather than in a temporary directory, so it can be
/// pointed at directly if something does go wrong during a demonstration.
public partial class App : Application
{
    private static readonly string LogPath =
        Path.Combine(AppContext.BaseDirectory, "RiskGate.ProbeUi.error.log");

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
            Record(args.ExceptionObject as Exception, "AppDomain");
        TaskScheduler.UnobservedTaskException += (_, args) =>
            Record(args.Exception, "Task");
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Record(e.Exception, "Dispatcher");

        MessageBox.Show(
            $"{e.Exception.GetType().Name}: {e.Exception.Message}\n\nWritten to:\n{LogPath}",
            "RiskGate -- something failed",
            MessageBoxButton.OK,
            MessageBoxImage.Error);

        // Handled deliberately. A failure examining one certificate should not close a
        // window somebody is presenting from; the next certificate may work fine.
        e.Handled = true;
    }

    private static void Record(Exception? ex, string source)
    {
        if (ex is null)
        {
            return;
        }

        try
        {
            File.AppendAllText(LogPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {source}\n{ex}\n\n");
        }
        catch (IOException)
        {
            // Nothing useful remains to be done if even the log cannot be written.
        }
    }
}
