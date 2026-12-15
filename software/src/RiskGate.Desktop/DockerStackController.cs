using System.Diagnostics;
using System.IO;
using System.Text;

namespace RiskGate.Desktop;

/// <summary>
/// Drives the Compose stack from the client, so an operator who prefers not to work
/// from the command line still gets exactly the documented behaviour.
/// <para>
/// Every method shells out to the same <c>docker compose</c> invocations Appendix F
/// documents. Nothing is done here that cannot also be done by typing the command,
/// which is what keeps the reproduction instructions honest.
/// </para>
/// </summary>
public sealed class DockerStackController
{
    private readonly string _repositoryRoot;

    public DockerStackController(string repositoryRoot) => _repositoryRoot = repositoryRoot;

    public string ComposeFile => Path.Combine(_repositoryRoot, "lab", "docker-compose.yml");

    /// <summary>True when a docker-compose.yml can be found where it is expected.</summary>
    public bool ComposeFileExists => File.Exists(ComposeFile);

    public Task<ProcessOutcome> UpAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => RunAsync($"compose -f \"{ComposeFile}\" up -d --build", progress, cancellationToken);

    public Task<ProcessOutcome> DownAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => RunAsync($"compose -f \"{ComposeFile}\" down", progress, cancellationToken);

    public Task<ProcessOutcome> StatusAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => RunAsync($"compose -f \"{ComposeFile}\" ps", progress, cancellationToken);

    public Task<ProcessOutcome> LogsAsync(
        string service, int tail = 200, IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => RunAsync($"compose -f \"{ComposeFile}\" logs --tail {tail} {service}", progress, cancellationToken);

    /// <summary>Runs the containerised pytest suite, exactly as Appendix F step 3 documents.</summary>
    public Task<ProcessOutcome> RunPytestAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
        => RunAsync($"compose -f \"{ComposeFile}\" exec -T risk-engine pytest tests/ -q", progress, cancellationToken);

    /// <summary>Whether the Docker daemon is reachable at all.</summary>
    public async Task<bool> DockerAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var outcome = await RunAsync("version --format {{.Server.Version}}", null, cancellationToken)
                .ConfigureAwait(false);
            return outcome.ExitCode == 0;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private static async Task<ProcessOutcome> RunAsync(
        string arguments, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "docker",
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,

            // UTF-8 across every child process, so the Greek capital delta in the
            // ablation output survives rather than becoming a code-page artefact.
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        using var process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        var output = new StringBuilder();

        process.OutputDataReceived += (_, e) => Capture(e.Data, output, progress);
        process.ErrorDataReceived += (_, e) => Capture(e.Data, output, progress);

        try
        {
            process.Start();
        }
        catch (Exception ex)
        {
            return new ProcessOutcome(-1, $"docker could not be started: {ex.Message}");
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        try
        {
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKill(process);
            throw;
        }

        return new ProcessOutcome(process.ExitCode, output.ToString());
    }

    private static void Capture(string? line, StringBuilder sink, IProgress<string>? progress)
    {
        if (line is null)
        {
            return;
        }

        lock (sink)
        {
            sink.AppendLine(line);
        }

        progress?.Report(line);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception)
        {
            // The process is already gone, which is the outcome we wanted.
        }
    }

    /// <summary>
    /// Walks up from the executing assembly to find the repository root, identified
    /// by the presence of both the configuration and the Compose file.
    /// </summary>
    public static string DiscoverRepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);

        for (var depth = 0; directory is not null && depth < 12; depth++, directory = directory.Parent)
        {
            var config = Path.Combine(directory.FullName, "config", "risk_config.yaml");
            var compose = Path.Combine(directory.FullName, "lab", "docker-compose.yml");

            if (File.Exists(config) && File.Exists(compose))
            {
                return directory.FullName;
            }
        }

        return Directory.GetCurrentDirectory();
    }
}

/// <summary>The exit code and combined output of a child process.</summary>
public sealed record ProcessOutcome(int ExitCode, string Output)
{
    public bool Succeeded => ExitCode == 0;
}
