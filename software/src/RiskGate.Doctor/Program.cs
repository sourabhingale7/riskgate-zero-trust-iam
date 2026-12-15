using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text;

namespace RiskGate.Doctor;

/// Audits everything RiskGate needs from the host, and installs what it can.
///
///   RiskGate.Doctor            audit only; exit 0 when the machine is ready
///   RiskGate.Doctor --fix      install and enable what is missing
///   RiskGate.Doctor --quiet    no banner; one line per check (for scripting)
///
/// Exit codes are chosen so a caller can act on them without parsing output:
///   0     ready
///   1     something is missing that this tool cannot fix
///   3010  fixed, but Windows must restart before it takes effect
internal static class Program
{
    private const int ExitReady = 0;
    private const int ExitBlocked = 1;
    private const int ExitRebootRequired = 3010;

    // The seven host ports lab/docker-compose.yml binds.
    private static readonly (int Port, string Service)[] Ports =
    [
        (18000, "risk-engine"), (18080, "keycloak"), (18081, "nginx admin"),
        (8443, "nginx https"), (19000, "step-ca"), (19200, "elasticsearch"),
        (15601, "kibana"),
    ];

    // Eight images totalling ~5.5 GB, plus containers and volumes. Twelve leaves
    // room for the install itself and for Docker's own virtual disk to grow.
    private const long RequiredFreeBytes = 12L * 1024 * 1024 * 1024;

    private static bool _fix;
    private static bool _quiet;
    private static bool _rebootNeeded;

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        _fix = args.Contains("--fix", StringComparer.OrdinalIgnoreCase);
        _quiet = args.Contains("--quiet", StringComparer.OrdinalIgnoreCase);

        if (!_quiet)
        {
            Console.WriteLine();
            Console.WriteLine("  RiskGate -- environment check");
            Console.WriteLine("  " + new string('─', 68));
            Console.WriteLine(_fix
                ? "  Installing and enabling what is missing."
                : "  Auditing only. Re-run with --fix to install what is missing.");
            Console.WriteLine();
        }

        var checks = new List<Check>
        {
            new("64-bit Windows", Severity.Blocker, Is64Bit, null,
                "RiskGate and Docker Desktop are 64-bit only."),

            new("Windows 10 21H2 (build 19044) or later", Severity.Blocker, IsBuildSupported, null,
                "The WSL 2 backend Docker Desktop needs does not exist on earlier builds."),

            new("Hardware virtualization enabled", Severity.Blocker, IsVirtualizationEnabled, null,
                "Enable Intel VT-x / AMD-V in the firmware (BIOS/UEFI) setup. No software can turn this on."),

            new("Windows feature: VirtualMachinePlatform", Severity.Required,
                () => IsFeatureEnabled("VirtualMachinePlatform"),
                () => EnableFeature("VirtualMachinePlatform"),
                "Required by the WSL 2 backend."),

            new("Windows feature: Windows Subsystem for Linux", Severity.Required,
                () => IsFeatureEnabled("Microsoft-Windows-Subsystem-Linux"),
                () => EnableFeature("Microsoft-Windows-Subsystem-Linux"),
                "Required by the WSL 2 backend."),

            new("WSL 2 kernel installed", Severity.Required, IsWslReady, InstallWsl,
                "Docker Desktop runs its engine inside WSL 2."),

            new("Docker Desktop installed", Severity.Required, IsDockerInstalled, InstallDocker,
                "The eight-service laboratory runs on it. ~600 MB download."),

            new("Docker engine responding", Severity.Advisory, IsDockerRunning, StartDocker,
                "Start Docker Desktop. The client runs without it and reports the engine unreachable."),

            new($"At least {RequiredFreeBytes / (1024 * 1024 * 1024)} GB free on the system drive",
                Severity.Required, HasDiskSpace, null,
                "The eight container images are about 5.5 GB before volumes and logs."),

            new("The seven laboratory ports are free", Severity.Advisory, ArePortsFree, null,
                "Another process is listening on a port the stack needs. Stop it, or override the port in lab/.env."),
        };

        var failed = new List<Check>();
        var unknown = new List<Check>();

        foreach (var check in checks)
        {
            var ok = Safely(check.Detect);

            if (ok == false && _fix && check.Fix is not null)
            {
                Report(check.Name, State.Fixing, check.Detail);
                var fixedNow = Safely(() => check.Fix()) == true;
                ok = fixedNow && Safely(check.Detect) != false;

                // A feature enabled by DISM reports as enabled only after restart,
                // so treat "the fix ran without error" as success and let the
                // reboot flag carry the caveat rather than failing the check.
                if (ok != true && fixedNow)
                {
                    ok = true;
                }
            }

            var state = ok switch
            {
                true => State.Ok,
                false => State.Missing,
                null => State.Unknown,
            };
            Report(check.Name, state, state == State.Ok ? null : check.Detail);

            if (ok == false)
            {
                failed.Add(check);
            }
            else if (ok is null)
            {
                unknown.Add(check);
            }
        }

        return Summarise(failed, unknown);
    }

    // -----------------------------------------------------------------------
    // Detection
    // -----------------------------------------------------------------------

    private static bool? Is64Bit() => Environment.Is64BitOperatingSystem;

    private static bool? IsBuildSupported()
    {
        // Read the build from the registry rather than Environment.OSVersion:
        // OSVersion reports the compatibility-shimmed value unless the manifest
        // declares support, and a wrong answer here would be a wrong blocker.
        var build = Microsoft.Win32.Registry.GetValue(
            @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber", "0") as string;
        return int.TryParse(build, out var n) && n >= 19044;
    }

    private static bool? IsVirtualizationEnabled()
    {
        // Two signals, because neither alone is reliable. Once Hyper-V is running
        // the firmware flag reads False on many machines -- the hypervisor has
        // taken the extensions -- so HypervisorPresent being true is itself proof
        // that virtualization is on.
        if (Cim("Win32_ComputerSystem", "HypervisorPresent") is "True")
        {
            return true;
        }
        return Cim("Win32_Processor", "VirtualizationFirmwareEnabled") is "True";
    }

    private static bool? IsFeatureEnabled(string feature)
    {
        var result = Run("dism.exe", $"/online /english /get-featureinfo /featurename:{feature}");

        if (result.Output.Contains("State : Enabled", StringComparison.OrdinalIgnoreCase)
            || result.Output.Contains("State : Enable Pending", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        if (result.Output.Contains("State : Disabled", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // DISM answered neither. Almost always because it was run without
        // administrator, where it exits before reporting anything.
        //
        // Returning false here would be a lie of exactly the kind this artefact
        // argues against elsewhere: it would report an enabled feature as missing
        // on any machine where the check happened to run unelevated, and the
        // remedy it printed would be for a problem that did not exist. Unknown is
        // a third answer and is reported as one.
        return null;
    }

    private static bool? IsWslReady()
    {
        // wsl.exe writes UTF-16LE, so reading it as UTF-8 yields text with a null
        // byte between every character and every match silently fails.
        var result = Run("wsl.exe", "--status", Encoding.Unicode);
        if (result.ExitCode != 0)
        {
            return false;
        }
        var version = Run("wsl.exe", "--version", Encoding.Unicode);
        return version.ExitCode == 0 && version.Output.Contains("WSL", StringComparison.OrdinalIgnoreCase);
    }

    private static bool? IsDockerInstalled()
    {
        var exe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Docker", "Docker", "Docker Desktop.exe");
        if (File.Exists(exe))
        {
            return true;
        }
        return Microsoft.Win32.Registry.GetValue(
            @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Docker Desktop",
            "DisplayVersion", null) is not null;
    }

    private static bool? IsDockerRunning() => Run("docker.exe", "info --format {{.ServerVersion}}").ExitCode == 0;

    private static bool? HasDiskSpace()
    {
        var root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.System)) ?? "C:\\";
        return new DriveInfo(root).AvailableFreeSpace >= RequiredFreeBytes;
    }

    private static bool? ArePortsFree()
    {
        var listening = IPGlobalProperties.GetIPGlobalProperties()
            .GetActiveTcpListeners().Select(e => e.Port).ToHashSet();

        // A port held by the stack itself is not a conflict: re-running the check
        // on a machine where RiskGate is already up must not report a problem.
        if (IsDockerRunning() == true
            && Run("docker.exe", "compose ls --format json").Output.Contains("riskgate", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var clashes = Ports.Where(p => listening.Contains(p.Port)).ToArray();
        if (clashes.Length == 0)
        {
            return true;
        }
        if (!_quiet)
        {
            foreach (var (port, service) in clashes)
            {
                Console.WriteLine($"        port {port} ({service}) is already in use");
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // Fixes
    // -----------------------------------------------------------------------

    private static bool EnableFeature(string feature)
    {
        // /norestart so several features can be enabled in one pass and the
        // machine restarted once at the end rather than after each.
        var result = Run("dism.exe", $"/online /english /enable-feature /featurename:{feature} /all /norestart");
        if (result.ExitCode == 3010)
        {
            _rebootNeeded = true;
            return true;
        }
        if (result.ExitCode == 0)
        {
            _rebootNeeded = true;   // a newly enabled feature is pending until restart
            return true;
        }
        return false;
    }

    private static bool InstallWsl()
    {
        // --no-distribution because Docker Desktop supplies its own WSL images;
        // installing Ubuntu here would leave the user with a distribution they
        // did not ask for and a first-run account prompt they cannot answer
        // unattended.
        var result = Run("wsl.exe", "--install --no-distribution", Encoding.Unicode);
        if (result.ExitCode != 0)
        {
            // Older builds have no --no-distribution; fall back to the update path.
            result = Run("wsl.exe", "--update", Encoding.Unicode);
        }
        Run("wsl.exe", "--set-default-version 2", Encoding.Unicode);
        _rebootNeeded = true;
        return result.ExitCode == 0;
    }

    private static bool InstallDocker()
    {
        var installer = Path.Combine(Path.GetTempPath(), "DockerDesktopInstaller.exe");

        if (!_quiet)
        {
            Console.WriteLine("        downloading Docker Desktop (~600 MB) …");
        }

        try
        {
            // Downloaded here rather than chained as a Burn remote payload on
            // purpose: Burn verifies a remote payload against a hash fixed at
            // build time, and Docker Desktop releases roughly monthly, so a
            // pinned hash would start failing on machines that had done nothing
            // wrong. Fetching over TLS from Docker's own host at install time
            // always gets the current release.
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(30) };
            using var response = http.GetAsync(
                "https://desktop.docker.com/win/main/amd64/Docker%20Desktop%20Installer.exe",
                HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();
            response.EnsureSuccessStatusCode();

            using (var source = response.Content.ReadAsStream())
            using (var file = File.Create(installer))
            {
                source.CopyTo(file);
            }
        }
        catch (Exception ex)
        {
            if (!_quiet)
            {
                Console.WriteLine($"        download failed: {ex.Message}");
                Console.WriteLine("        install manually from https://www.docker.com/products/docker-desktop/");
            }
            return false;
        }

        if (!_quiet)
        {
            Console.WriteLine("        installing …");
        }

        // Docker's own documented unattended switches. The licence is accepted
        // here because running this tool with --fix, documented as installing
        // Docker Desktop, is itself the informed request to do so.
        var result = Run(installer, "install --quiet --accept-license");
        try
        {
            File.Delete(installer);
        }
        catch (IOException)
        {
            // A locked temp file is not worth failing the install over.
        }

        if (result.ExitCode is 0 or 3010)
        {
            _rebootNeeded = true;
            return true;
        }
        return false;
    }

    private static bool StartDocker()
    {
        var exe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Docker", "Docker", "Docker Desktop.exe");
        if (!File.Exists(exe))
        {
            return false;
        }

        Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true });

        // The engine takes tens of seconds to accept connections after the UI
        // appears, so this waits for the daemon rather than for the process.
        for (var i = 0; i < 40; i++)
        {
            Thread.Sleep(3000);
            if (IsDockerRunning() == true)
            {
                return true;
            }
        }
        return false;
    }

    // -----------------------------------------------------------------------
    // Plumbing
    // -----------------------------------------------------------------------

    private static int Summarise(List<Check> failed, List<Check> unknown)
    {
        var blockers = failed.Where(c => c.Level == Severity.Blocker).ToArray();
        var required = failed.Where(c => c.Level == Severity.Required).ToArray();

        Console.WriteLine();

        if (unknown.Count > 0)
        {
            Console.WriteLine("  COULD NOT DETERMINE");
            foreach (var c in unknown)
            {
                Console.WriteLine($"    {c.Name}");
            }
            Console.WriteLine("    DISM did not answer. Run this tool as administrator and try again.");
            Console.WriteLine();
        }
        if (blockers.Length > 0)
        {
            Console.WriteLine("  CANNOT PROCEED");
            foreach (var c in blockers)
            {
                Console.WriteLine($"    {c.Name}");
                Console.WriteLine($"      {c.Detail}");
            }
            return ExitBlocked;
        }

        if (_rebootNeeded)
        {
            Console.WriteLine("  RESTART REQUIRED");
            Console.WriteLine("    Windows features were enabled. Restart, then run this again.");
            return ExitRebootRequired;
        }

        if (required.Length > 0)
        {
            Console.WriteLine(_fix ? "  STILL MISSING" : "  MISSING -- re-run with --fix");
            foreach (var c in required)
            {
                Console.WriteLine($"    {c.Name}");
                Console.WriteLine($"      {c.Detail}");
            }
            return ExitBlocked;
        }

        if (unknown.Count > 0)
        {
            Console.WriteLine("  PROBABLY READY -- but the checks above could not be confirmed.");
            return ExitReady;
        }

        Console.WriteLine(failed.Count == 0
            ? "  READY -- every prerequisite is in place."
            : "  READY -- with advisories above. The laboratory will start.");
        return ExitReady;
    }

    private static void Report(string name, State state, string? detail)
    {
        var (mark, colour) = state switch
        {
            State.Ok => ("OK", ConsoleColor.Green),
            State.Fixing => ("FIXING", ConsoleColor.Cyan),
            State.Unknown => ("UNKNOWN", ConsoleColor.DarkYellow),
            _ => ("MISSING", ConsoleColor.Yellow),
        };

        var previous = Console.ForegroundColor;
        Console.ForegroundColor = colour;
        Console.Write($"  [{mark.Trim(),-7}] ");
        Console.ForegroundColor = previous;
        Console.WriteLine(name);

        if (detail is not null && state == State.Missing && !_quiet)
        {
            Console.WriteLine($"        {detail}");
        }
    }

    private static bool? Safely(Func<bool?> f)
    {
        try
        {
            return f();
        }
        catch (Exception)
        {
            // A detection that throws has not established anything, so it reports
            // unknown rather than missing. Nothing here is worth taking the whole
            // audit down for.
            return null;
        }
    }

    /// One CIM property, read through the in-box PowerShell rather than through
    /// System.Management.
    ///
    /// System.Management is not trim-compatible: it drags in System.CodeDom and
    /// fails the linker outright, which would force the whole tool to ship
    /// untrimmed at 65 MB. This tool already shells out to dism, wsl and docker,
    /// so one more in-box process is no new kind of dependency, and it takes the
    /// payload down by a factor of four.
    private static string? Cim(string @class, string property)
    {
        var result = Run("powershell.exe",
            $"-NoProfile -NonInteractive -Command \"(Get-CimInstance {@class} | Select-Object -First 1).{property}\"");
        var value = result.Output.Trim();
        return result.ExitCode == 0 && value.Length > 0 ? value : null;
    }

    private static ProcessResult Run(string exe, string arguments, Encoding? encoding = null)
    {
        var info = new ProcessStartInfo(exe, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = encoding,
            StandardErrorEncoding = encoding,
        };

        try
        {
            using var process = Process.Start(info);
            if (process is null)
            {
                return new ProcessResult(-1, string.Empty);
            }
            var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
            process.WaitForExit();
            return new ProcessResult(process.ExitCode, output);
        }
        catch (Exception ex)
        {
            return new ProcessResult(-1, ex.Message);
        }
    }

    private enum Severity { Blocker, Required, Advisory }
    private enum State { Ok, Missing, Fixing, Unknown }

    private sealed record Check(
        string Name, Severity Level, Func<bool?> Detect, Func<bool>? Fix, string Detail);

    private sealed record ProcessResult(int ExitCode, string Output);
}
