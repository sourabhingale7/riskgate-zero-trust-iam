using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace RiskGate.Uat;

/// The outcome of one acceptance check.
public sealed record CheckResult(
    string Group,
    string Id,
    string Description,
    bool Passed,
    string Detail,
    TimeSpan Elapsed,
    bool Skipped = false);

/// A small, dependency-free harness for scripted user-acceptance checks.
/// Every check reports what it expected and what it found, so a reader can audit the
/// comparison rather than trust a bare pass/fail -- the same discipline the derivation
/// verifier applies to the mathematics, applied here to the deployment.
/// A check that cannot run because a prerequisite is absent is skipped and said to
/// be skipped, never silently passed. A green run that quietly tested nothing is
/// worse than a red one.
public sealed class UatRunner
{
    private readonly List<CheckResult> _results = new();
    private string _group = "General";
    private int _counter;

    public IReadOnlyList<CheckResult> Results => _results;

    public int Passed => _results.Count(r => r.Passed && !r.Skipped);

    public int Failed => _results.Count(r => !r.Passed && !r.Skipped);

    public int Skipped => _results.Count(r => r.Skipped);

    public int Total => _results.Count;

    public bool AllPassed => Failed == 0;

    public void Group(string name)
    {
        _group = name;
        Console.WriteLine();
        Console.WriteLine($"  {name}");
        Console.WriteLine("  " + new string('-', Math.Max(60, name.Length)));
    }

    /// Runs one check. An exception is a failure, never a crash.
    public void Check(string description, Func<string> assertion)
    {
        var id = $"UAT-{++_counter:000}";
        var stopwatch = Stopwatch.StartNew();

        try
        {
            var detail = assertion();
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, true, detail, stopwatch.Elapsed));
        }
        catch (SkipException ex)
        {
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, false, ex.Message, stopwatch.Elapsed, Skipped: true));
        }
        catch (Exception ex)
        {
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, false, ex.Message, stopwatch.Elapsed));
        }
    }

    /// Runs an asynchronous check.
    public async Task CheckAsync(string description, Func<Task<string>> assertion)
    {
        var id = $"UAT-{++_counter:000}";
        var stopwatch = Stopwatch.StartNew();

        try
        {
            var detail = await assertion().ConfigureAwait(false);
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, true, detail, stopwatch.Elapsed));
        }
        catch (SkipException ex)
        {
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, false, ex.Message, stopwatch.Elapsed, Skipped: true));
        }
        catch (Exception ex)
        {
            stopwatch.Stop();
            Record(new CheckResult(_group, id, description, false, ex.Message, stopwatch.Elapsed));
        }
    }

    private void Record(CheckResult result)
    {
        _results.Add(result);

        var label = result.Skipped ? "SKIP" : result.Passed ? "PASS" : "FAIL";
        var colour = result.Skipped ? ConsoleColor.Yellow : result.Passed ? ConsoleColor.Green : ConsoleColor.Red;

        var previous = Console.ForegroundColor;
        Console.ForegroundColor = colour;
        Console.Write($"  {label}");
        Console.ForegroundColor = previous;

        Console.WriteLine(FormattableString.Invariant(
            $"  {result.Id}  {Truncate(result.Description, 62),-62} {result.Elapsed.TotalMilliseconds,7:F1} ms"));

        if (!string.IsNullOrWhiteSpace(result.Detail))
        {
            Console.WriteLine($"            {result.Detail}");
        }
    }

    /// Assert a condition, or fail the check with a message that says what was found.
    public static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    /// Skip a check because a prerequisite is absent. Never counted as a pass.
    public static void Skip(string reason) => throw new SkipException(reason);

    public string RenderSummary()
    {
        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine("  " + new string('=', 72));
        sb.AppendLine(FormattableString.Invariant(
            $"  {Passed} passed, {Failed} failed, {Skipped} skipped   ({Total} checks)"));

        if (Failed > 0)
        {
            sb.AppendLine();
            sb.AppendLine("  Failures:");
            foreach (var failure in _results.Where(r => !r.Passed && !r.Skipped))
            {
                sb.AppendLine($"    {failure.Id}  {failure.Description}");
                sb.AppendLine($"          {failure.Detail}");
            }
        }

        if (Skipped > 0)
        {
            sb.AppendLine();
            sb.AppendLine("  Skipped (prerequisite absent -- NOT counted as passes):");
            foreach (var skipped in _results.Where(r => r.Skipped))
            {
                sb.AppendLine($"    {skipped.Id}  {skipped.Description}");
                sb.AppendLine($"          {skipped.Detail}");
            }
        }

        sb.AppendLine("  " + new string('=', 72));
        return sb.ToString();
    }

    /// Writes the results as CSV, for inclusion in a written report.
    public void WriteCsv(string path)
    {
        var lines = new List<string> { "id,group,description,outcome,elapsed_ms,detail" };

        foreach (var r in _results)
        {
            var outcome = r.Skipped ? "skip" : r.Passed ? "pass" : "fail";
            lines.Add(string.Join(",", new[]
            {
                r.Id,
                Csv(r.Group),
                Csv(r.Description),
                outcome,
                r.Elapsed.TotalMilliseconds.ToString("F1", CultureInfo.InvariantCulture),
                Csv(r.Detail),
            }));
        }

        File.WriteAllLines(path, lines);
    }

    private static string Csv(string value)
        => "\"" + (value ?? string.Empty).Replace("\"", "\"\"", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal) + "\"";

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private sealed class SkipException : Exception
    {
        public SkipException(string message)
            : base(message)
        {
        }
    }
}
