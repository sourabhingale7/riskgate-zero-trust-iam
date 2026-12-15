using RiskGate.Core.Configuration;
using RiskGate.Core.Model;

namespace RiskGate.Probe;

/// Runs the two-stage model against certificates served by real hosts, beside the
/// verdict the operating system's own chain builder reaches for the same certificate.
///
///   RiskGate.Probe                        the default set: badssl.com plus live sites
///   RiskGate.Probe github.com bbc.co.uk   any hosts
///   RiskGate.Probe --cert client.pfx      a certificate file instead of a handshake
///   RiskGate.Probe --password secret      the password, if the file is a PKCS#12
///   RiskGate.Probe --csv results.csv      also write a machine-readable row per host
///
/// The comparison itself lives in HostProbe, which the side-by-side
/// window calls too. Neither surface reimplements it.
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        var csvPath = Value(args, "--csv");
        var certPath = Value(args, "--cert");
        var password = Value(args, "--password");

        // A switch consumes the token after it, so both must be dropped before the
        // remainder is read as hosts. Filtering only on the "--" prefix leaves the
        // switch's VALUE behind, and the tool then tries to open a TLS connection to
        // a file path.
        var hosts = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                i++;
                continue;
            }
            hosts.Add(args[i]);
        }

        var config = RiskConfigLoader.Default;
        Banner(config);

        var rows = new List<string>
        {
            "host,os_verdict,os_detail,hours_to_expiry,f_expiry,f_issuer,f_key,f_keyusage," +
            "f_age,f_revocation,s_lin,floor,s_composite,riskgate_decision,fired_floors,divergence",
        };

        if (certPath is not null)
        {
            Console.WriteLine();
            Console.WriteLine(new string('─', 78));
            Console.WriteLine($"  {certPath}   (a certificate file, not a handshake)");
            Console.WriteLine(new string('─', 78));
            Report(HostProbe.FromFile(certPath, config, password), rows);
        }
        else
        {
            var targets = hosts.Count > 0
                ? hosts.Select(h => (Host: h, Why: string.Empty)).ToArray()
                : HostProbe.Default;

            foreach (var (host, why) in targets)
            {
                Console.WriteLine();
                Console.WriteLine(new string('─', 78));
                Console.WriteLine($"  {host}" + (why.Length > 0 ? $"   ({why})" : string.Empty));
                Console.WriteLine(new string('─', 78));

                var outcome = await HostProbe.RunAsync(host, config).ConfigureAwait(false);
                Report(outcome, rows);

                // Spacing between hosts. The badssl.com estate throttles rapid
                // successive handshakes from one address, and an unpaced sweep drops
                // hosts at random.
                if (outcome.Reached)
                {
                    await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
            }
        }

        if (csvPath is not null)
        {
            await File.WriteAllLinesAsync(csvPath, rows).ConfigureAwait(false);
            Console.WriteLine();
            Console.WriteLine($"  {rows.Count - 1} rows written to {csvPath}");
        }

        Footer();
        return 0;
    }

    // -----------------------------------------------------------------------

    private static void Report(HostProbe.Outcome o, List<string> rows)
    {
        if (!o.Reached)
        {
            Console.WriteLine($"  could not reach {o.Host}: {o.Failure}");
            Console.WriteLine("  (a refusal at the transport layer, before any certificate was");
            Console.WriteLine("   presented -- nothing about the model is being reported here)");
            return;
        }

        Console.WriteLine($"  subject      {Trim(o.Subject, 62)}");
        Console.WriteLine($"  issuer       {Trim(o.Issuer, 62)}");
        Console.WriteLine($"  valid        {o.NotBefore:yyyy-MM-dd} to {o.NotAfter:yyyy-MM-dd}");
        Console.WriteLine($"  key          {o.KeyAlgorithm}, {o.EffectiveBits:F0} effective bits");
        Console.WriteLine();

        Console.WriteLine("  INDUSTRY   X509Chain + OS trust store, revocation online");
        Console.WriteLine($"             verdict: {(o.OsValid ? "VALID" : "INVALID")}   {o.OsDetail}");
        Console.WriteLine();

        Console.WriteLine("  RISKGATE   six graded PKI features");
        foreach (var f in o.Features)
        {
            var detail = f.Detail.Length > 0 ? $"   ({f.Detail})" : string.Empty;
            Console.WriteLine($"             {f.Name,-10} {f.Value:F4}{detail}");
        }
        Console.WriteLine($"             S_lin = {o.LinearScore:F4}   floor = {o.FloorValue:F4}"
                          + $"   S = {o.CompositeScore:F4}");

        var floors = o.FiredFloors.Count > 0 ? string.Join(", ", o.FiredFloors) : "none";
        Console.WriteLine($"             verdict: {o.Decision.ToString().ToUpperInvariant()}   floors: {floors}");
        Console.WriteLine();
        Console.WriteLine($"  {o.Divergence}");

        rows.Add(string.Join(",",
            o.Host,
            o.OsValid ? "valid" : "invalid",
            Quote(o.OsDetail),
            o.HoursUntilExpiry.ToString("F1"),
            o.Features[0].Value.ToString("F4"),
            o.Features[1].Value.ToString("F4"),
            o.Features[2].Value.ToString("F4"),
            o.Features[3].Value.ToString("F4"),
            o.Features[4].Value.ToString("F4"),
            o.Features[5].Value.ToString("F4"),
            o.LinearScore.ToString("F5"),
            o.FloorValue.ToString("F5"),
            o.CompositeScore.ToString("F5"),
            o.Decision.ToString().ToLowerInvariant(),
            Quote(floors),
            Quote(o.Divergence)));
    }

    // -----------------------------------------------------------------------

    private static void Banner(RiskConfig config)
    {
        Console.WriteLine();
        Console.WriteLine("  RiskGate -- the model against real certificates");
        Console.WriteLine("  " + new string('═', 76));
        Console.WriteLine("  Two verdicts per host: the operating system's own chain builder with");
        Console.WriteLine("  online revocation, and the graded two-stage risk model.");
        Console.WriteLine();
        Console.WriteLine($"  config      {config.Source}");
        Console.WriteLine($"  thresholds  theta_low = {config.Thresholds.ThetaLow:F2}, "
                          + $"theta_high = {config.Thresholds.ThetaHigh:F2}");
        Console.WriteLine();
        Console.WriteLine("  Only the six PKI features are exercised. A host on the internet has no");
        Console.WriteLine("  device posture, network class or behavioural baseline, so the five");
        Console.WriteLine("  contextual features are held at nominal throughout.");
        Console.WriteLine();
        Console.WriteLine("  READ KEY USAGE WITH CARE. The model scores CLIENT certificates presented");
        Console.WriteLine("  to a policy engine. A public web SERVER certificate carries serverAuth and");
        Console.WriteLine("  usually not clientAuth, so f_keyusage reads 0.50 for almost every host");
        Console.WriteLine("  below. That is the model correctly refusing to treat a server credential");
        Console.WriteLine("  as a client one -- not a defect in the certificate, and not a finding.");
    }

    private static void Footer()
    {
        Console.WriteLine();
        Console.WriteLine("  " + new string('═', 76));
        Console.WriteLine("  These are real certificates, not the synthetic evaluation corpus, and");
        Console.WriteLine("  they are NOT a substitute for it: there is no ground truth here, so no");
        Console.WriteLine("  accuracy can be computed. What this shows is where a graded reading and");
        Console.WriteLine("  a binary one reach different conclusions about the same certificate.");
    }

    private static string Trim(string s, int n)
        => s.Length <= n ? s : s[..(n - 1)] + "…";

    private static string Quote(string s) => $"\"{s.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";

    private static string? Value(string[] args, string name)
    {
        var i = Array.IndexOf(args, name);
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }
}
