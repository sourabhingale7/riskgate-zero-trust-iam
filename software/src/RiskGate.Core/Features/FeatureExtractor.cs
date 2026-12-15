using RiskGate.Core.Configuration;
using RiskGate.Core.Model;

namespace RiskGate.Core.Features;

/// <summary>
/// Step 1 of the backend pipeline (Derivation Appendix B): raw facts -&gt; normalised
/// risk values in [0, 1], bigger = riskier.
/// <para>
/// Implemented as a pipeline of pure functions so it stays testable and so no
/// extraction path can carry hidden state between requests.
/// </para>
/// </summary>
public sealed class FeatureExtractor
{
    private readonly FeatureMaps _maps;

    public FeatureExtractor(FeatureMaps maps) => _maps = maps;

    public FeatureExtractor(RiskConfig config)
        : this(new FeatureMaps(config))
    {
    }

    public FeatureExtractor()
        : this(new FeatureMaps())
    {
    }

    public FeatureMaps Maps => _maps;

    /// <summary>
    /// Extracts the eleven normalised features. Note that <c>behavioural_deviation</c>
    /// here is the <b>raw</b> value f_behav_raw; the replay fold of §8 happens in
    /// the scorer (Step 2), not here, so the audit envelope can show both.
    /// </summary>
    public FeatureVector Extract(AccessRequest request)
    {
        var cert = request.Certificate;
        var ctx = request.Context;

        var values = new Dictionary<string, double>(StringComparer.Ordinal)
        {
            [FeatureNames.RevocationStatus] = _maps.Revocation(cert.Revocation),
            [FeatureNames.CertExpiry] = _maps.CertExpiry(cert.HoursUntilExpiry),
            [FeatureNames.IssuerTrust] = _maps.IssuerTrust(cert.Issuer),
            [FeatureNames.KeyStrength] = _maps.KeyStrength(cert.EffectiveSecurityBits),
            [FeatureNames.KeyUsageCompliance] = _maps.KeyUsage(cert.KeyUsage),
            [FeatureNames.CertAge] = _maps.CertAge(cert.AgeHours, cert.TotalLifetimeHours),

            [FeatureNames.DeviceCompliance] = _maps.DeviceCompliance(ctx.FailedPostureShare),
            [FeatureNames.NetworkClass] = _maps.Network(ctx.Network),
            [FeatureNames.TimeOfDay] = _maps.TimeOfDay(ctx.HourOfDay),
            [FeatureNames.BehaviouralDeviation] = _maps.BehaviouralDeviationRaw(ctx.MahalanobisDistance),
            [FeatureNames.TokenReplay] = FeatureMaps.TokenReplay(ctx.TokenReplayed),
        };

        return FeatureVector.Create(values);
    }
}
