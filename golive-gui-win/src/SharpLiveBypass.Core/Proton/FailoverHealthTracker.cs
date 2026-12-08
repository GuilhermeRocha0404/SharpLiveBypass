using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Core.Proton;

public enum FailoverHealth
{
    Healthy,
    Failed,
    Unknown
}

public sealed record FailoverHealthSample(
    bool DiscordRunning,
    bool TunnelActive,
    WireSockHealthSummary? WireSockLog);

public sealed record FailoverObservation(
    FailoverHealth Health,
    int ConsecutiveFailures,
    bool Trigger,
    bool InGracePeriod);

/// <summary>
/// Deterministic state machine for automatic route failover.
/// Decides strictly from WireSock tunnel health signals (never external HTTP/IP probes).
/// </summary>
public sealed class FailoverHealthTracker
{
    public const int DefaultFailureThreshold = 4;
    public static readonly TimeSpan DefaultSampleInterval = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan DefaultInitialGrace = TimeSpan.FromSeconds(5);

    private readonly int _failureThreshold;
    private readonly TimeSpan _initialGrace;
    private DateTimeOffset? _startedAt;
    private int _consecutiveFailures;

    public int ConsecutiveFailures => _consecutiveFailures;

    public FailoverHealthTracker(int failureThreshold = DefaultFailureThreshold, TimeSpan? initialGrace = null)
    {
        _failureThreshold = Math.Max(1, failureThreshold);
        _initialGrace = initialGrace ?? DefaultInitialGrace;
    }

    public static FailoverHealth Classify(FailoverHealthSample sample)
    {
        if (!sample.DiscordRunning) return FailoverHealth.Unknown;
        if (!sample.TunnelActive) return FailoverHealth.Failed;

        if (sample.WireSockLog is { HasData: true } log)
        {
            if (WireSockLogAnalyzer.IsPeerUnresponsive(log))
            {
                return FailoverHealth.Failed;
            }

            if (WireSockLogAnalyzer.HasHandshakeInCurrentSession(log))
            {
                return FailoverHealth.Healthy;
            }
        }

        return FailoverHealth.Unknown;
    }

    public void Reset(DateTimeOffset? now = null)
    {
        _startedAt = now ?? DateTimeOffset.UtcNow;
        _consecutiveFailures = 0;
    }

    public FailoverObservation Observe(FailoverHealth health, DateTimeOffset? now = null)
    {
        var current = now ?? DateTimeOffset.UtcNow;
        _startedAt ??= current;
        var inGrace = (current - _startedAt.Value) < _initialGrace;

        if (inGrace || health != FailoverHealth.Failed)
        {
            if (health != FailoverHealth.Failed)
            {
                _consecutiveFailures = 0;
            }
        }
        else
        {
            _consecutiveFailures++;
        }

        return new FailoverObservation(
            Health: health,
            ConsecutiveFailures: _consecutiveFailures,
            Trigger: !inGrace && _consecutiveFailures >= _failureThreshold,
            InGracePeriod: inGrace);
    }
}
