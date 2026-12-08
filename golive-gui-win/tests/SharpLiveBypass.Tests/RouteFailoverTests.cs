using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Proton;
using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Tests;

public sealed class RouteFailoverTests : IDisposable
{
    private readonly string _tempRoot;

    public RouteFailoverTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"slb-failover-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempRoot);
    }

    [Fact]
    public void WireSockLogAnalyzer_DetectsSixConsecutiveUnansweredHandshakesAndResetsOnResponse()
    {
        var now = new DateTimeOffset(new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Local));
        var head = "2026-12-08 11:00:00 {\"log_level\":\"info\",\"message\":\"Tunnel has started\"}\n";
        var lines = new List<string>();
        for (var i = 0; i < 6; i++)
        {
            var ts = now.AddSeconds(-40 + (i * 5));
            lines.Add($"{ts:yyyy-MM-dd HH:mm:ss} {{\"log_level\":\"info\",\"message\":\"Handshake initiation sent\"}}");
        }

        var unresponsive = WireSockLogAnalyzer.Summarize(string.Join("\n", lines), now, headContent: head);
        Assert.Equal(6, unresponsive.ConsecutiveUnansweredHandshakes);
        Assert.True(WireSockLogAnalyzer.IsPeerUnresponsive(unresponsive));
        Assert.NotNull(unresponsive.TunnelStartedAgoSeconds);

        lines.Add($"{now.AddSeconds(-2):yyyy-MM-dd HH:mm:ss} {{\"log_level\":\"info\",\"message\":\"Handshake response received\"}}");
        var recovered = WireSockLogAnalyzer.Summarize(string.Join("\n", lines), now, headContent: head);
        Assert.Equal(0, recovered.ConsecutiveUnansweredHandshakes);
        Assert.False(WireSockLogAnalyzer.IsPeerUnresponsive(recovered));
        Assert.True(WireSockLogAnalyzer.HasHandshakeInCurrentSession(recovered));
    }

    [Fact]
    public void FailoverHealthTracker_RespectsInitialGraceAndResetsOnHealthy()
    {
        var start = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
        var tracker = new FailoverHealthTracker(failureThreshold: 4, initialGrace: TimeSpan.FromSeconds(5));
        tracker.Reset(start);

        // Within grace period -> must not count or trigger
        var inGrace = tracker.Observe(FailoverHealth.Failed, start.AddSeconds(3));
        Assert.True(inGrace.InGracePeriod);
        Assert.False(inGrace.Trigger);
        Assert.Equal(0, inGrace.ConsecutiveFailures);

        // 3 failures -> not yet
        for (var i = 1; i <= 3; i++)
        {
            var obs = tracker.Observe(FailoverHealth.Failed, start.AddSeconds(5 + i * 3));
            Assert.False(obs.Trigger);
            Assert.Equal(i, obs.ConsecutiveFailures);
        }

        // Healthy resets counter
        var ok = tracker.Observe(FailoverHealth.Healthy, start.AddSeconds(20));
        Assert.Equal(0, ok.ConsecutiveFailures);

        // 4 consecutive failures after recovery triggers failover
        FailoverObservation? last = null;
        for (var i = 1; i <= 4; i++)
        {
            last = tracker.Observe(FailoverHealth.Failed, start.AddSeconds(20 + i * 3));
        }

        Assert.NotNull(last);
        Assert.True(last!.Trigger);
    }

    [Fact]
    public void ProtonRoutePoolStore_EnforcesPathTraversalAndExpiryMargin()
    {
        var poolDir = Path.Combine(_tempRoot, "pool");
        Directory.CreateDirectory(poolDir);

        Assert.NotNull(ProtonRoutePoolStore.SafeRoutePoolPath(poolDir, Path.Combine(poolDir, "route-00.conf")));
        Assert.Null(ProtonRoutePoolStore.SafeRoutePoolPath(poolDir, Path.Combine(poolDir, "..", "evil.conf")));
        Assert.Null(ProtonRoutePoolStore.SafeRoutePoolPath(poolDir, "route-00.conf\0.txt"));

        var now = DateTimeOffset.UtcNow;
        var expiringSoon = new ProtonRouteMetadata("US-FREE#1", "US", "NY", "Free", 10, 1.0, 80, "1.2.3.4:51820", Path.Combine(poolDir, "r.conf"), ExpiresAt: now.AddSeconds(60).ToUnixTimeSeconds());
        var validRoute = expiringSoon with { ExpiresAt = now.AddHours(2).ToUnixTimeSeconds() };

        Assert.False(ProtonRoutePoolStore.IsCandidateUsable(expiringSoon, now));
        Assert.True(ProtonRoutePoolStore.IsCandidateUsable(validRoute, now));
    }

    [Fact]
    public void AutomaticExcludedCountries_ExcludesMexicoOnlyWhenRequested()
    {
        Assert.Equal("BR", ProtonOptimizationCoordinator.AutomaticExcludedCountries(null, freeOnly: true, avoidFreeMexico: false));
        Assert.Equal("BR,MX", ProtonOptimizationCoordinator.AutomaticExcludedCountries(null, freeOnly: true, avoidFreeMexico: true));
        Assert.Equal("BR", ProtonOptimizationCoordinator.AutomaticExcludedCountries("MX", freeOnly: true, avoidFreeMexico: true));
        Assert.Equal("BR", ProtonOptimizationCoordinator.AutomaticExcludedCountries(null, freeOnly: false, avoidFreeMexico: true));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }
}
