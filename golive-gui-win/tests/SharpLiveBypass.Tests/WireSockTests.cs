using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Tests;

public sealed class WireSockTests
{
    [Fact]
    public void WireSockLocator_PicksMatchingHighestSupportedPairAndRejectsMismatchedVersions()
    {
        var mismatched = new WireSockCandidate(
            @"C:\Program Files\WireSock Secure Connect\sdk\wiresock-client.exe",
            @"C:\Program Files\WireSock Secure Connect\sdk\wgbooster.dll",
            new WireSockVersion(3, 8, 2, 1),
            new WireSockVersion(3, 4, 8, 1));

        var fallback = new WireSockCandidate(
            @"C:\Program Files\WireSock Secure Connect\wiresock-client.exe",
            @"C:\Program Files\WireSock Secure Connect\wgbooster.dll",
            new WireSockVersion(3, 4, 8, 1),
            new WireSockVersion(3, 4, 8, 1));

        var resFallback = WireSockLocator.ResolveInstalled([mismatched, fallback]);
        Assert.True(resFallback.Found);
        Assert.True(resFallback.IsFallbackVersion);
        Assert.Equal(fallback.ExecutablePath, resFallback.Candidate!.ExecutablePath);

        var recommended = new WireSockCandidate(
            @"C:\Program Files\WireSock Secure Connect\sdk\wiresock-client.exe",
            @"C:\Program Files\WireSock Secure Connect\sdk\wgbooster.dll",
            new WireSockVersion(3, 8, 2, 1),
            new WireSockVersion(3, 8, 2, 1));

        var resRecommended = WireSockLocator.ResolveInstalled([fallback, recommended]);
        Assert.True(resRecommended.Found);
        Assert.False(resRecommended.IsFallbackVersion);
        Assert.Equal(recommended.ExecutablePath, resRecommended.Candidate!.ExecutablePath);
    }

    [Fact]
    public void OwnershipInspector_ExtractsConfigAndFailsClosedOnAmbiguity()
    {
        var cmd = @"""C:\Program Files\WireSock Secure Connect\sdk\wiresock-client.exe"" run -config ""C:\Users\Guilherme\AppData\Local\SharpLiveBypass\wiresock-discord.conf"" -log-level info";
        Assert.Equal(
            @"c:\users\guilherme\appdata\local\sharplivebypass\wiresock-discord.conf",
            WireSockOwnershipInspector.ExtractConfigArgument(cmd));

        // Escaped quotes, inline --config=, and duplicate flags must fail closed (null).
        Assert.Null(WireSockOwnershipInspector.ExtractConfigArgument(@"wiresock-client.exe run -config=""a.conf"""));
        Assert.Null(WireSockOwnershipInspector.ExtractConfigArgument(@"wiresock-client.exe run -config ""a.conf"" -config ""b.conf"""));
        Assert.Null(WireSockOwnershipInspector.ExtractConfigArgument(@"wiresock-client.exe run -config ""a\"".conf"""));
    }

    [Fact]
    public void OwnershipInspector_NeverClaimsOriginalGoLiveBypassOrUnknownProcess()
    {
        const string sharpConf = @"C:\Users\Guilherme\AppData\Local\SharpLiveBypass\wiresock-discord.conf";
        const string originalConf = @"C:\Users\Guilherme\AppData\Local\GoLiveBypass\wiresock-discord.conf";

        var stoppedServices = new[]
        {
            new WireSockServiceSnapshot("wiresock-client-service", "Missing", null, 0),
            new WireSockServiceSnapshot("wiresock-pro-client-service", "Missing", null, 0)
        };

        // Case 1: Original Electron GoLiveBypass is active -> must be flagged external, NOT owned.
        var externalSnap = new WireSockSystemSnapshot(
            stoppedServices,
            [new WireSockProcessSnapshot(1234, $@"wiresock-client.exe run -config ""{originalConf}""")]);
        var externalEval = WireSockOwnershipInspector.Evaluate(externalSnap, sharpConf);
        Assert.True(externalEval.IsReliable);
        Assert.True(externalEval.IsActive);
        Assert.False(externalEval.IsOwnedByApp);

        // Case 2: SharpLiveBypass itself is active -> owned!
        var ownSnap = new WireSockSystemSnapshot(
            stoppedServices,
            [new WireSockProcessSnapshot(5678, $@"wiresock-client.exe run -config ""{sharpConf}""")]);
        var ownEval = WireSockOwnershipInspector.Evaluate(ownSnap, sharpConf);
        Assert.True(ownEval.IsReliable);
        Assert.True(ownEval.IsActive);
        Assert.True(ownEval.IsOwnedByApp);

        // Case 3: Missing command line on elevated process -> fail closed (unreliable).
        var unknownSnap = new WireSockSystemSnapshot(
            stoppedServices,
            [new WireSockProcessSnapshot(9999, null)]);
        var unknownEval = WireSockOwnershipInspector.Evaluate(unknownSnap, sharpConf);
        Assert.False(unknownEval.IsReliable);
        Assert.False(unknownEval.IsOwnedByApp);
    }

    [Fact]
    public void WireSockLogAnalyzer_SummarizesHandshakeKeepaliveAndSanitizesWarnings()
    {
        var now = new DateTimeOffset(new DateTime(2026, 12, 8, 12, 0, 30, DateTimeKind.Local));
        var log = """
            2026-12-08 11:59:00 {"log_level":"info","message":"Tunnel has started"}
            2026-12-08 11:59:05 {"log_level":"info","message":"Handshake initiation sent"}
            2026-12-08 11:59:06 {"log_level":"info","message":"Handshake response received"}
            2026-12-08 11:59:16 {"log_level":"info","message":"Keepalive packet sent: success"}
            2026-12-08 11:59:20 {"log_level":"warn","message":"Temporary error talking to 198.51.100.10:51820 key AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
            """;

        var summary = WireSockLogAnalyzer.Summarize(log, now);
        Assert.True(summary.HasData);
        Assert.Equal(1, summary.HandshakesSent);
        Assert.Equal(1, summary.HandshakesResponded);
        Assert.Equal(1, summary.KeepaliveOkCount);
        Assert.Equal(1, summary.WarningCount);
        Assert.NotNull(summary.LastWarning);
        Assert.DoesNotContain("198.51.100.10", summary.LastWarning);
        Assert.DoesNotContain("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", summary.LastWarning);
        Assert.Contains("<ip>", summary.LastWarning);
        Assert.Contains("<chave>", summary.LastWarning);
    }

    [Fact]
    public void Supervisor_ParsesArgumentsAndRejectsIncompleteFlags()
    {
        var ok = WireSockSupervisor.TryParseArgs(
            [
                "--supervisor",
                "--config", @"C:\data\wiresock-discord.conf",
                "--result", @"C:\data\result.txt",
                "--stop-flag", @"C:\data\stop.flag",
                "--stdout", @"C:\data\out.log",
                "--stderr", @"C:\data\err.log",
                "--gui-pid", "4242"
            ],
            out var parsed);

        Assert.True(ok);
        Assert.NotNull(parsed);
        Assert.Equal(4242, parsed.GuiPid);

        Assert.False(WireSockSupervisor.TryParseArgs(["--supervisor", "--config", "x"], out _));
        Assert.False(WireSockSupervisor.TryParseArgs(["--other"], out _));
    }
}
