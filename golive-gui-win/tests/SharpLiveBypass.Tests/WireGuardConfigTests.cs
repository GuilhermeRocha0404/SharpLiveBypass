using System.Net;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.WireGuard;

namespace SharpLiveBypass.Tests;

public sealed class WireGuardConfigTests
{
    private const string ValidPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    private const string ValidPublicKey = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    private static string SampleValidConfig => $"""
        [Interface]
        PrivateKey = {ValidPrivateKey}
        Address = 10.2.0.2/32
        DNS = 10.2.0.1
        PostUp = calc.exe
        PreDown = whoami

        [Peer]
        PublicKey = {ValidPublicKey}
        AllowedIPs = 0.0.0.0/0, ::/0
        Endpoint = 198.51.100.10:51820
        PersistentKeepalive = 25
        #@ws:AllowedApps = cmd.exe
        """;

    [Fact]
    public async Task ValidateAsync_AcceptsValidDirectIpConfig()
    {
        var result = await WireGuardConfigValidator.ValidateAsync(SampleValidConfig);

        Assert.True(result.IsValid);
        Assert.Equal("10.2.0.2/32", result.InterfaceAddress);
        Assert.Equal("198.51.100.10:51820", result.Endpoint);
        Assert.Equal("198.51.100.10", result.ResolvedIp);
    }

    [Fact]
    public async Task ValidateAsync_RejectsInvalidKeyAndInvalidPort()
    {
        var badKey = SampleValidConfig.Replace(ValidPrivateKey, "not-a-valid-key");
        var resBadKey = await WireGuardConfigValidator.ValidateAsync(badKey);
        Assert.False(resBadKey.IsValid);
        Assert.Contains("PrivateKey", resBadKey.Error);

        var badPort = SampleValidConfig.Replace("198.51.100.10:51820", "198.51.100.10:99999");
        var resBadPort = await WireGuardConfigValidator.ValidateAsync(badPort);
        Assert.False(resBadPort.IsValid);
        Assert.Contains("Porta", resBadPort.Error);
    }

    [Fact]
    public async Task ValidateAsync_UsesDnsResolverForHostnames()
    {
        var hostConf = SampleValidConfig.Replace("198.51.100.10:51820", "vpn.example.test:51820");
        var fakeDns = new StubDnsResolver(IPAddress.Parse("203.0.113.42"));

        var result = await WireGuardConfigValidator.ValidateAsync(hostConf, resolveDns: true, dnsResolver: fakeDns);
        Assert.True(result.IsValid);
        Assert.Equal("203.0.113.42", result.ResolvedIp);
    }

    [Fact]
    public void BuildWireSockProfile_StripsHooksAndDnsAndPlacesAllowedAppsInsidePeer()
    {
        var allowed = WireSockConfigBuilder.FormatAllowedApps([@"C:\Users\Test\AppData\Local\Discord\app-1.0\Discord.exe"]);
        var built = WireSockConfigBuilder.BuildWireSockProfile(SampleValidConfig, allowed);

        Assert.DoesNotContain("PostUp", built, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("PreDown", built, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("DNS =", built, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("cmd.exe", built, StringComparison.OrdinalIgnoreCase);

        var peerIndex = built.IndexOf("[Peer]", StringComparison.OrdinalIgnoreCase);
        var allowedIndex = built.IndexOf("#@ws:AllowedApps =", StringComparison.OrdinalIgnoreCase);
        Assert.True(peerIndex >= 0);
        Assert.True(allowedIndex > peerIndex);
        Assert.Contains(@"Discord.exe", built);
    }

    [Fact]
    public async Task ConfigStore_ImportsLegacyGoLiveBypassConfigAsIsolatedCopy()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "SharpLiveBypassStoreTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var paths = new AppPaths(tempRoot);
            Directory.CreateDirectory(Path.GetDirectoryName(paths.LegacyGoLiveBypassConfigPath)!);
            await File.WriteAllTextAsync(paths.LegacyGoLiveBypassConfigPath, SampleValidConfig);

            var store = new WireGuardConfigStore(paths);
            Assert.True(store.CanImportFromLegacyGoLiveBypass());
            Assert.False(store.HasConfiguredProfile());

            var imported = await store.ImportFromLegacyGoLiveBypassAsync(resolveDns: false);
            Assert.True(imported.IsValid);
            Assert.True(store.HasConfiguredProfile());

            // Original file remains untouched.
            Assert.Equal(SampleValidConfig, await File.ReadAllTextAsync(paths.LegacyGoLiveBypassConfigPath));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    private sealed class StubDnsResolver(IPAddress address) : IDnsResolver
    {
        public Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default) =>
            Task.FromResult(new[] { address });
    }
}
