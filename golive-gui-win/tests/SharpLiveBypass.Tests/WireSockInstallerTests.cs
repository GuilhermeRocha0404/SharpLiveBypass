using System.Net;
using System.Runtime.InteropServices;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Tests;

public sealed class WireSockInstallerTests
{
    [Fact]
    public void GetPinnedRelease_ReturnsOfficialUrlAndSha256ForAllSupportedArchitectures()
    {
        var (x64Url, x64Hash) = WireSockInstaller.GetPinnedRelease(Architecture.X64);
        Assert.True(WireSockInstaller.IsAllowedDownloadUri(x64Url));
        Assert.Equal("3fa1ca6e595ff64ee638ccda8c14c8c5c6b65099130c4345f94464bcc3a0469c", x64Hash);

        var (_, x86Hash) = WireSockInstaller.GetPinnedRelease(Architecture.X86);
        Assert.Equal("5e6ff229c3ddc5fbe136b2db0ff19433a80a6ae8228584da0b88c422a73a0b17", x86Hash);

        var (_, armHash) = WireSockInstaller.GetPinnedRelease(Architecture.Arm64);
        Assert.Equal("725e3b671118d63a0d6de95756540f0d297bcb7b2eaff665b8726bdd628407b3", armHash);
    }

    [Theory]
    [InlineData("https://wiresock.net/download.exe", true)]
    [InlineData("https://cdn.wiresock.net/releases/sdk.exe", true)]
    [InlineData("http://wiresock.net/download.exe", false)]
    [InlineData("https://evil-wiresock.net/download.exe", false)]
    [InlineData("https://example.com/wiresock.exe", false)]
    public void IsAllowedDownloadUri_EnforcesHttpsAndWireSockDomain(string url, bool expected)
    {
        Assert.Equal(expected, WireSockInstaller.IsAllowedDownloadUri(new Uri(url)));
    }

    [Fact]
    public void ClassifyEnvironment_DetectsCompatibleStaleNoneAndForeignLocation()
    {
        var notFound = new WireSockResolution(false);
        var compatible = new WireSockResolution(
            true,
            new WireSockCandidate(@"C:\Program Files\WireSock Secure Connect\bin\wiresock-client.exe", @"C:\Program Files\WireSock Secure Connect\bin\wgbooster.dll", new WireSockVersion(3, 8, 2, 1), new WireSockVersion(3, 8, 2, 1)),
            false);
        var fallback = new WireSockResolution(
            true,
            new WireSockCandidate(@"C:\Program Files\WireSock Secure Connect\bin\wiresock-client.exe", @"C:\Program Files\WireSock Secure Connect\bin\wgbooster.dll", new WireSockVersion(3, 4, 8, 1), new WireSockVersion(3, 4, 8, 1)),
            true);

        Assert.Equal(WireSockInstallState.None, WireSockInstaller.ClassifyEnvironment(notFound, [], false, "C:").State);
        Assert.Equal(WireSockInstallState.Compatible, WireSockInstaller.ClassifyEnvironment(compatible, [], true, "C:").State);
        Assert.Equal(WireSockInstallState.Stale, WireSockInstaller.ClassifyEnvironment(fallback, [], true, "C:").State);
        Assert.Equal(WireSockInstallState.Stale, WireSockInstaller.ClassifyEnvironment(notFound, [], true, "C:").State);

        var foreignEntries = new[] { new WireSockUninstallEntry("WireSock Secure Connect", "3.4.0", @"D:\Program Files\WireSock") };
        var blocked = WireSockInstaller.ClassifyEnvironment(notFound, foreignEntries, false, "C:");
        Assert.Equal(WireSockInstallState.ForeignLocationBlocked, blocked.State);
        Assert.Equal(@"D:\Program Files\WireSock", blocked.ForeignLocationPath);
    }

    [Fact]
    public void ExitCodesAndTransientHttpStatuses_AreClassifiedCorrectly()
    {
        Assert.True(WireSockInstaller.IsRebootRequiredExitCode(3010));
        Assert.True(WireSockInstaller.IsRebootRequiredExitCode(1641));
        Assert.False(WireSockInstaller.IsRebootRequiredExitCode(0));

        Assert.True(WireSockInstaller.IsUserCancelledExitCode(1223));
        Assert.True(WireSockInstaller.IsProductAbsentUninstallExitCode(1605));
        Assert.True(WireSockInstaller.IsProductAbsentUninstallExitCode(1614));

        Assert.True(WireSockInstaller.IsTransientHttpStatus(HttpStatusCode.TooManyRequests));
        Assert.True(WireSockInstaller.IsTransientHttpStatus(HttpStatusCode.BadGateway));
        Assert.True(WireSockInstaller.IsTransientHttpStatus(HttpStatusCode.ServiceUnavailable));
        Assert.True(WireSockInstaller.IsTransientHttpStatus(HttpStatusCode.GatewayTimeout));
        Assert.False(WireSockInstaller.IsTransientHttpStatus(HttpStatusCode.NotFound));
    }

    [Fact]
    public void RebootMarker_BlocksWithinSameBootAndClearsAfterReboot()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"slb-reboot-{Guid.NewGuid():N}");
        try
        {
            var paths = new AppPaths(tempRoot);
            var now = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);
            long uptimeMs = 3_600_000; // booted at 11:00:00

            var installer = new WireSockInstaller(paths, utcNow: () => now, tickCount64: () => uptimeMs);
            installer.WriteRebootPendingMarker(3010);

            // 5 minutes later in same boot (boot still ~11:00:00)
            now = now.AddMinutes(5);
            uptimeMs += 300_000;
            Assert.True(installer.IsRebootPendingInCurrentBoot(out var marker));
            Assert.NotNull(marker);
            Assert.Equal(3010, marker!.ExitCode);

            // Simulate reboot: uptime resets to 30 seconds (new boot at 12:04:30)
            uptimeMs = 30_000;
            Assert.False(installer.IsRebootPendingInCurrentBoot(out _));
            Assert.False(File.Exists(paths.WireSockRebootMarkerPath));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }
}
