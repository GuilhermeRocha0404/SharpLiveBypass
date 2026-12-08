using SharpLiveBypass.Core;

namespace SharpLiveBypass.Tests;

public sealed class AppPathsTests
{
    [Fact]
    public void PathsAreIsolatedFromOriginalGoLiveBypass()
    {
        var root = Path.Combine(Path.GetTempPath(), "SharpLiveBypassTests");
        var paths = new AppPaths(root);

        Assert.Equal(Path.Combine(root, "SharpLiveBypass"), paths.DataDirectory);
        Assert.Equal(Path.Combine(root, "SharpLiveBypass", "wireguard.conf"), paths.WireGuardConfigPath);
        Assert.Equal(Path.Combine(root, "SharpLiveBypass", "wiresock-discord.conf"), paths.WireSockProfilePath);
        Assert.Equal(Path.Combine(root, "GoLiveBypass", "wireguard.conf"), paths.LegacyGoLiveBypassConfigPath);
        Assert.NotEqual(paths.WireGuardConfigPath, paths.LegacyGoLiveBypassConfigPath);
    }

    [Fact]
    public void IsPathInsideDataDirectory_RejectsTraversalAndSiblingFolders()
    {
        var root = Path.Combine(Path.GetTempPath(), "SharpLiveBypassTests");
        var paths = new AppPaths(root);

        Assert.True(paths.IsPathInsideDataDirectory(paths.WireSockProfilePath));
        Assert.False(paths.IsPathInsideDataDirectory(paths.LegacyGoLiveBypassConfigPath));
        Assert.False(paths.IsPathInsideDataDirectory(Path.Combine(paths.DataDirectory, "..", "SharpLiveBypass-evil", "a.conf")));
    }

    [Fact]
    public void CreateDefault_NeverCollidesWithVelopackLocalAppDataInstallDirectory()
    {
        var paths = AppPaths.CreateDefault();
        var velopackInstallDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            AppPaths.AppName);

        Assert.False(
            string.Equals(
                Path.GetFullPath(paths.DataDirectory).TrimEnd('\\', '/'),
                Path.GetFullPath(velopackInstallDir).TrimEnd('\\', '/'),
                StringComparison.OrdinalIgnoreCase));
    }
}
