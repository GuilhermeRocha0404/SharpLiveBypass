using SharpLiveBypass.Core.Discord;

namespace SharpLiveBypass.Tests;

public sealed class OfficialDiscordDiscoveryTests
{
    [Fact]
    public void Discover_SelectsHighestSquirrelVersionAndBuildsAllowedApps()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), "SharpLiveBypassDiscordTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var oldDir = Path.Combine(tempRoot, "Discord", "app-1.0.9100");
            var newDir = Path.Combine(tempRoot, "Discord", "app-1.0.91000");
            var ptbDir = Path.Combine(tempRoot, "DiscordPTB", "app-1.0.1120");
            Directory.CreateDirectory(oldDir);
            Directory.CreateDirectory(newDir);
            Directory.CreateDirectory(ptbDir);

            File.WriteAllText(Path.Combine(tempRoot, "Discord", "Update.exe"), "");
            File.WriteAllText(Path.Combine(oldDir, "Discord.exe"), "");
            File.WriteAllText(Path.Combine(newDir, "Discord.exe"), "");
            File.WriteAllText(Path.Combine(ptbDir, "DiscordPTB.exe"), "");

            var discovery = new OfficialDiscordDiscovery();
            var results = discovery.Discover([tempRoot]);

            Assert.Equal(2, results.Count);

            var stable = Assert.Single(results, r => r.Channel == OfficialDiscordChannel.Stable);
            Assert.Equal(Path.GetFullPath(Path.Combine(newDir, "Discord.exe")), stable.ExecutablePath);
            Assert.NotNull(stable.SquirrelUpdaterPath);

            var allowed = OfficialDiscordDiscovery.BuildAllowedAppEntries(results);
            Assert.Contains(stable.ExecutablePath, allowed);
            Assert.Contains(stable.AppDirectory, allowed);
            Assert.Contains("Discord.exe", allowed);
            Assert.Contains("DiscordPTB.exe", allowed);
            Assert.Contains(Path.GetFullPath(stable.SquirrelUpdaterPath!), allowed);
            Assert.DoesNotContain("Update.exe", allowed, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }
}
