using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Settings;

namespace SharpLiveBypass.Tests;

public sealed class AppSettingsTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly AppPaths _paths;

    public AppSettingsTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"slb-settings-{Guid.NewGuid():N}");
        _paths = new AppPaths(_tempRoot);
    }

    [Fact]
    public void SaveAndLoad_RoundTripsSettingsSafely()
    {
        var store = new AppSettingsStore(_paths);
        var saved = new AppSettings
        {
            VpnMode = VpnMode.Proton,
            ProtonUsername = "  alice@proton.me  ",
            ProtonCountry = " us ",
            ProtonAvoidFreeMexico = true,
            ProtonAutoFailover = false,
            UpdateChannel = UpdateChannel.Beta,
            LastProtonRoute = new ProtonMeasuredRouteInfo(
                Server: "US-FREE#12",
                Country: "US",
                City: "New York",
                Tier: "Free",
                Load: 42,
                Score: 1.5,
                PingMs: 95,
                Endpoint: "1.2.3.4:51820",
                UpdatedAt: DateTimeOffset.UtcNow,
                DownloadMbps: 120.5,
                UploadMbps: 45.2,
                MeasurementVersion: 5)
        };

        store.Save(saved);
        var loaded = store.Load();

        Assert.Equal(VpnMode.Proton, loaded.VpnMode);
        Assert.Equal("alice@proton.me", loaded.ProtonUsername);
        Assert.Equal("US", loaded.ProtonCountry);
        Assert.True(loaded.ProtonAvoidFreeMexico);
        Assert.False(loaded.ProtonAutoFailover);
        Assert.Equal(UpdateChannel.Beta, loaded.UpdateChannel);
        Assert.NotNull(loaded.LastProtonRoute);
        Assert.Equal("US-FREE#12", loaded.LastProtonRoute!.Server);
    }

    [Fact]
    public void Load_CorruptedJson_FallsBackToDefaults()
    {
        Directory.CreateDirectory(_paths.DataDirectory);
        File.WriteAllText(_paths.SettingsPath, "{ broken json !!!");

        var store = new AppSettingsStore(_paths);
        var loaded = store.Load();

        Assert.Equal(VpnMode.Custom, loaded.VpnMode);
        Assert.True(loaded.ProtonAutoFailover);
        Assert.True(loaded.MinimizeToTrayOnClose);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); } catch { }
    }
}
