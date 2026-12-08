using SharpLiveBypass.Core;
using SharpLiveBypass.Core.SystemIntegration;

namespace SharpLiveBypass.Tests;

public sealed class WindowsStartupManagerTests
{
    private sealed class InMemoryRunStore : IRegistryRunStore
    {
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool IgnoreWrites { get; set; }
        public bool IgnoreDeletes { get; set; }

        public string? GetValue(string valueName) =>
            Values.TryGetValue(valueName, out var value) ? value : null;

        public void SetValue(string valueName, string value)
        {
            if (!IgnoreWrites)
            {
                Values[valueName] = value;
            }
        }

        public void DeleteValue(string valueName)
        {
            if (!IgnoreDeletes)
            {
                Values.Remove(valueName);
            }
        }
    }

    [Fact]
    public void SetEnabled_True_WritesQuotedExecutablePathWithHiddenFlag()
    {
        var store = new InMemoryRunStore();
        var manager = new WindowsStartupManager(store);

        var result = manager.SetEnabled(true, @"C:\Program Files\SharpLiveBypass\SharpLiveBypass.exe");

        Assert.True(result.Success);
        Assert.True(result.Enabled);
        Assert.True(manager.IsEnabled());
        Assert.Equal(
            "\"C:\\Program Files\\SharpLiveBypass\\SharpLiveBypass.exe\" --hidden",
            store.GetValue(AppPaths.StartupRegistryValueName));
    }

    [Fact]
    public void SetEnabled_False_RemovesEntryAndConfirmsDeletion()
    {
        var store = new InMemoryRunStore();
        var manager = new WindowsStartupManager(store);

        manager.SetEnabled(true, @"C:\Tools\SharpLiveBypass.exe");
        var removed = manager.SetEnabled(false);

        Assert.True(removed.Success);
        Assert.False(removed.Enabled);
        Assert.False(manager.IsEnabled());
        Assert.Null(store.GetValue(AppPaths.StartupRegistryValueName));
    }

    [Fact]
    public void SetEnabled_FailsWhenRegistryDoesNotConfirmWriteOrDelete()
    {
        var store = new InMemoryRunStore { IgnoreWrites = true };
        var manager = new WindowsStartupManager(store);

        var enableResult = manager.SetEnabled(true, @"C:\Tools\SharpLiveBypass.exe");
        Assert.False(enableResult.Success);

        store.IgnoreWrites = false;
        manager.SetEnabled(true, @"C:\Tools\SharpLiveBypass.exe");
        store.IgnoreDeletes = true;

        var disableResult = manager.SetEnabled(false);
        Assert.False(disableResult.Success);
        Assert.True(disableResult.Enabled);
    }

    [Fact]
    public void SyncExecutablePathIfEnabled_UpdatesWhenExecutableMoved()
    {
        var store = new InMemoryRunStore();
        var manager = new WindowsStartupManager(store);

        manager.SetEnabled(true, @"C:\OldFolder\SharpLiveBypass.exe");
        var synced = manager.SyncExecutablePathIfEnabled(@"C:\NewFolder\SharpLiveBypass.exe");

        Assert.True(synced);
        Assert.Equal(
            "\"C:\\NewFolder\\SharpLiveBypass.exe\" --hidden",
            store.GetValue(AppPaths.StartupRegistryValueName));
    }

    [Fact]
    public void SyncExecutablePathIfEnabled_DoesNothingWhenDisabled()
    {
        var store = new InMemoryRunStore();
        var manager = new WindowsStartupManager(store);

        var synced = manager.SyncExecutablePathIfEnabled(@"C:\NewFolder\SharpLiveBypass.exe");

        Assert.False(synced);
        Assert.False(manager.IsEnabled());
    }
}
