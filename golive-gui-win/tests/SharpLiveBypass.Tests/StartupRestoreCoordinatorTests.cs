using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.SystemIntegration;

namespace SharpLiveBypass.Tests;

public sealed class StartupRestoreCoordinatorTests
{
    [Fact]
    public async Task ExecuteAsync_SkipsWhenNotStartedHiddenOrDisabled()
    {
        var coordinator = new StartupRestoreCoordinator();
        var callbacks = CreateCallbacks();

        var notHidden = await coordinator.ExecuteAsync(
            startedHidden: false,
            settings: new AppSettings { RestoreTunnelOnStartup = true },
            isProtonLoggedIn: false,
            callbacks: callbacks);
        Assert.Equal(StartupRestoreStatus.Skipped, notHidden.Status);

        var disabled = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = false },
            isProtonLoggedIn: false,
            callbacks: callbacks);
        Assert.Equal(StartupRestoreStatus.Skipped, disabled.Status);
    }

    [Fact]
    public async Task ExecuteAsync_ReturnsAlreadyActive_WhenTunnelIsRunning()
    {
        var coordinator = new StartupRestoreCoordinator();
        var result = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = true },
            isProtonLoggedIn: false,
            callbacks: CreateCallbacks(isTunnelActive: true));

        Assert.Equal(StartupRestoreStatus.AlreadyActive, result.Status);
    }

    [Fact]
    public async Task ExecuteAsync_ActivatesAfterProtonOptimization()
    {
        var optimizedCalled = false;
        var coordinator = new StartupRestoreCoordinator();
        var result = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = true, VpnMode = VpnMode.Proton },
            isProtonLoggedIn: true,
            callbacks: CreateCallbacks(
                canReuseMeasured: false,
                onOptimize: () =>
                {
                    optimizedCalled = true;
                    return Task.FromResult(true);
                }));

        Assert.True(optimizedCalled);
        Assert.Equal(StartupRestoreStatus.Activated, result.Status);
        Assert.False(result.UsedFallbackProfile);
    }

    [Fact]
    public async Task ExecuteAsync_FallsBackToSavedProfile_WhenOptimizationFails()
    {
        var coordinator = new StartupRestoreCoordinator();
        var result = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = true, VpnMode = VpnMode.Proton },
            isProtonLoggedIn: true,
            callbacks: CreateCallbacks(
                hasValidConfig: true,
                canReuseMeasured: false,
                onOptimize: () => Task.FromResult(false)));

        Assert.Equal(StartupRestoreStatus.Activated, result.Status);
        Assert.True(result.UsedFallbackProfile);
    }

    [Fact]
    public async Task ExecuteAsync_ReturnsCancelled_WhenActivationCancelled()
    {
        var coordinator = new StartupRestoreCoordinator();
        var result = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = true, VpnMode = VpnMode.Custom },
            isProtonLoggedIn: false,
            callbacks: CreateCallbacks(activateResult: (false, true, "UAC cancelado")));

        Assert.Equal(StartupRestoreStatus.Cancelled, result.Status);
    }

    [Fact]
    public async Task ExecuteAsync_ReturnsFailed_WhenNoValidConfigExists()
    {
        var coordinator = new StartupRestoreCoordinator();
        var result = await coordinator.ExecuteAsync(
            startedHidden: true,
            settings: new AppSettings { RestoreTunnelOnStartup = true, VpnMode = VpnMode.Custom },
            isProtonLoggedIn: false,
            callbacks: CreateCallbacks(hasValidConfig: false));

        Assert.Equal(StartupRestoreStatus.Failed, result.Status);
    }

    private static StartupRestoreCallbacks CreateCallbacks(
        bool isTunnelActive = false,
        bool hasValidConfig = true,
        bool canReuseMeasured = true,
        Func<Task<bool>>? onOptimize = null,
        (bool Success, bool Cancelled, string? Message)? activateResult = null)
    {
        var activate = activateResult ?? (true, false, null);
        return new StartupRestoreCallbacks(
            IsTunnelAlreadyActive: () => isTunnelActive,
            HasValidSavedConfig: () => hasValidConfig,
            CanReuseMeasuredProtonProfile: () => canReuseMeasured,
            TryOptimizeProtonAsync: _ => onOptimize is not null ? onOptimize() : Task.FromResult(true),
            ActivateTunnelAsync: _ => Task.FromResult(activate));
    }
}
