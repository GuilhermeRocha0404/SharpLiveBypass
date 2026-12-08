using SharpLiveBypass.Core.Settings;

namespace SharpLiveBypass.Core.SystemIntegration;

public enum StartupRestoreStatus
{
    Skipped,
    AlreadyActive,
    Activated,
    Cancelled,
    Failed
}

public sealed record StartupRestoreResult(
    StartupRestoreStatus Status,
    string? Message = null,
    bool UsedFallbackProfile = false);

public sealed record StartupRestoreCallbacks(
    Func<bool> IsTunnelAlreadyActive,
    Func<bool> HasValidSavedConfig,
    Func<bool> CanReuseMeasuredProtonProfile,
    Func<CancellationToken, Task<bool>> TryOptimizeProtonAsync,
    Func<CancellationToken, Task<(bool Success, bool Cancelled, string? Message)>> ActivateTunnelAsync);

/// <summary>
/// Deterministic state machine for restoring the WireSock tunnel when launched with --hidden
/// at Windows logon and RestoreTunnelOnStartup is enabled.
/// </summary>
public sealed class StartupRestoreCoordinator
{
    public async Task<StartupRestoreResult> ExecuteAsync(
        bool startedHidden,
        AppSettings settings,
        bool isProtonLoggedIn,
        StartupRestoreCallbacks callbacks,
        CancellationToken cancellationToken = default)
    {
        if (!startedHidden || !settings.RestoreTunnelOnStartup)
        {
            return new StartupRestoreResult(StartupRestoreStatus.Skipped, "Restauração automática não habilitada para esta abertura.");
        }

        if (callbacks.IsTunnelAlreadyActive())
        {
            return new StartupRestoreResult(StartupRestoreStatus.AlreadyActive, "O túnel já está ativo.");
        }

        var usedFallback = false;

        if (settings.VpnMode == VpnMode.Proton && isProtonLoggedIn && !callbacks.CanReuseMeasuredProtonProfile())
        {
            try
            {
                var optimized = await callbacks.TryOptimizeProtonAsync(cancellationToken);
                if (!optimized)
                {
                    if (!callbacks.HasValidSavedConfig())
                    {
                        return new StartupRestoreResult(
                            StartupRestoreStatus.Failed,
                            "Não foi possível otimizar uma rota Proton e não há perfil salvo para restauração.");
                    }

                    usedFallback = true;
                }
            }
            catch (OperationCanceledException)
            {
                return new StartupRestoreResult(StartupRestoreStatus.Cancelled, "Restauração automática cancelada.");
            }
            catch
            {
                if (!callbacks.HasValidSavedConfig())
                {
                    return new StartupRestoreResult(
                        StartupRestoreStatus.Failed,
                        "Erro ao otimizar rota Proton na inicialização e nenhum perfil salvo disponível.");
                }

                usedFallback = true;
            }
        }
        else if (!callbacks.HasValidSavedConfig())
        {
            return new StartupRestoreResult(
                StartupRestoreStatus.Failed,
                "Nenhum perfil WireGuard válido encontrado para restaurar automaticamente.");
        }

        try
        {
            var (success, cancelled, message) = await callbacks.ActivateTunnelAsync(cancellationToken);
            if (cancelled)
            {
                return new StartupRestoreResult(StartupRestoreStatus.Cancelled, message ?? "Ativação automática cancelada.");
            }

            if (success)
            {
                return new StartupRestoreResult(
                    StartupRestoreStatus.Activated,
                    usedFallback
                        ? "Túnel restaurado automaticamente usando o último perfil salvo."
                        : "Túnel restaurado automaticamente na inicialização.",
                    UsedFallbackProfile: usedFallback);
            }

            return new StartupRestoreResult(
                StartupRestoreStatus.Failed,
                message ?? "Falha ao restaurar o túnel automaticamente.",
                UsedFallbackProfile: usedFallback);
        }
        catch (OperationCanceledException)
        {
            return new StartupRestoreResult(StartupRestoreStatus.Cancelled, "Restauração automática cancelada.");
        }
    }
}
