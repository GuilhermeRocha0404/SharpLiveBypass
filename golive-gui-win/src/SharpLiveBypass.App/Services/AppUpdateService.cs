using System.Reflection;
using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.Updates;
using Velopack;
using Velopack.Sources;

namespace SharpLiveBypass.App.Services;

public enum UpdateCheckStatus
{
    NotInstalled,
    UpToDate,
    UpdateAvailable,
    Error
}

public sealed record UpdateCheckResult(
    UpdateCheckStatus Status,
    string CurrentVersion,
    string? TargetVersion,
    string Message,
    UpdateInfo? UpdateInfo = null);

/// <summary>
/// Thin Velopack adapter bound exclusively to GuilhermeRocha0404/SharpLiveBypass.
/// Handles portable/dev builds gracefully when UpdateManager.IsInstalled is false.
/// </summary>
public sealed class AppUpdateService
{
    private readonly AppLogger _logger;

    public AppUpdateService(AppLogger logger)
    {
        _logger = logger;
    }

    public static string GetCurrentVersionDisplay()
    {
        var assembly = typeof(AppUpdateService).Assembly;
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            var plusIdx = informational.IndexOf('+');
            return plusIdx > 0 ? informational[..plusIdx] : informational;
        }

        return assembly.GetName().Version?.ToString(3) ?? "0.1.0";
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(
        UpdateChannel channel,
        CancellationToken cancellationToken = default)
    {
        var currentVersion = GetCurrentVersionDisplay();
        var repoUrl = UpdateChannelPolicy.RepositoryUrl;
        if (!UpdateChannelPolicy.IsRepositoryUrlAllowed(repoUrl))
        {
            return new UpdateCheckResult(
                UpdateCheckStatus.Error,
                currentVersion,
                null,
                "URL de atualização bloqueada pela política de segurança.");
        }

        try
        {
            var source = new GithubSource(
                repoUrl: repoUrl,
                accessToken: null,
                prerelease: UpdateChannelPolicy.IncludePrereleases(channel));
            var manager = new UpdateManager(source);

            if (!manager.IsInstalled)
            {
                return new UpdateCheckResult(
                    UpdateCheckStatus.NotInstalled,
                    currentVersion,
                    null,
                    "Modo portátil/desenvolvimento — atualizações automáticas ficam ativas na versão instalada (Setup).");
            }

            var updateInfo = await manager.CheckForUpdatesAsync();
            cancellationToken.ThrowIfCancellationRequested();

            if (updateInfo is null)
            {
                return new UpdateCheckResult(
                    UpdateCheckStatus.UpToDate,
                    manager.CurrentVersion?.ToString() ?? currentVersion,
                    null,
                    $"Você já está na versão mais recente ({UpdateChannelPolicy.GetChannelDisplayName(channel)}).");
            }

            var targetVersion = updateInfo.TargetFullRelease.Version.ToString();
            _logger.Info("updater", $"Atualização disponível no canal {channel}: {targetVersion}");
            return new UpdateCheckResult(
                UpdateCheckStatus.UpdateAvailable,
                manager.CurrentVersion?.ToString() ?? currentVersion,
                targetVersion,
                $"Nova versão disponível: v{targetVersion}.",
                updateInfo);
        }
        catch (OperationCanceledException)
        {
            return new UpdateCheckResult(UpdateCheckStatus.Error, currentVersion, null, "Verificação de atualizações cancelada.");
        }
        catch (Exception ex)
        {
            _logger.Warn("updater", $"Falha ao verificar atualizações: {ex.Message}");
            return new UpdateCheckResult(
                UpdateCheckStatus.Error,
                currentVersion,
                null,
                $"Não foi possível verificar atualizações agora: {ex.Message}");
        }
    }

    public async Task<(bool Success, string Message)> DownloadAndApplyAsync(
        UpdateChannel channel,
        UpdateInfo updateInfo,
        Func<Task> beforeRestartAsync,
        Action<int>? progress = null,
        CancellationToken cancellationToken = default)
    {
        try
        {
            var source = new GithubSource(
                repoUrl: UpdateChannelPolicy.RepositoryUrl,
                accessToken: null,
                prerelease: UpdateChannelPolicy.IncludePrereleases(channel));
            var manager = new UpdateManager(source);

            if (!manager.IsInstalled)
            {
                return (false, "Atualização automática disponível apenas na versão instalada (Setup).");
            }

            await manager.DownloadUpdatesAsync(updateInfo, progress, cancellationToken);
            _logger.Info("updater", $"Atualização v{updateInfo.TargetFullRelease.Version} baixada. Desativando túnel antes de reiniciar...");

            await beforeRestartAsync();
            manager.ApplyUpdatesAndRestart(updateInfo.TargetFullRelease);
            return (true, "Aplicando atualização e reiniciando...");
        }
        catch (OperationCanceledException)
        {
            return (false, "Download da atualização cancelado.");
        }
        catch (Exception ex)
        {
            _logger.Error("updater", $"Erro ao aplicar atualização: {ex.Message}");
            return (false, $"Falha ao aplicar atualização: {ex.Message}");
        }
    }
}
