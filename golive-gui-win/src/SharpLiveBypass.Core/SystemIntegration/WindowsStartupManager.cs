using Microsoft.Win32;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.SystemIntegration;

public interface IRegistryRunStore
{
    string? GetValue(string valueName);
    void SetValue(string valueName, string value);
    void DeleteValue(string valueName);
}

public sealed class CurrentUserRegistryRunStore : IRegistryRunStore
{
    public const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

    public string? GetValue(string valueName)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: false);
        return key?.GetValue(valueName) as string;
    }

    public void SetValue(string valueName, string value)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKeyPath, writable: true);
        key.SetValue(valueName, value, RegistryValueKind.String);
    }

    public void DeleteValue(string valueName)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true);
        if (key?.GetValue(valueName) is not null)
        {
            key.DeleteValue(valueName, throwOnMissingValue: false);
        }
    }
}

public sealed record StartupOperationResult(bool Success, bool Enabled, string? Error = null);

/// <summary>
/// Manages Windows logon autostart strictly via in-process HKCU Registry APIs.
/// Never spawns reg.exe (avoids Microsoft Defender false positives like upstream issue #361).
/// </summary>
public sealed class WindowsStartupManager
{
    private readonly IRegistryRunStore _store;
    private readonly AppLogger? _logger;

    public WindowsStartupManager(IRegistryRunStore? store = null, AppLogger? logger = null)
    {
        _store = store ?? new CurrentUserRegistryRunStore();
        _logger = logger;
    }

    public static string BuildLaunchCommand(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new ArgumentException("Executable path cannot be empty.", nameof(executablePath));
        }

        var fullPath = Path.GetFullPath(executablePath.Trim());
        return $"\"{fullPath}\" --hidden";
    }

    public bool IsEnabled()
    {
        try
        {
            var value = _store.GetValue(AppPaths.StartupRegistryValueName);
            return !string.IsNullOrWhiteSpace(value);
        }
        catch (Exception ex)
        {
            _logger?.Warn("startup", $"Falha ao ler entrada de inicialização: {ex.Message}");
            return false;
        }
    }

    public StartupOperationResult SetEnabled(bool enabled, string? executablePath = null)
    {
        try
        {
            if (enabled)
            {
                var exe = executablePath ?? Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe))
                {
                    return new StartupOperationResult(false, false, "Não foi possível determinar o caminho do executável atual.");
                }

                var expected = BuildLaunchCommand(exe);
                _store.SetValue(AppPaths.StartupRegistryValueName, expected);

                var readBack = _store.GetValue(AppPaths.StartupRegistryValueName);
                if (!string.Equals(readBack, expected, StringComparison.OrdinalIgnoreCase))
                {
                    return new StartupOperationResult(false, false, "O Windows não confirmou a gravação da entrada de inicialização.");
                }

                _logger?.Info("startup", "Inicialização com o Windows ativada (HKCU Run, modo --hidden).");
                return new StartupOperationResult(true, true);
            }
            else
            {
                _store.DeleteValue(AppPaths.StartupRegistryValueName);

                var readBack = _store.GetValue(AppPaths.StartupRegistryValueName);
                if (!string.IsNullOrWhiteSpace(readBack))
                {
                    return new StartupOperationResult(false, true, "O Windows não confirmou a remoção da entrada de inicialização.");
                }

                _logger?.Info("startup", "Inicialização com o Windows desativada.");
                return new StartupOperationResult(true, false);
            }
        }
        catch (Exception ex)
        {
            _logger?.Error("startup", $"Erro ao alterar inicialização com o Windows: {ex.Message}");
            return new StartupOperationResult(false, IsEnabled(), ex.Message);
        }
    }

    /// <summary>
    /// If autostart is enabled and the executable was moved (e.g. portable build or Velopack update),
    /// refreshes the Run value to point to the current executable path.
    /// </summary>
    public bool SyncExecutablePathIfEnabled(string? currentExecutablePath = null)
    {
        try
        {
            var existing = _store.GetValue(AppPaths.StartupRegistryValueName);
            if (string.IsNullOrWhiteSpace(existing))
            {
                return false;
            }

            var exe = currentExecutablePath ?? Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe))
            {
                return false;
            }

            var expected = BuildLaunchCommand(exe);
            if (string.Equals(existing.Trim(), expected, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            _store.SetValue(AppPaths.StartupRegistryValueName, expected);
            _logger?.Info("startup", "Caminho de inicialização com o Windows sincronizado com o executável atual.");
            return true;
        }
        catch (Exception ex)
        {
            _logger?.Warn("startup", $"Não foi possível sincronizar caminho de inicialização: {ex.Message}");
            return false;
        }
    }
}
