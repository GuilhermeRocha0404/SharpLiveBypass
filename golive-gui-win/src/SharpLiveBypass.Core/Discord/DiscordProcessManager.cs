using System.Diagnostics;
using System.Management;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.Discord;

public sealed record DiscordRelaunchResult(
    bool Success,
    IReadOnlyList<string> RelaunchedFlavours,
    string Message);

/// <summary>
/// Manages detection and clean relaunching of official Discord clients (Stable, PTB, Canary)
/// without redirecting stdio handles (prevents EPIPE crashes in Electron/Discord main process).
/// </summary>
public sealed class DiscordProcessManager
{
    private static readonly string[] OfficialProcessNames = ["Discord", "DiscordPTB", "DiscordCanary"];

    private readonly AppLogger? _logger;

    public DiscordProcessManager(AppLogger? logger = null)
    {
        _logger = logger;
    }

    public static bool IsAnyOfficialDiscordRunning()
    {
        foreach (var name in OfficialProcessNames)
        {
            try
            {
                var procs = Process.GetProcessesByName(name);
                var any = procs.Length > 0;
                foreach (var p in procs)
                {
                    p.Dispose();
                }

                if (any)
                {
                    return true;
                }
            }
            catch
            {
                // Ignore process enumeration errors.
            }
        }

        return false;
    }

    public static IReadOnlySet<string> GetRunningOfficialFlavours()
    {
        var running = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var name in OfficialProcessNames)
        {
            try
            {
                var procs = Process.GetProcessesByName(name);
                if (procs.Length > 0)
                {
                    running.Add(name);
                }

                foreach (var p in procs)
                {
                    p.Dispose();
                }
            }
            catch
            {
                // Ignore enumeration failures.
            }
        }

        return running;
    }

    public async Task<DiscordRelaunchResult> RelaunchOfficialDiscordAsync(
        IReadOnlyList<DiscordInstallation> installations,
        bool relaunchIfNotRunning = false,
        CancellationToken cancellationToken = default)
    {
        if (installations.Count == 0)
        {
            return new DiscordRelaunchResult(false, [], "Nenhuma instalação do Discord foi detectada neste PC.");
        }

        var runningFlavours = GetRunningOfficialFlavours();
        var targets = installations
            .Where(i => runningFlavours.Contains(i.FlavourName))
            .DistinctBy(i => i.FlavourName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (targets.Count == 0)
        {
            if (!relaunchIfNotRunning)
            {
                return new DiscordRelaunchResult(true, [], "O Discord não estava aberto para reiniciar.");
            }

            targets.Add(installations[0]);
        }

        // 1. Terminate running official Discord processes and matching Squirrel Update.exe processes.
        foreach (var target in targets)
        {
            KillProcessesByName(target.FlavourName);

            if (!string.IsNullOrWhiteSpace(target.SquirrelUpdaterPath))
            {
                var flavourRoot = Path.GetDirectoryName(target.SquirrelUpdaterPath);
                if (!string.IsNullOrWhiteSpace(flavourRoot))
                {
                    KillMatchingSquirrelUpdaters(flavourRoot);
                }
            }
        }

        // 2. Wait up to 5 seconds for processes to exit cleanly.
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTimeOffset.UtcNow < deadline && !cancellationToken.IsCancellationRequested)
        {
            var stillRunning = GetRunningOfficialFlavours();
            if (!targets.Any(t => stillRunning.Contains(t.FlavourName)))
            {
                break;
            }

            await Task.Delay(200, cancellationToken);
        }

        // 3. Relaunch each target with UseShellExecute = false and NO redirected stdio.
        var relaunched = new List<string>();
        foreach (var target in targets)
        {
            try
            {
                var startInfo = new ProcessStartInfo
                {
                    FileName = target.ExecutablePath,
                    WorkingDirectory = target.AppDirectory,
                    UseShellExecute = false,
                    RedirectStandardInput = false,
                    RedirectStandardOutput = false,
                    RedirectStandardError = false
                };

                Process.Start(startInfo)?.Dispose();
                relaunched.Add(target.FlavourName);
                _logger?.Info("discord", $"Discord oficial reiniciado: {target.FlavourName}");
            }
            catch (Exception ex)
            {
                _logger?.Warn("discord", $"Falha ao relançar {target.FlavourName}: {ex.Message}");
            }
        }

        if (relaunched.Count == 0)
        {
            return new DiscordRelaunchResult(false, [], "Não foi possível relançar o Discord.");
        }

        return new DiscordRelaunchResult(
            true,
            relaunched,
            $"Discord reiniciado: {string.Join(", ", relaunched)}.");
    }

    private void KillProcessesByName(string processName)
    {
        try
        {
            foreach (var proc in Process.GetProcessesByName(processName))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Process may have exited already.
                }
                finally
                {
                    proc.Dispose();
                }
            }
        }
        catch (Exception ex)
        {
            _logger?.Warn("discord", $"Aviso ao encerrar {processName}: {ex.Message}");
        }
    }

    private void KillMatchingSquirrelUpdaters(string flavourRootDirectory)
    {
        try
        {
            var normalizedRoot = Path.GetFullPath(flavourRootDirectory)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;

            using var searcher = new ManagementObjectSearcher(
                "SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'Update.exe'");

            foreach (ManagementObject obj in searcher.Get())
            {
                try
                {
                    var exePath = obj["ExecutablePath"]?.ToString() ?? string.Empty;
                    var cmdLine = obj["CommandLine"]?.ToString() ?? string.Empty;

                    var matches = exePath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase) ||
                                  cmdLine.Contains(normalizedRoot, StringComparison.OrdinalIgnoreCase);

                    if (!matches)
                    {
                        continue;
                    }

                    var pid = Convert.ToInt32(obj["ProcessId"]);
                    using var proc = Process.GetProcessById(pid);
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Ignore already-exited or protected processes.
                }
            }
        }
        catch (Exception ex)
        {
            _logger?.Warn("discord", $"Aviso ao inspecionar Update.exe via WMI: {ex.Message}");
        }
    }
}
