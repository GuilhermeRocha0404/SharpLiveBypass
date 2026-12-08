using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using SharpLiveBypass.Core.WireGuard;

namespace SharpLiveBypass.Core.WireSock;

public sealed record SupervisorOptions(
    string ConfigPath,
    string ResultPath,
    string StopFlagPath,
    string StdoutLogPath,
    string StderrLogPath,
    int GuiPid,
    string? ReloadFlagPath = null);

/// <summary>
/// Headless elevated C# supervisor invoked via `SharpLiveBypass.exe --supervisor ...`.
/// Replaces the original repo's runtime-generated PowerShell scripts with strict path validation,
/// elevated config re-validation (blocking WireGuard hooks), fail-closed ownership verification,
/// zero-UAC profile reload (--reload-flag), and automatic WireSock teardown if the GUI exits.
/// </summary>
public static partial class WireSockSupervisor
{
    public const string SwitchName = "--supervisor";

    [GeneratedRegex(@"^\s*(?:PreUp|PostUp|PreDown|PostDown|SaveConfig)\s*=", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex DangerousDirectiveRegex();

    [GeneratedRegex(@"^\s*#@ws:AllowedApps\s*=\s*\S+", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex AllowedAppsDirectiveRegex();

    public static bool TryParseArgs(string[] args, out SupervisorOptions? options)
    {
        options = null;
        if (args.Length == 0 || !string.Equals(args[0], SwitchName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 1; i + 1 < args.Length; i += 2)
        {
            if (args[i].StartsWith("--", StringComparison.Ordinal))
            {
                map[args[i]] = args[i + 1];
            }
        }

        if (!map.TryGetValue("--config", out var config) ||
            !map.TryGetValue("--result", out var result) ||
            !map.TryGetValue("--stop-flag", out var stopFlag) ||
            !map.TryGetValue("--stdout", out var stdout) ||
            !map.TryGetValue("--stderr", out var stderr) ||
            !map.TryGetValue("--gui-pid", out var guiPidRaw) ||
            !int.TryParse(guiPidRaw, out var guiPid) ||
            guiPid <= 0)
        {
            return false;
        }

        map.TryGetValue("--reload-flag", out var reloadFlag);
        options = new SupervisorOptions(config, result, stopFlag, stdout, stderr, guiPid, reloadFlag);
        return true;
    }

    public static bool IsCurrentProcessElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>
    /// Defense-in-depth validation executed inside the elevated boundary before starting or reloading WireSock:
    /// refuses any WireGuard command hooks, validates WireGuard keys/endpoint, and requires #@ws:AllowedApps inside [Peer].
    /// </summary>
    public static (bool IsValid, string? Error) ValidateElevatedProfileContent(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return (false, "WIRESOCK_PROFILE: Perfil WireSock vazio.");
        }

        var inPeerSection = false;
        var hasAllowedAppsInPeer = false;

        foreach (var rawLine in content.Split(["\r\n", "\n"], StringSplitOptions.None))
        {
            var trimmed = rawLine.Trim();
            if (DangerousDirectiveRegex().IsMatch(trimmed))
            {
                return (false, "WIRESOCK_PROFILE: Diretiva de hook não permitida detectada no perfil elevado.");
            }

            if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
            {
                inPeerSection = string.Equals(trimmed, "[Peer]", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (inPeerSection && AllowedAppsDirectiveRegex().IsMatch(trimmed))
            {
                hasAllowedAppsInPeer = true;
            }
        }

        if (!hasAllowedAppsInPeer)
        {
            return (false, "WIRESOCK_PROFILE: Regra #@ws:AllowedApps ausente na seção [Peer].");
        }

        var validation = WireGuardConfigValidator.ValidateAsync(content, resolveDns: false).GetAwaiter().GetResult();
        if (!validation.IsValid)
        {
            return (false, $"WIRESOCK_PROFILE: {validation.Error}");
        }

        return (true, null);
    }

    public static int Run(SupervisorOptions options, AppPaths paths)
    {
        if (!IsCurrentProcessElevated())
        {
            WriteResultSafely(options.ResultPath, 1, "WIRESOCK_PERMISSION: Supervisor iniciado sem privilégios de administrador.");
            return 1;
        }

        // Strict security boundary: all files controlled by the elevated supervisor MUST reside
        // inside SharpLiveBypass's own LocalAppData directory and match the expected profile name.
        if (!paths.IsPathInsideDataDirectory(options.ConfigPath) ||
            !string.Equals(Path.GetFullPath(options.ConfigPath), Path.GetFullPath(paths.WireSockProfilePath), StringComparison.OrdinalIgnoreCase) ||
            !paths.IsPathInsideDataDirectory(options.ResultPath) ||
            !paths.IsPathInsideDataDirectory(options.StopFlagPath) ||
            !paths.IsPathInsideDataDirectory(options.StdoutLogPath) ||
            !paths.IsPathInsideDataDirectory(options.StderrLogPath) ||
            (!string.IsNullOrWhiteSpace(options.ReloadFlagPath) && !paths.IsPathInsideDataDirectory(options.ReloadFlagPath)))
        {
            WriteResultSafely(options.ResultPath, 1, "WIRESOCK_PROFILE: Caminho fora da pasta controlada do SharpLiveBypass foi recusado por segurança.");
            return 1;
        }

        if (!File.Exists(options.ConfigPath))
        {
            WriteResultSafely(options.ResultPath, 1, "WIRESOCK_PROFILE: Arquivo wiresock-discord.conf não encontrado.");
            return 1;
        }

        var initialProfileCheck = ValidateElevatedProfileFile(options.ConfigPath);
        if (!initialProfileCheck.IsValid)
        {
            WriteResultSafely(options.ResultPath, 1, initialProfileCheck.Error ?? "WIRESOCK_PROFILE: Perfil inválido.");
            return 1;
        }

        // Never trust an executable path passed via CLI: resolve WireSock directly from official roots.
        var wsResolution = WireSockLocator.ResolveInstalled();
        if (!wsResolution.Found || wsResolution.Candidate is null)
        {
            WriteResultSafely(options.ResultPath, 1, $"WIRESOCK_MISSING: {wsResolution.Error}");
            return 1;
        }

        Process? wireSockProcess = null;
        Task stdoutTask = Task.CompletedTask;
        Task stderrTask = Task.CompletedTask;

        try
        {
            // 1. Fail-closed ownership check before touching any service or process.
            var snapshot = WireSockOwnershipInspector.CaptureNativeSnapshot();
            var ownership = WireSockOwnershipInspector.Evaluate(snapshot, options.ConfigPath);

            if (!ownership.IsReliable)
            {
                WriteResultSafely(options.ResultPath, 1, $"WIRESOCK_INSPECTION_FAILED: {ownership.Reason}");
                return 1;
            }

            if (ownership.IsActive && !ownership.IsOwnedByApp)
            {
                WriteResultSafely(options.ResultPath, 1, $"WIRESOCK_EXTERNAL: {ownership.Reason}");
                return 1;
            }

            if (ownership.IsActive && ownership.IsOwnedByApp)
            {
                StopOwnedWireSock(ownership, options.ConfigPath);
            }

            TryDeleteFile(options.StopFlagPath);
            TryDeleteFile(options.StopFlagPath + ".result");
            if (!string.IsNullOrWhiteSpace(options.ReloadFlagPath))
            {
                TryDeleteFile(options.ReloadFlagPath);
                TryDeleteFile(options.ReloadFlagPath + ".result");
            }

            Directory.CreateDirectory(Path.GetDirectoryName(options.StdoutLogPath)!);
            Directory.CreateDirectory(Path.GetDirectoryName(options.StderrLogPath)!);

            // 2. Launch WireSock in official application mode (-network-lock disabled for split-tunnel).
            var started = StartWireSockInstance(wsResolution.Candidate.ExecutablePath, options, paths, out wireSockProcess, out stdoutTask, out stderrTask, out var startError);
            if (!started || wireSockProcess is null)
            {
                WriteResultSafely(options.ResultPath, 1, startError ?? "DIRECT_FAILED: Falha ao iniciar wiresock-client.exe.");
                return 1;
            }

            WriteResultSafely(
                options.ResultPath,
                0,
                $"DIRECT_RUNNING: pid={wireSockProcess.Id} supervisor={Environment.ProcessId}");

            // 3. Supervise until stop flag appears, GUI exits, reload flag triggers, or WireSock itself terminates.
            while (wireSockProcess is not null && !wireSockProcess.HasExited)
            {
                if (File.Exists(options.StopFlagPath))
                {
                    StopProcessCleanly(wireSockProcess);
                    TryDeleteFile(options.StopFlagPath);
                    WriteResultSafely(options.StopFlagPath + ".result", 0, "STOPPED");
                    return 0;
                }

                if (!IsProcessAlive(options.GuiPid))
                {
                    StopProcessCleanly(wireSockProcess);
                    return 0;
                }

                if (!string.IsNullOrWhiteSpace(options.ReloadFlagPath) && File.Exists(options.ReloadFlagPath))
                {
                    TryDeleteFile(options.ReloadFlagPath);
                    var reloadValidation = ValidateElevatedProfileFile(options.ConfigPath);
                    if (!reloadValidation.IsValid)
                    {
                        // Refuse tampered/invalid reload without tearing down the current live tunnel.
                        WriteResultSafely(options.ReloadFlagPath + ".result", 1, reloadValidation.Error ?? "WIRESOCK_PROFILE: Perfil inválido.");
                        continue;
                    }

                    StopProcessCleanly(wireSockProcess);
                    wireSockProcess.Dispose();
                    wireSockProcess = null;
                    WaitTasksQuietly(stdoutTask, stderrTask, 1500);

                    var reloaded = StartWireSockInstance(wsResolution.Candidate.ExecutablePath, options, paths, out wireSockProcess, out stdoutTask, out stderrTask, out var reloadError);
                    if (!reloaded || wireSockProcess is null)
                    {
                        WriteResultSafely(options.ReloadFlagPath + ".result", 1, reloadError ?? "DIRECT_FAILED: Falha ao recarregar WireSock.");
                        return 1;
                    }

                    WriteResultSafely(
                        options.ReloadFlagPath + ".result",
                        0,
                        $"DIRECT_RUNNING: pid={wireSockProcess.Id} supervisor={Environment.ProcessId}");
                    continue;
                }

                Thread.Sleep(250);
            }

            return 0;
        }
        catch (Exception ex)
        {
            if (wireSockProcess is not null)
            {
                StopProcessCleanly(wireSockProcess);
            }

            WriteResultSafely(options.ResultPath, 1, $"GOLIVE_WIRESOCK_DIRECT_ERROR: {ex.Message}");
            return 1;
        }
        finally
        {
            wireSockProcess?.Dispose();
        }
    }

    private static (bool IsValid, string? Error) ValidateElevatedProfileFile(string configPath)
    {
        try
        {
            var raw = File.ReadAllText(configPath, Encoding.UTF8);
            return ValidateElevatedProfileContent(raw);
        }
        catch (Exception ex)
        {
            return (false, $"WIRESOCK_PROFILE: Não foi possível ler o perfil elevado ({ex.Message}).");
        }
    }

    private static bool StartWireSockInstance(
        string wireSockExePath,
        SupervisorOptions options,
        AppPaths paths,
        out Process? process,
        out Task stdoutTask,
        out Task stderrTask,
        out string? errorDetail)
    {
        process = null;
        stdoutTask = Task.CompletedTask;
        stderrTask = Task.CompletedTask;
        errorDetail = null;

        var startInfo = new ProcessStartInfo
        {
            FileName = wireSockExePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(wireSockExePath) ?? paths.DataDirectory
        };
        startInfo.ArgumentList.Add("run");
        startInfo.ArgumentList.Add("-config");
        startInfo.ArgumentList.Add(options.ConfigPath);
        startInfo.ArgumentList.Add("-log-level");
        startInfo.ArgumentList.Add("info");
        startInfo.ArgumentList.Add("-network-lock");
        startInfo.ArgumentList.Add("disabled");

        process = Process.Start(startInfo);
        if (process is null)
        {
            errorDetail = "DIRECT_FAILED: Não foi possível iniciar wiresock-client.exe.";
            return false;
        }

        // Stream stdout/stderr asynchronously to disk without blocking the child pipe buffer.
        stdoutTask = PumpStreamToFileAsync(process.StandardOutput, options.StdoutLogPath);
        stderrTask = PumpStreamToFileAsync(process.StandardError, options.StderrLogPath);

        // Wait 3 seconds to ensure WireSock did not exit immediately due to driver/profile failure.
        if (process.WaitForExit(3000))
        {
            WaitTasksQuietly(stdoutTask, stderrTask, 1500);
            var captured = ReadCapturedSummary(options.StderrLogPath, options.StdoutLogPath);
            errorDetail = $"DIRECT_EXITED: codigo={process.ExitCode} {captured}".Trim();
            process.Dispose();
            process = null;
            return false;
        }

        return true;
    }

    private static void WaitTasksQuietly(Task stdoutTask, Task stderrTask, int timeoutMs)
    {
        try
        {
            Task.WhenAll(stdoutTask, stderrTask).Wait(timeoutMs);
        }
        catch
        {
            // Best effort.
        }
    }

    private static void StopOwnedWireSock(WireSockOwnershipResult ownership, string expectedConfigPath)
    {
        foreach (var serviceName in ownership.ActiveServices)
        {
            var check = WireSockOwnershipInspector.Evaluate(WireSockOwnershipInspector.CaptureNativeSnapshot(), expectedConfigPath);
            if (!check.IsReliable || !check.IsOwnedByApp)
            {
                throw new InvalidOperationException("WIRESOCK_EXTERNAL: Posse do serviço mudou durante a parada.");
            }

            using var controller = new ServiceController(serviceName);
            if (controller.Status is not (ServiceControllerStatus.Stopped or ServiceControllerStatus.StopPending))
            {
                controller.Stop();
            }

            controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
        }

        foreach (var pid in ownership.ProcessIds)
        {
            var check = WireSockOwnershipInspector.Evaluate(WireSockOwnershipInspector.CaptureNativeSnapshot(), expectedConfigPath);
            if (!check.IsReliable || !check.IsOwnedByApp)
            {
                throw new InvalidOperationException("WIRESOCK_EXTERNAL: Posse do processo mudou durante a parada.");
            }

            try
            {
                using var proc = Process.GetProcessById(pid);
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(10_000);
            }
            catch (ArgumentException)
            {
                // Already exited.
            }
        }
    }

    private static void StopProcessCleanly(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                process.WaitForExit(10_000);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var proc = Process.GetProcessById(pid);
            return !proc.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private static async Task PumpStreamToFileAsync(StreamReader reader, string path)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
            await using var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };

            while (await reader.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                await writer.WriteLineAsync(line).ConfigureAwait(false);
            }
        }
        catch
        {
            // Stream closed on process exit.
        }
    }

    private static string ReadCapturedSummary(string stderrPath, string stdoutPath)
    {
        var parts = new List<string>();
        foreach (var (label, path) in new[] { ("stderr", stderrPath), ("stdout", stdoutPath) })
        {
            try
            {
                if (!File.Exists(path)) continue;
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                var text = sr.ReadToEnd().Replace('\r', ' ').Replace('\n', ' ').Trim();
                if (text.Length > 0)
                {
                    if (text.Length > 800) text = text[..800] + "...";
                    parts.Add($"{label}={text}");
                }
            }
            catch
            {
                // Ignore read failure.
            }
        }

        return string.Join(" ", parts);
    }

    private static void WriteResultSafely(string resultPath, int exitCode, string detail)
    {
        var payload = $"{exitCode}\n{detail}";
        var utf8NoBom = new UTF8Encoding(false);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(resultPath)!);
            var tmp = resultPath + ".tmp";
            File.WriteAllText(tmp, payload, utf8NoBom);
            File.Move(tmp, resultPath, overwrite: true);
        }
        catch
        {
            try { File.WriteAllText(resultPath, payload, utf8NoBom); } catch { }
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch
        {
            // Ignore.
        }
    }
}
