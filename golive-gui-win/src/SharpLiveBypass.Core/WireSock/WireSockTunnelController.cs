using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using SharpLiveBypass.Core.Discord;
using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.WireGuard;

namespace SharpLiveBypass.Core.WireSock;

public enum TunnelState
{
    Inactive,
    Activating,
    Active,
    Reloading,
    Deactivating,
    Error
}

public sealed record TunnelActivationResult(
    bool Success,
    int? WireSockPid = null,
    int? SupervisorPid = null,
    string? Message = null,
    string? ErrorCode = null);

/// <summary>
/// Non-elevated GUI controller that builds the sanitized WireSock profile, launches the
/// native elevated C# supervisor (1 UAC on start), supports zero-UAC profile reload for
/// route switching / failover, monitors tunnel health, and stops cleanly via stop-flag.
/// </summary>
public sealed partial class WireSockTunnelController : IAsyncDisposable
{
    private readonly AppPaths _paths;
    private readonly AppLogger _logger;
    private readonly OfficialDiscordDiscovery _discordDiscovery;
    private readonly string _resultPath;
    private readonly string _stopFlagPath;
    private readonly string _reloadFlagPath;
    private readonly string _stdoutLogPath;
    private readonly string _stderrLogPath;
    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);

    private int? _wireSockPid;
    private int? _supervisorPid;

    [GeneratedRegex(@"^DIRECT_RUNNING:\s*pid=(\d+)\s+supervisor=(\d+)\s*$", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex DirectRunningRegex();

    public TunnelState State { get; private set; } = TunnelState.Inactive;
    public int? ActiveWireSockPid => _wireSockPid;
    public int? ActiveSupervisorPid => _supervisorPid;
    public string WireSockStdoutLogPath => _stdoutLogPath;

    public WireSockTunnelController(AppPaths paths, AppLogger logger, OfficialDiscordDiscovery? discordDiscovery = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _discordDiscovery = discordDiscovery ?? new OfficialDiscordDiscovery();

        _resultPath = Path.Combine(_paths.DataDirectory, "supervisor-result.txt");
        _stopFlagPath = Path.Combine(_paths.DataDirectory, "wiresock-stop.flag");
        _reloadFlagPath = _paths.WireSockReloadFlagPath;
        _stdoutLogPath = Path.Combine(_paths.LogsDirectory, "wiresock.stdout.log");
        _stderrLogPath = Path.Combine(_paths.LogsDirectory, "wiresock.stderr.log");
    }

    public async Task<TunnelActivationResult> ActivateAsync(CancellationToken cancellationToken = default)
    {
        if (!await _lifecycleLock.WaitAsync(0, cancellationToken).ConfigureAwait(false))
        {
            return new TunnelActivationResult(false, Message: "Já existe uma operação de túnel em andamento.", ErrorCode: "BUSY");
        }

        try
        {
            State = TunnelState.Activating;

            if (!File.Exists(_paths.WireGuardConfigPath))
            {
                State = TunnelState.Inactive;
                return new TunnelActivationResult(false, Message: "Nenhum perfil WireGuard (.conf) configurado.", ErrorCode: "CONFIG_MISSING");
            }

            var wsResolution = WireSockLocator.ResolveInstalled();
            if (!wsResolution.Found || wsResolution.Candidate is null)
            {
                State = TunnelState.Error;
                return new TunnelActivationResult(false, Message: wsResolution.Error, ErrorCode: "WIRESOCK_MISSING");
            }

            if (wsResolution.IsFallbackVersion)
            {
                _logger.Warn("wiresock", $"Usando WireSock fallback {wsResolution.Candidate.ExecutableVersion} (recomendado >= {WireSockVersion.MinimumRecommended}).");
            }
            else
            {
                _logger.Info("wiresock", $"WireSock SDK {wsResolution.Candidate.ExecutableVersion} encontrado.");
            }

            var profileResult = await WriteSanitizedProfileAsync(cancellationToken).ConfigureAwait(false);
            if (!profileResult.Success)
            {
                State = TunnelState.Error;
                return profileResult;
            }

            TryDeleteFile(_resultPath);
            TryDeleteFile(_stopFlagPath);
            TryDeleteFile(_stopFlagPath + ".result");
            TryDeleteFile(_reloadFlagPath);
            TryDeleteFile(_reloadFlagPath + ".result");

            // Launch elevated C# supervisor (1 UAC prompt).
            var currentExe = Environment.ProcessPath
                ?? throw new InvalidOperationException("Não foi possível determinar o caminho do executável atual.");

            var arguments = string.Join(" ",
                WireSockSupervisor.SwitchName,
                "--config", QuoteArg(_paths.WireSockProfilePath),
                "--result", QuoteArg(_resultPath),
                "--stop-flag", QuoteArg(_stopFlagPath),
                "--reload-flag", QuoteArg(_reloadFlagPath),
                "--stdout", QuoteArg(_stdoutLogPath),
                "--stderr", QuoteArg(_stderrLogPath),
                "--gui-pid", Environment.ProcessId.ToString());

            var startInfo = new ProcessStartInfo
            {
                FileName = currentExe,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            Process? supervisorProcess;
            try
            {
                supervisorProcess = Process.Start(startInfo);
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                State = TunnelState.Inactive;
                _logger.Warn("wiresock", "Elevação UAC recusada pelo usuário.");
                return new TunnelActivationResult(
                    false,
                    Message: "A solicitação de administrador (UAC) foi cancelada. Aceite o UAC para ativar o túnel.",
                    ErrorCode: "WIRESOCK_PERMISSION");
            }

            if (supervisorProcess is null)
            {
                State = TunnelState.Error;
                return new TunnelActivationResult(false, Message: "Falha ao iniciar o supervisor elevado.", ErrorCode: "SUPERVISOR_START_FAILED");
            }

            using (supervisorProcess)
            {
                var deadline = DateTimeOffset.UtcNow.AddSeconds(60);
                while (DateTimeOffset.UtcNow < deadline)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    if (File.Exists(_resultPath))
                    {
                        var text = await ReadAllTextSharedAsync(_resultPath, cancellationToken).ConfigureAwait(false);
                        var parsed = ParseResultFile(text);
                        if (parsed is not null)
                        {
                            if (parsed.Value.Code == 0)
                            {
                                var match = DirectRunningRegex().Match(parsed.Value.Detail);
                                if (match.Success)
                                {
                                    _wireSockPid = int.Parse(match.Groups[1].Value);
                                    _supervisorPid = int.Parse(match.Groups[2].Value);
                                    State = TunnelState.Active;
                                    _logger.Info("wiresock", $"Túnel ativo (WireSock PID={_wireSockPid}, Supervisor PID={_supervisorPid}).");
                                    return new TunnelActivationResult(true, _wireSockPid, _supervisorPid, "Túnel WireGuard ativo para o Discord oficial.");
                                }
                            }

                            State = TunnelState.Error;
                            var friendly = MapErrorMessage(parsed.Value.Detail, out var code);
                            _logger.Error("wiresock", $"Falha na ativação: {parsed.Value.Detail}");
                            return new TunnelActivationResult(false, Message: friendly, ErrorCode: code);
                        }
                    }

                    if (supervisorProcess.HasExited)
                    {
                        await Task.Delay(200, cancellationToken).ConfigureAwait(false);
                        if (File.Exists(_resultPath)) continue;

                        State = TunnelState.Error;
                        return new TunnelActivationResult(
                            false,
                            Message: "O processo elevado terminou sem registrar resultado. Tente ativar novamente.",
                            ErrorCode: "WIRESOCK_WORKER_SEM_RESULTADO");
                    }

                    await Task.Delay(150, cancellationToken).ConfigureAwait(false);
                }

                State = TunnelState.Error;
                return new TunnelActivationResult(
                    false,
                    Message: "Tempo limite excedido aguardando o supervisor do WireSock.",
                    ErrorCode: "WIRESOCK_TIMEOUT");
            }
        }
        catch (OperationCanceledException)
        {
            State = TunnelState.Inactive;
            return new TunnelActivationResult(false, Message: "Ativação cancelada.", ErrorCode: "CANCELLED");
        }
        catch (Exception ex)
        {
            State = TunnelState.Error;
            _logger.Error("wiresock", $"Erro inesperado na ativação: {ex.Message}");
            return new TunnelActivationResult(false, Message: ex.Message, ErrorCode: "WIRESOCK_UNKNOWN");
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    /// <summary>
    /// Reloads the active WireSock instance with the updated wireguard.conf without requesting a second UAC prompt.
    /// Used by automatic Proton route failover and manual route switching while the tunnel is active.
    /// </summary>
    public async Task<TunnelActivationResult> ReloadActiveProfileAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (State != TunnelState.Active || _supervisorPid is not int supPid || !IsPidAlive(supPid))
            {
                return new TunnelActivationResult(
                    false,
                    Message: "O supervisor elevado não está ativo para recarregar o perfil sem UAC.",
                    ErrorCode: "SUPERVISOR_NOT_RUNNING");
            }

            State = TunnelState.Reloading;

            if (!File.Exists(_paths.WireGuardConfigPath))
            {
                State = IsTrackedProcessAlive() ? TunnelState.Active : TunnelState.Error;
                return new TunnelActivationResult(false, Message: "Arquivo wireguard.conf não encontrado.", ErrorCode: "CONFIG_MISSING");
            }

            var profileResult = await WriteSanitizedProfileAsync(cancellationToken).ConfigureAwait(false);
            if (!profileResult.Success)
            {
                State = IsTrackedProcessAlive() ? TunnelState.Active : TunnelState.Error;
                return profileResult;
            }

            var resultPath = _reloadFlagPath + ".result";
            TryDeleteFile(resultPath);
            await File.WriteAllTextAsync(_reloadFlagPath, "reload", new UTF8Encoding(false), cancellationToken).ConfigureAwait(false);
            _logger.Info("wiresock", "Solicitando recarga do perfil WireSock sem novo UAC.");

            var deadline = DateTimeOffset.UtcNow.AddSeconds(20);
            while (DateTimeOffset.UtcNow < deadline)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (File.Exists(resultPath))
                {
                    var text = await ReadAllTextSharedAsync(resultPath, cancellationToken).ConfigureAwait(false);
                    var parsed = ParseResultFile(text);
                    if (parsed is not null)
                    {
                        TryDeleteFile(resultPath);
                        if (parsed.Value.Code == 0)
                        {
                            var match = DirectRunningRegex().Match(parsed.Value.Detail);
                            if (match.Success)
                            {
                                _wireSockPid = int.Parse(match.Groups[1].Value);
                                _supervisorPid = int.Parse(match.Groups[2].Value);
                                State = TunnelState.Active;
                                _logger.Info("wiresock", $"Perfil recarregado com sucesso sem UAC (WireSock PID={_wireSockPid}).");
                                return new TunnelActivationResult(true, _wireSockPid, _supervisorPid, "Rota atualizada sem novo UAC.");
                            }
                        }

                        var friendly = MapErrorMessage(parsed.Value.Detail, out var code);
                        _logger.Warn("wiresock", $"Falha ao recarregar perfil: {parsed.Value.Detail}");
                        State = IsTrackedProcessAlive() ? TunnelState.Active : TunnelState.Error;

                        return new TunnelActivationResult(false, Message: friendly, ErrorCode: code);
                    }
                }

                if (!IsPidAlive(supPid))
                {
                    State = TunnelState.Error;
                    _wireSockPid = null;
                    _supervisorPid = null;
                    return new TunnelActivationResult(false, Message: "O supervisor encerrou durante a troca de rota.", ErrorCode: "SUPERVISOR_EXITED");
                }

                await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            }

            State = IsTrackedProcessAlive() ? TunnelState.Active : TunnelState.Error;
            return new TunnelActivationResult(false, Message: "Tempo limite excedido aguardando recarga da rota.", ErrorCode: "WIRESOCK_TIMEOUT");
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task<bool> DeactivateAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (State == TunnelState.Inactive && !IsTrackedProcessAlive())
            {
                return true;
            }

            State = TunnelState.Deactivating;
            _logger.Info("wiresock", "Solicitando desligamento do túnel via sinal ao supervisor (sem novo UAC).");

            Directory.CreateDirectory(_paths.DataDirectory);
            await File.WriteAllTextAsync(_stopFlagPath, "stop", Encoding.UTF8, cancellationToken).ConfigureAwait(false);

            var deadline = DateTimeOffset.UtcNow.AddSeconds(15);
            while (DateTimeOffset.UtcNow < deadline)
            {
                if (!IsTrackedProcessAlive() || File.Exists(_stopFlagPath + ".result"))
                {
                    break;
                }

                await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            }

            var stopped = !IsTrackedProcessAlive();
            if (stopped)
            {
                _wireSockPid = null;
                _supervisorPid = null;
                State = TunnelState.Inactive;
                _logger.Info("wiresock", "Túnel WireGuard encerrado com segurança.");
            }
            else
            {
                State = TunnelState.Error;
                _logger.Warn("wiresock", "WireSock não encerrou dentro do tempo esperado.");
            }

            return stopped;
        }
        catch (Exception ex)
        {
            State = TunnelState.Error;
            _logger.Error("wiresock", $"Erro ao desativar túnel: {ex.Message}");
            return false;
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public bool IsTrackedProcessAlive()
    {
        if (_wireSockPid is int wsPid && IsPidAlive(wsPid))
        {
            return true;
        }

        return false;
    }

    public WireSockHealthSummary ReadLiveHealth()
    {
        try
        {
            if (!File.Exists(_stdoutLogPath))
            {
                return new WireSockHealthSummary(false, null, null, null, 0, 0, 0, 0, null);
            }

            using var fs = new FileStream(_stdoutLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            const int headMaxBytes = 8 * 1024;
            const int tailMaxBytes = 96 * 1024;

            var length = fs.Length;
            string head = string.Empty;
            string tail;

            if (length <= tailMaxBytes)
            {
                using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
                tail = sr.ReadToEnd();
            }
            else
            {
                var headBytes = new byte[(int)Math.Min(length, headMaxBytes)];
                var headRead = fs.Read(headBytes, 0, headBytes.Length);
                head = Encoding.UTF8.GetString(headBytes, 0, headRead);

                fs.Seek(-tailMaxBytes, SeekOrigin.End);
                var tailBytes = new byte[tailMaxBytes];
                var tailRead = fs.Read(tailBytes, 0, tailBytes.Length);
                tail = Encoding.UTF8.GetString(tailBytes, 0, tailRead);
                var firstNewLine = tail.IndexOf('\n');
                if (firstNewLine >= 0 && firstNewLine + 1 < tail.Length)
                {
                    tail = tail[(firstNewLine + 1)..];
                }
            }

            return WireSockLogAnalyzer.Summarize(tail, DateTimeOffset.Now, headContent: head);
        }
        catch
        {
            return new WireSockHealthSummary(false, null, null, null, 0, 0, 0, 0, null);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (State is TunnelState.Active or TunnelState.Activating)
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await DeactivateAsync(cts.Token).ConfigureAwait(false);
        }

        _lifecycleLock.Dispose();
    }

    private async Task<TunnelActivationResult> WriteSanitizedProfileAsync(CancellationToken cancellationToken)
    {
        var installs = _discordDiscovery.Discover();
        var allowedAppEntries = OfficialDiscordDiscovery.BuildAllowedAppEntries(installs);
        var allowedApps = WireSockConfigBuilder.FormatAllowedApps(allowedAppEntries);

        _logger.Info("discord", installs.Count > 0
            ? $"Discord oficial detectado ({installs.Count}): {string.Join(", ", installs.Select(i => i.FlavourName))}."
            : "Nenhuma instalação local do Discord oficial encontrada; usando fallback Discord.exe.");

        var rawConf = await File.ReadAllTextAsync(_paths.WireGuardConfigPath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        var validation = await WireGuardConfigValidator.ValidateAsync(rawConf, resolveDns: false, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!validation.IsValid)
        {
            return new TunnelActivationResult(false, Message: validation.Error, ErrorCode: "WIRESOCK_PROFILE");
        }

        var profileContent = WireSockConfigBuilder.BuildWireSockProfile(rawConf, allowedApps);
        Directory.CreateDirectory(_paths.DataDirectory);
        Directory.CreateDirectory(_paths.LogsDirectory);

        var tmpProfile = _paths.WireSockProfilePath + ".tmp";
        var utf8NoBom = new UTF8Encoding(false);
        await File.WriteAllTextAsync(tmpProfile, profileContent, utf8NoBom, cancellationToken).ConfigureAwait(false);
        File.Move(tmpProfile, _paths.WireSockProfilePath, overwrite: true);

        _logger.Info("wiresock", $"Perfil wiresock-discord.conf gerado (fingerprint={WireSockConfigBuilder.ComputeShortFingerprint(profileContent)}).");
        return new TunnelActivationResult(true);
    }

    private static (int Code, string Detail)? ParseResultFile(string content)
    {
        var lines = content.Split(["\r\n", "\n"], 2, StringSplitOptions.None);
        if (lines.Length < 2 || !int.TryParse(lines[0].Trim(), out var code))
        {
            return null;
        }

        return (code, lines[1].Trim());
    }

    private static string MapErrorMessage(string detail, out string code)
    {
        var lower = detail.ToLowerInvariant();
        if (lower.Contains("wiresock_external"))
        {
            code = "WIRESOCK_EXTERNAL";
            return "Há outro WireSock ativo (como o GoLiveBypass original). Desative-o antes de ativar o SharpLiveBypass.";
        }

        if (lower.Contains("wiresock_inspection_failed"))
        {
            code = "WIRESOCK_STATE_UNKNOWN";
            return "Não foi possível confirmar o estado atual do WireSock. Nenhum processo desconhecido foi interrompido.";
        }

        if (lower.Contains("wiresock_permission"))
        {
            code = "WIRESOCK_PERMISSION";
            return "Permissão de administrador negada.";
        }

        if (lower.Contains("wiresock_profile"))
        {
            code = "WIRESOCK_PROFILE";
            return "O perfil WireGuard não pôde ser aplicado com segurança.";
        }

        if (lower.Contains("direct_exited"))
        {
            code = "WIRESOCK_PROCESS";
            return "O WireSock encerrou logo após iniciar. Confira os logs de diagnóstico e o arquivo .conf.";
        }

        code = "WIRESOCK_UNKNOWN";
        return $"Falha ao iniciar o túnel: {detail}";
    }

    private static async Task<string> ReadAllTextSharedAsync(string path, CancellationToken cancellationToken)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sr = new StreamReader(fs, Encoding.UTF8);
        return await sr.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
    }

    private static bool IsPidAlive(int pid)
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

    private static string QuoteArg(string value) => $"\"{value.Replace("\"", "\\\"")}\"";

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
