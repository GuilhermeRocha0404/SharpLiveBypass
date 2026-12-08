using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.Proton;

public sealed record ConfgenRunResult(
    int ExitCode,
    string Stdout,
    string Stderr,
    JsonDocument? Json) : IDisposable
{
    public void Dispose() => Json?.Dispose();
}

/// <summary>
/// Wraps proton-confgen.exe for authentication (using -stdin-secrets so passwords, 2FA codes,
/// and CAPTCHA tokens never appear in process command lines), session/plan checks, route
/// optimization, manual route catalog/probe, and reserve route-pool generation.
/// </summary>
public sealed partial class ProtonHelperClient
{
    private static readonly HashSet<string> ValidProgressPhases = new(StringComparer.Ordinal)
    {
        "ping", "catalog", "preparing", "testing", "finalizing", "completed", "failed", "cancelled"
    };

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly AppPaths _paths;
    private readonly ProtonRuntimeManager _runtimeManager;
    private readonly AppLogger _logger;

    [GeneratedRegex(@"^\s*GOLIVE_PROGRESS\s+(\{.*\})\s*$", RegexOptions.Compiled)]
    private static partial Regex ProgressLineRegex();

    [GeneratedRegex(@"^[a-z0-9_]{1,40}$", RegexOptions.Compiled)]
    private static partial Regex SafeTokenRegex();

    public ProtonHelperClient(AppPaths paths, ProtonRuntimeManager runtimeManager, AppLogger logger)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _runtimeManager = runtimeManager ?? throw new ArgumentNullException(nameof(runtimeManager));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public static JsonDocument? TryParseLastJsonLine(string stdout)
    {
        if (string.IsNullOrWhiteSpace(stdout)) return null;

        var lines = stdout.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
        for (var i = lines.Length - 1; i >= 0; i--)
        {
            var candidate = lines[i].Trim();
            if (!candidate.StartsWith('{') && !candidate.StartsWith('[')) continue;
            try
            {
                return JsonDocument.Parse(candidate);
            }
            catch
            {
                // Partial/non-JSON line; try previous line.
            }
        }

        return null;
    }

    public static ProtonOptimizationProgress? TryParseProgressLine(string line)
    {
        var match = ProgressLineRegex().Match(line);
        if (!match.Success) return null;

        try
        {
            using var doc = JsonDocument.Parse(match.Groups[1].Value);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;

            var phase = ReadString(root, "phase", 40);
            if (phase is null || !ValidProgressPhases.Contains(phase)) return null;

            var total = Math.Max(0, ReadInt(root, "total") ?? 0);
            var tested = Math.Clamp(ReadInt(root, "tested") ?? 0, 0, total == 0 ? int.MaxValue : total);
            var succeeded = Math.Clamp(ReadInt(root, "succeeded") ?? 0, 0, tested);

            var status = ReadString(root, "status", 20);
            if (status is not ("testing" or "success" or "failed")) status = null;

            var errorClass = ReadString(root, "errorClass", 40);
            if (errorClass is not null && !SafeTokenRegex().IsMatch(errorClass)) errorClass = null;

            var errorStep = ReadString(root, "errorStep", 40);
            if (errorStep is not null && !SafeTokenRegex().IsMatch(errorStep)) errorStep = null;

            return new ProtonOptimizationProgress(
                Phase: phase,
                Total: total,
                Tested: tested,
                Succeeded: succeeded,
                Server: ReadString(root, "server", 200),
                Country: ReadString(root, "country", 32),
                City: ReadString(root, "city", 200),
                Tier: ReadString(root, "tier", 80),
                Load: ReadNonNegativeInt(root, "load"),
                Score: ReadNonNegativeDouble(root, "score"),
                PingMs: ReadNonNegativeInt(root, "pingMs"),
                DownloadMbps: ReadNonNegativeDouble(root, "downloadMbps"),
                UploadMbps: ReadNonNegativeDouble(root, "uploadMbps"),
                ElapsedMs: ReadNonNegativeInt(root, "elapsedMs"),
                Status: status,
                ErrorClass: errorClass,
                ErrorStep: errorStep);
        }
        catch
        {
            return null;
        }
    }

    public async Task<string> GetSavedSessionUsernameAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_paths.ProtonSessionPath))
        {
            return string.Empty;
        }

        try
        {
            var exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
            using var res = await RunHelperAsync(
                exe,
                ["-session-file", _paths.ProtonSessionPath, "-session-username", "-json"],
                timeout: TimeSpan.FromSeconds(10),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode == 0 &&
                res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc &&
                doc.RootElement.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True &&
                doc.RootElement.TryGetProperty("username", out var u) && u.ValueKind == JsonValueKind.String)
            {
                return u.GetString()?.Trim() ?? string.Empty;
            }
        }
        catch
        {
            // Ignore diagnostic lookup failure.
        }

        return string.Empty;
    }

    public async Task<ProtonSessionCheckResult> CheckSessionAsync(string username, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return ProtonErrorClassifier.SessionFailure(ProtonSessionCheckCode.InvalidSession, "Usuário não especificado.");
        }

        string exe;
        try
        {
            Directory.CreateDirectory(_paths.DataDirectory);
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var classified = ProtonErrorClassifier.ClassifyText(ex.Message);
            var code = classified.Code == ProtonLoginErrorCode.MissingExecutable
                ? ProtonSessionCheckCode.MissingExecutable
                : ProtonSessionCheckCode.NetworkError;
            return ProtonErrorClassifier.SessionFailure(code, classified.Message);
        }

        try
        {
            using var res = await RunHelperAsync(
                exe,
                ["-username", username.Trim(), "-session-file", _paths.ProtonSessionPath, "-check-session", "-json"],
                timeout: TimeSpan.FromSeconds(10),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.Json is not null)
            {
                return ProtonErrorClassifier.NormalizeSessionCheckJson(res.Json.RootElement, username);
            }

            var classified = ProtonErrorClassifier.ClassifyText(res.Stderr, res.Stderr, res.Stdout);
            var code = classified.Code == ProtonLoginErrorCode.Timeout
                ? ProtonSessionCheckCode.Timeout
                : ProtonSessionCheckCode.Unknown;
            return ProtonErrorClassifier.SessionFailure(code, classified.Message);
        }
        catch (Exception ex)
        {
            var classified = ProtonErrorClassifier.ClassifyText(ex.Message);
            var code = classified.Code == ProtonLoginErrorCode.Timeout
                ? ProtonSessionCheckCode.Timeout
                : ProtonSessionCheckCode.NetworkError;
            return ProtonErrorClassifier.SessionFailure(code, classified.Message);
        }
    }

    public async Task<ProtonPlanResult> CheckPlanAsync(string username, CancellationToken cancellationToken = default)
    {
        var now = DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(username))
        {
            return new ProtonPlanResult(false, ProtonPlanStatus.Unknown, CheckedAt: now, Error: "Sessão Proton não encontrada.");
        }

        try
        {
            Directory.CreateDirectory(_paths.DataDirectory);
            var exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
            using var res = await RunHelperAsync(
                exe,
                ["-username", username.Trim(), "-session-file", _paths.ProtonSessionPath, "-check-plan", "-json"],
                timeout: TimeSpan.FromSeconds(10),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode != 0 || res.Json is null)
            {
                return new ProtonPlanResult(false, ProtonPlanStatus.Unknown, CheckedAt: now, Error: ProtonErrorClassifier.GenericPlanErrorMessage);
            }

            return ProtonErrorClassifier.NormalizePlanJson(res.Json.RootElement, now);
        }
        catch
        {
            return new ProtonPlanResult(false, ProtonPlanStatus.Unknown, CheckedAt: now, Error: ProtonErrorClassifier.GenericPlanErrorMessage);
        }
    }

    public async Task<ProtonLoginResult> LoginAsync(
        string username,
        string password,
        string? twoFactorCode = null,
        string? humanVerificationToken = null,
        CancellationToken cancellationToken = default)
    {
        var cleanUser = (username ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(cleanUser) || string.IsNullOrEmpty(password))
        {
            return new ProtonLoginResult(false, Code: ProtonLoginErrorCode.InvalidCredentials, Message: "Informe usuário e senha Proton.");
        }

        // Register secrets with logger BEFORE invoking the helper so nothing can leak to logs.
        _logger.RegisterSecret(password);
        _logger.RegisterSecret(twoFactorCode);
        _logger.RegisterSecret(humanVerificationToken);

        string exe;
        try
        {
            Directory.CreateDirectory(_paths.DataDirectory);
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            var classified = ProtonErrorClassifier.ClassifyText(ex.Message);
            return new ProtonLoginResult(false, Code: classified.Code, Message: classified.Message, Retryable: classified.Retryable);
        }

        var args = new List<string>
        {
            "-username", cleanUser,
            "-session-file", _paths.ProtonSessionPath,
            "-login-only",
            "-json",
            "-stdin-secrets"
        };

        var secretsPayload = JsonSerializer.Serialize(new
        {
            password,
            twoFactorCode = twoFactorCode?.Trim() ?? string.Empty,
            humanVerificationToken = humanVerificationToken?.Trim() ?? string.Empty
        });

        _logger.Info("proton", "Iniciando autenticação ProtonVPN (segredos via stdin privado).");

        try
        {
            using var res = await RunHelperAsync(
                exe,
                args,
                timeout: TimeSpan.FromSeconds(25),
                stdinPayload: secretsPayload,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc)
            {
                var root = doc.RootElement;
                if (root.TryGetProperty("success", out var okProp) && okProp.ValueKind == JsonValueKind.True)
                {
                    var returnedUser = ReadString(root, "username", 200) ?? cleanUser;
                    _logger.Info("proton", "Autenticação ProtonVPN concluída com sucesso.");
                    return new ProtonLoginResult(true, Username: returnedUser, Message: "Autenticação concluída.");
                }

                var codeText = ReadString(root, "code", 64);
                var captchaUrl = ReadString(root, "captchaUrl", 4096);
                var rawErr = ReadString(root, "error", 500);

                if (string.Equals(codeText, "CAPTCHA_REQUIRED", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(codeText, "CAPTCHA_INVALID", StringComparison.OrdinalIgnoreCase))
                {
                    var code = string.Equals(codeText, "CAPTCHA_INVALID", StringComparison.OrdinalIgnoreCase)
                        ? ProtonLoginErrorCode.CaptchaInvalid
                        : ProtonLoginErrorCode.CaptchaRequired;
                    var retryable = !root.TryGetProperty("retryable", out var rProp) || rProp.ValueKind != JsonValueKind.False;
                    var msg = rawErr ?? (code == ProtonLoginErrorCode.CaptchaInvalid
                        ? "A verificação de segurança expirou ou foi recusada."
                        : "O Proton solicitou uma verificação de segurança.");
                    return new ProtonLoginResult(false, Code: code, Message: msg, Retryable: retryable, CaptchaUrl: captchaUrl);
                }

                var structured = ProtonErrorClassifier.TryMapStructuredCode(codeText);
                if (structured is not null)
                {
                    _logger.Warn("proton", $"Falha estruturada no login ProtonVPN: {codeText}.");
                    return new ProtonLoginResult(false, Code: structured.Value.Code, Message: structured.Value.Message, Retryable: structured.Value.Retryable);
                }

                var fallback = ProtonErrorClassifier.ClassifyText(rawErr, res.Stderr, res.Stdout);
                _logger.Warn("proton", $"Falha no login ProtonVPN (exit={res.ExitCode}, code={fallback.Code}).");
                return new ProtonLoginResult(false, Code: fallback.Code, Message: fallback.Message, Retryable: fallback.Retryable);
            }

            var textClassified = ProtonErrorClassifier.ClassifyText(res.Stderr, res.Stderr, res.Stdout);
            _logger.Warn("proton", $"Falha no login ProtonVPN sem JSON (exit={res.ExitCode}, code={textClassified.Code}).");
            return new ProtonLoginResult(false, Code: textClassified.Code, Message: textClassified.Message, Retryable: textClassified.Retryable);
        }
        catch (OperationCanceledException)
        {
            return new ProtonLoginResult(false, Code: ProtonLoginErrorCode.Timeout, Message: "Autenticação Proton cancelada.", Retryable: true);
        }
        catch (Exception ex)
        {
            var classified = ProtonErrorClassifier.ClassifyText(ex.Message);
            _logger.Error("proton", $"Erro ao executar proton-confgen: {classified.Code}.");
            return new ProtonLoginResult(false, Code: classified.Code, Message: classified.Message, Retryable: classified.Retryable);
        }
    }

    public async Task<ProtonRouteGenerationResult> GenerateOptimalConfigAsync(
        string username,
        string? countries = null,
        bool freeOnly = true,
        bool autoPing = true,
        bool avoidFreeMexico = false,
        bool speedTest = true,
        IProgress<ProtonOptimizationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(_paths.DataDirectory);
        var stagingFile = Path.Combine(_paths.DataDirectory, $".wireguard.conf.{Guid.NewGuid():N}.tmp");

        string exe;
        try
        {
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new ProtonRouteGenerationResult(false, Error: ex.Message);
        }

        var excludedCountries = ProtonOptimizationCoordinator.AutomaticExcludedCountries(countries, freeOnly, avoidFreeMexico);
        var args = new List<string>
        {
            "-username", username.Trim(),
            "-session-file", _paths.ProtonSessionPath,
            "-output", stagingFile,
            "-json",
            "-ipv6",
            "-exclude-countries", excludedCountries
        };

        if (autoPing) args.Add("-auto-ping");
        if (speedTest) args.Add("-speed-test");
        if (freeOnly) args.Add("-free-only");
        if (!string.IsNullOrWhiteSpace(countries))
        {
            args.Add("-countries");
            args.Add(countries.Trim().ToUpperInvariant());
        }

        _logger.Info("proton", $"Gerando rota ótima ProtonVPN (país={(string.IsNullOrWhiteSpace(countries) ? "AUTO" : countries)}, speedTest={speedTest}, freeOnly={freeOnly}).");

        try
        {
            using var res = speedTest
                ? await RunIsolatedSpeedSelectionAsync(exe, args, progress, cancellationToken).ConfigureAwait(false)
                : await RunHelperAsync(exe, args, TimeSpan.FromSeconds(60), progress: progress, cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode == 0 &&
                res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc &&
                doc.RootElement.TryGetProperty("success", out var okProp) && okProp.ValueKind == JsonValueKind.True &&
                File.Exists(stagingFile))
            {
                var root = doc.RootElement;
                var dl = ReadNonNegativeDouble(root, "downloadMbps");
                var ul = ReadNonNegativeDouble(root, "uploadMbps");
                var measuredOk = !speedTest || (dl is > 0 && ul is > 0);

                if (measuredOk)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    File.Move(stagingFile, _paths.WireGuardConfigPath, overwrite: true);

                    var server = ReadString(root, "server", 200);
                    var pingMs = ReadInt(root, "pingMs");
                    _logger.Info("proton", $"Rota Proton selecionada: {server} (ping={pingMs} ms, down={dl:0.0} Mbps, up={ul:0.0} Mbps).");

                    return new ProtonRouteGenerationResult(
                        Success: true,
                        Server: server,
                        Country: ReadString(root, "country", 32),
                        City: ReadString(root, "city", 200),
                        Tier: ReadString(root, "tier", 80),
                        Load: ReadInt(root, "load"),
                        Score: ReadDouble(root, "score"),
                        PingMs: pingMs,
                        DownloadMbps: dl,
                        UploadMbps: ul,
                        SpeedTested: ReadInt(root, "speedTested"),
                        SpeedSucceeded: ReadInt(root, "speedSucceeded"),
                        Endpoint: ReadString(root, "endpoint", 200),
                        ConfFile: _paths.WireGuardConfigPath,
                        ExpiresAt: ReadLong(root, "expiresAt"));
                }
            }

            var rawErr = (res.Json is not null ? ReadString(res.Json.RootElement, "error", 500) : null)
                ?? (speedTest && res.Json is { RootElement.ValueKind: JsonValueKind.Object } d && d.RootElement.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True
                    ? "A medição não retornou velocidades válidas de download e upload."
                    : null)
                ?? (!string.IsNullOrWhiteSpace(res.Stderr) ? res.Stderr : res.Stdout);

            var friendly = ProtonErrorClassifier.TryExtractAppVersionRouteError(res.Json?.RootElement, rawErr)
                ?? ProtonErrorClassifier.RedactUsernameFromMessage(rawErr, username);

            _logger.Error("proton", $"Falha ao gerar rota ótima (exit={res.ExitCode}): {friendly}");
            return new ProtonRouteGenerationResult(false, Error: friendly);
        }
        finally
        {
            TryDeleteFile(stagingFile);
        }
    }

    public async Task<ProtonRouteCatalogResult> GetRouteCatalogAsync(
        string username,
        string? countries = null,
        bool freeOnly = true,
        bool measurePing = true,
        IEnumerable<string>? excludeServers = null,
        IProgress<ProtonOptimizationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        string exe;
        try
        {
            Directory.CreateDirectory(_paths.DataDirectory);
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new ProtonRouteCatalogResult(false, Array.Empty<ProtonRouteCatalogEntry>(), ex.Message);
        }

        var args = new List<string>
        {
            "-username", username.Trim(),
            "-session-file", _paths.ProtonSessionPath,
            "-route-catalog",
            "-json",
            "-exclude-countries", "BR"
        };
        if (measurePing) args.Add("-auto-ping");
        if (progress is not null) args.Add("-progress-json");
        if (freeOnly) args.Add("-free-only");
        if (!string.IsNullOrWhiteSpace(countries))
        {
            args.Add("-countries");
            args.Add(countries.Trim().ToUpperInvariant());
        }

        var excluded = (excludeServers ?? Array.Empty<string>())
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToArray();
        if (excluded.Length > 0)
        {
            args.Add("-exclude-servers");
            args.Add(string.Join(",", excluded));
        }

        using var res = await RunHelperAsync(exe, args, TimeSpan.FromSeconds(60), progress: progress, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (res.ExitCode == 0 &&
            res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc &&
            doc.RootElement.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True &&
            doc.RootElement.TryGetProperty("routes", out var routesProp) && routesProp.ValueKind == JsonValueKind.Array)
        {
            var entries = new List<ProtonRouteCatalogEntry>();
            foreach (var item in routesProp.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                var server = ReadString(item, "server", 200);
                var country = ReadString(item, "country", 32);
                var city = ReadString(item, "city", 200) ?? string.Empty;
                var tier = ReadString(item, "tier", 80);
                var load = ReadInt(item, "load");
                var score = ReadDouble(item, "score");
                var ping = ReadInt(item, "pingMs");

                if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(country) || string.IsNullOrWhiteSpace(tier) ||
                    load is null or < 0 or > 100 || score is null or < 0)
                {
                    continue;
                }

                var validPing = ping is > 0 and < 999 ? ping : null;
                entries.Add(new ProtonRouteCatalogEntry(server, country, city, tier, load.Value, score.Value, validPing));
            }

            if (entries.Count > 0)
            {
                return new ProtonRouteCatalogResult(true, entries);
            }
        }

        var rawErr = (res.Json is not null ? ReadString(res.Json.RootElement, "error", 500) : null)
            ?? (!string.IsNullOrWhiteSpace(res.Stderr) ? res.Stderr : res.Stdout);
        var friendly = ProtonErrorClassifier.TryExtractAppVersionRouteError(res.Json?.RootElement, rawErr)
            ?? ProtonErrorClassifier.RedactUsernameFromMessage(rawErr, username);
        return new ProtonRouteCatalogResult(false, Array.Empty<ProtonRouteCatalogEntry>(), friendly);
    }

    public async Task<ProtonManualRouteResult> ProbeManualRouteAsync(
        string username,
        string serverName,
        string? countries = null,
        bool freeOnly = true,
        bool autoPing = true,
        CancellationToken cancellationToken = default)
    {
        var cleanUser = (username ?? string.Empty).Trim();
        var cleanServer = (serverName ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(cleanUser)) return new ProtonManualRouteResult(false, Error: "Nenhuma conta ProtonVPN conectada.");
        if (string.IsNullOrEmpty(cleanServer)) return new ProtonManualRouteResult(false, Error: "Nenhuma rota ProtonVPN foi selecionada.");

        Directory.CreateDirectory(_paths.DataDirectory);
        var stagingFile = Path.Combine(_paths.DataDirectory, $".manual-proton-route.{Guid.NewGuid():N}.tmp");

        string exe;
        try
        {
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new ProtonManualRouteResult(false, Error: ProtonErrorClassifier.RedactUsernameFromMessage(ex.Message, cleanUser));
        }

        var args = new List<string>
        {
            "-username", cleanUser,
            "-session-file", _paths.ProtonSessionPath,
            "-server", cleanServer,
            "-output", stagingFile,
            "-json",
            "-ipv6",
            "-manual-probe",
            "-exclude-countries", "BR",
            "-progress-json"
        };
        if (autoPing) args.Add("-auto-ping");
        if (freeOnly) args.Add("-free-only");
        if (!string.IsNullOrWhiteSpace(countries))
        {
            args.Add("-countries");
            args.Add(countries.Trim().ToUpperInvariant());
        }

        _logger.Info("proton", $"Validando rota manual {cleanServer}...");

        try
        {
            using var res = await RunHelperAsync(exe, args, TimeSpan.FromSeconds(60), cancellationToken: cancellationToken).ConfigureAwait(false);
            if (res.ExitCode == 0 &&
                res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc &&
                doc.RootElement.TryGetProperty("success", out var ok) && ok.ValueKind == JsonValueKind.True &&
                doc.RootElement.TryGetProperty("manual", out var manual) && manual.ValueKind == JsonValueKind.True &&
                File.Exists(stagingFile))
            {
                var root = doc.RootElement;
                var returnedServer = ReadString(root, "server", 200);
                var ping = ReadInt(root, "pingMs");
                var endpoint = ReadString(root, "endpoint", 200);

                if (string.Equals(returnedServer, cleanServer, StringComparison.Ordinal) &&
                    ping is > 0 and < 999 &&
                    !string.IsNullOrWhiteSpace(endpoint))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    _logger.Info("proton", $"Rota manual validada: {cleanServer} ({ping} ms).");
                    return new ProtonManualRouteResult(
                        Success: true,
                        Server: cleanServer,
                        Country: ReadString(root, "country", 32),
                        City: ReadString(root, "city", 200),
                        Tier: ReadString(root, "tier", 80),
                        Load: ReadInt(root, "load"),
                        Score: ReadDouble(root, "score"),
                        PingMs: ping,
                        Endpoint: endpoint,
                        Preflight: ReadString(root, "preflight", 40),
                        StagedConfFile: stagingFile);
                }
            }

            TryDeleteFile(stagingFile);
            var rawErr = (res.Json is not null ? ReadString(res.Json.RootElement, "error", 500) : null)
                ?? (!string.IsNullOrWhiteSpace(res.Stderr) ? res.Stderr : res.Stdout);
            var friendly = ProtonErrorClassifier.TryExtractAppVersionRouteError(res.Json?.RootElement, rawErr)
                ?? ProtonErrorClassifier.RedactUsernameFromMessage(rawErr, cleanUser);
            _logger.Warn("proton", $"Rota manual {cleanServer} rejeitada: {friendly}");
            return new ProtonManualRouteResult(false, Error: friendly);
        }
        catch
        {
            TryDeleteFile(stagingFile);
            throw;
        }
    }

    public void PromoteStagedManualConfig(string stagedFilePath)
    {
        if (string.IsNullOrWhiteSpace(stagedFilePath) ||
            !_paths.IsPathInsideDataDirectory(stagedFilePath) ||
            !Path.GetFileName(stagedFilePath).StartsWith(".manual-proton-route.", StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Arquivo staged Proton inválido.");
        }

        if (!File.Exists(stagedFilePath))
        {
            throw new FileNotFoundException("Arquivo staged Proton não encontrado.", stagedFilePath);
        }

        var tmp = $"{_paths.WireGuardConfigPath}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.Copy(stagedFilePath, tmp, overwrite: true);
            File.Move(tmp, _paths.WireGuardConfigPath, overwrite: true);
        }
        finally
        {
            TryDeleteFile(tmp);
            TryDeleteFile(stagedFilePath);
        }
    }

    public async Task<ProtonRoutePoolGenerationResult> GenerateRoutePoolAsync(
        string username,
        int size,
        string? countries = null,
        bool freeOnly = true,
        bool avoidFreeMexico = false,
        IEnumerable<string>? excludeServers = null,
        IProgress<ProtonOptimizationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var clampedSize = Math.Clamp(size, 1, 3);
        Directory.CreateDirectory(_paths.DataDirectory);
        var stagingDir = Path.Combine(_paths.DataDirectory, $".proton-route-pool-{Guid.NewGuid():N}");
        Directory.CreateDirectory(stagingDir);

        string exe;
        try
        {
            exe = await _runtimeManager.EnsureHelperExecutableAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            TryDeleteDirectory(stagingDir);
            return new ProtonRoutePoolGenerationResult(false, Error: ex.Message);
        }

        var excludedCountries = ProtonOptimizationCoordinator.AutomaticExcludedCountries(countries, freeOnly, avoidFreeMexico);
        var args = new List<string>
        {
            "-username", username.Trim(),
            "-session-file", _paths.ProtonSessionPath,
            "-route-pool",
            "-route-pool-size", clampedSize.ToString(),
            "-route-pool-output-dir", stagingDir,
            "-no-save",
            "-json",
            "-ipv6",
            "-exclude-countries", excludedCountries,
            "-auto-ping"
        };

        if (progress is not null) args.Add("-progress-json");
        if (freeOnly) args.Add("-free-only");
        if (!string.IsNullOrWhiteSpace(countries))
        {
            args.Add("-countries");
            args.Add(countries.Trim().ToUpperInvariant());
        }

        var excluded = (excludeServers ?? Array.Empty<string>())
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .ToArray();
        if (excluded.Length > 0)
        {
            args.Add("-exclude-servers");
            args.Add(string.Join(",", excluded));
        }

        try
        {
            using var res = await RunHelperAsync(exe, args, TimeSpan.FromSeconds(120), progress: progress, cancellationToken: cancellationToken).ConfigureAwait(false);
            var routes = new List<ProtonRouteMetadata>();
            if (res.Json is { RootElement.ValueKind: JsonValueKind.Object } doc &&
                doc.RootElement.TryGetProperty("routes", out var routesProp) &&
                routesProp.ValueKind == JsonValueKind.Array)
            {
                var now = DateTimeOffset.UtcNow;
                foreach (var item in routesProp.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    var confFile = ReadString(item, "confFile", 1024);
                    var server = ReadString(item, "server", 200);
                    var endpoint = ReadString(item, "endpoint", 200);
                    var ping = ReadInt(item, "pingMs");

                    var safeConf = ProtonRoutePoolStore.SafeRoutePoolPath(stagingDir, confFile);
                    if (safeConf is null || !File.Exists(safeConf) ||
                        string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(endpoint) ||
                        ping is null or <= 0 or >= 999)
                    {
                        continue;
                    }

                    routes.Add(new ProtonRouteMetadata(
                        Server: server,
                        Country: ReadString(item, "country", 32) ?? string.Empty,
                        City: ReadString(item, "city", 200) ?? string.Empty,
                        Tier: ReadString(item, "tier", 80) ?? "Free",
                        Load: ReadInt(item, "load") ?? 0,
                        Score: ReadDouble(item, "score") ?? 0,
                        PingMs: ping.Value,
                        Endpoint: endpoint,
                        ConfFile: safeConf,
                        ExpiresAt: ReadLong(item, "expiresAt"),
                        GeneratedAt: now,
                        Success: !item.TryGetProperty("success", out var okItem) || okItem.ValueKind != JsonValueKind.False));
                }
            }

            var success = res.ExitCode == 0 &&
                          res.Json is { RootElement.ValueKind: JsonValueKind.Object } d &&
                          d.RootElement.TryGetProperty("success", out var sProp) && sProp.ValueKind == JsonValueKind.True &&
                          routes.Count >= clampedSize;

            if (!success)
            {
                var rawErr = (res.Json is not null ? ReadString(res.Json.RootElement, "error", 500) : null)
                    ?? (!string.IsNullOrWhiteSpace(res.Stderr) ? res.Stderr : res.Stdout);
                TryDeleteDirectory(stagingDir);
                return new ProtonRoutePoolGenerationResult(false, Error: ProtonErrorClassifier.RedactUsernameFromMessage(rawErr, username));
            }

            return new ProtonRoutePoolGenerationResult(
                Success: true,
                StagingDirectory: stagingDir,
                Routes: routes,
                ExpiresAt: ReadLong(res.Json!.RootElement, "expiresAt"));
        }
        catch
        {
            TryDeleteDirectory(stagingDir);
            throw;
        }
    }

    public void Logout()
    {
        TryDeleteFile(_paths.ProtonSessionPath);
        TryDeleteFile(_paths.ProtonSessionPath + ".lock");
        TryDeleteFile(_paths.ProtonSessionPath + ".tmp");
        TryDeleteDirectory(_paths.ProtonRoutePoolDirectory);
        _logger.Info("proton", "Sessão Proton local removida e pool de reservas limpo.");
    }

    private async Task<ConfgenRunResult> RunIsolatedSpeedSelectionAsync(
        string sourceExePath,
        List<string> args,
        IProgress<ProtonOptimizationProgress>? progress,
        CancellationToken cancellationToken)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"sharplive-speed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var isolatedExe = Path.Combine(tempDir, "sharplive-speed-probe.exe");
        try
        {
            File.Copy(sourceExePath, isolatedExe, overwrite: true);
            var speedArgs = new List<string>(args) { "-progress-json" };
            return await RunHelperAsync(
                isolatedExe,
                speedArgs,
                TimeSpan.FromSeconds(210),
                progress: progress,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Windows Defender / OS handle cleanup can briefly hold the copied binary after exit.
            for (var attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
                    break;
                }
                catch
                {
                    await Task.Delay(200).ConfigureAwait(false);
                }
            }
        }
    }

    private async Task<ConfgenRunResult> RunHelperAsync(
        string exePath,
        IReadOnlyList<string> args,
        TimeSpan timeout,
        string? stdinPayload = null,
        IProgress<ProtonOptimizationProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinPayload is not null,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (var arg in args)
        {
            startInfo.ArgumentList.Add(arg);
        }

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Não foi possível iniciar o processo proton-confgen.exe.");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        using var killReg = timeoutCts.Token.Register(() =>
        {
            try
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Ignore race on exit.
            }
        });

        if (stdinPayload is not null)
        {
            await using var stdinWriter = new StreamWriter(process.StandardInput.BaseStream, Utf8NoBom, leaveOpen: false);
            await stdinWriter.WriteAsync(stdinPayload).ConfigureAwait(false);
            await stdinWriter.FlushAsync().ConfigureAwait(false);
        }

        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrBuilder = new StringBuilder();
        var stderrTask = Task.Run(async () =>
        {
            while (await process.StandardError.ReadLineAsync().ConfigureAwait(false) is { } line)
            {
                stderrBuilder.AppendLine(line);
                if (progress is not null)
                {
                    var parsedProgress = TryParseProgressLine(line);
                    if (parsedProgress is not null)
                    {
                        progress.Report(parsedProgress);
                    }
                }
            }
        });

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"Tempo limite excedido ({(int)timeout.TotalSeconds} s) ao executar proton-confgen.");
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        await stderrTask.ConfigureAwait(false);
        var stderr = stderrBuilder.ToString();
        var parsedJson = TryParseLastJsonLine(stdout);

        return new ConfgenRunResult(process.ExitCode, stdout, stderr, parsedJson);
    }

    private static string? ReadString(JsonElement obj, string propName, int maxLength)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.String) return null;
        var s = prop.GetString()?.Trim();
        if (string.IsNullOrEmpty(s)) return null;
        return s.Length > maxLength ? s[..maxLength] : s;
    }

    private static int? ReadInt(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.Number) return null;
        if (prop.TryGetInt32(out var i)) return i;
        if (prop.TryGetDouble(out var d) && double.IsFinite(d)) return (int)Math.Round(d);
        return null;
    }

    private static int? ReadNonNegativeInt(JsonElement obj, string propName) =>
        ReadInt(obj, propName) is int v and >= 0 ? v : null;

    private static long? ReadLong(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.Number) return null;
        return prop.TryGetInt64(out var l) ? l : null;
    }

    private static double? ReadDouble(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var prop) || prop.ValueKind != JsonValueKind.Number) return null;
        return prop.TryGetDouble(out var d) && double.IsFinite(d) ? d : null;
    }

    private static double? ReadNonNegativeDouble(JsonElement obj, string propName) =>
        ReadDouble(obj, propName) is double d && d >= 0 ? d : null;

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

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
        }
        catch
        {
            // Ignore.
        }
    }
}
