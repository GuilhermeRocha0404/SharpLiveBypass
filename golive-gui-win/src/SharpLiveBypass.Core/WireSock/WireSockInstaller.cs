using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.WireSock;

public enum WireSockInstallState
{
    None,
    Compatible,
    Stale,
    ForeignLocationBlocked
}

public sealed record WireSockUninstallEntry(
    string DisplayName,
    string? DisplayVersion,
    string? InstallLocation);

public sealed record WireSockEnvironmentDiagnosis(
    WireSockInstallState State,
    WireSockResolution LocatorResult,
    IReadOnlyList<WireSockUninstallEntry> UninstallEntries,
    bool HasKernelDriver,
    string? ForeignLocationPath = null);

public enum WireSockInstallOutcomeStatus
{
    Installed,
    AlreadyCompatible,
    RebootRequired,
    Cancelled,
    ForeignLocationBlocked,
    Failed
}

public sealed record WireSockInstallOutcome(
    WireSockInstallOutcomeStatus Status,
    string Message,
    int? ExitCode = null);

public sealed record WireSockInstallProgress(string Stage, double Percent, string Message);

public sealed record WireSockRebootMarker(DateTimeOffset LastBootUtc, DateTimeOffset RecordedAtUtc, int ExitCode);

/// <summary>
/// Downloads, SHA-256 verifies, installs, and repairs the official WireSock Secure Connect SDK 3.8.2.1
/// using 100% native .NET APIs (zero PowerShell, zero sc.exe).
/// </summary>
public sealed partial class WireSockInstaller
{
    public const string TargetVersion = "3.8.2.1";
    public const long MaxDownloadBytes = 512L * 1024 * 1024;
    public const int MaxRedirects = 3;

    private static readonly string[] KernelDriverNames = ["ndiswgc", "ndiswg", "NDISRD"];

    private static readonly IReadOnlyDictionary<Architecture, (string PlatformParam, string Sha256)> PinnedReleases =
        new Dictionary<Architecture, (string, string)>
        {
            [Architecture.X64] = ("x64", "3fa1ca6e595ff64ee638ccda8c14c8c5c6b65099130c4345f94464bcc3a0469c"),
            [Architecture.X86] = ("x86", "5e6ff229c3ddc5fbe136b2db0ff19433a80a6ae8228584da0b88c422a73a0b17"),
            [Architecture.Arm64] = ("ARM64", "725e3b671118d63a0d6de95756540f0d297bcb7b2eaff665b8726bdd628407b3")
        };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly AppPaths _paths;
    private readonly AppLogger? _logger;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly Func<long> _tickCount64;

    public WireSockInstaller(
        AppPaths paths,
        AppLogger? logger = null,
        Func<DateTimeOffset>? utcNow = null,
        Func<long>? tickCount64 = null)
    {
        _paths = paths;
        _logger = logger;
        _utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        _tickCount64 = tickCount64 ?? (() => Environment.TickCount64);
    }

    public static (Uri DownloadUrl, string ExpectedSha256) GetPinnedRelease(Architecture architecture)
    {
        if (!PinnedReleases.TryGetValue(architecture, out var release))
        {
            throw new PlatformNotSupportedException($"Arquitetura não suportada pelo WireSock SDK: {architecture}.");
        }

        var url = new Uri(
            $"https://wiresock.net/_api/download-release.php?product=wiresock-secure-connect-sdk&platform={release.PlatformParam}&version={TargetVersion}&channel=winget");
        return (url, release.Sha256);
    }

    public static bool IsAllowedDownloadUri(Uri uri)
    {
        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var host = uri.Host;
        return string.Equals(host, "wiresock.net", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".wiresock.net", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsTransientHttpStatus(HttpStatusCode statusCode) =>
        statusCode is HttpStatusCode.TooManyRequests
            or HttpStatusCode.BadGateway
            or HttpStatusCode.ServiceUnavailable
            or HttpStatusCode.GatewayTimeout;

    public static bool IsRebootRequiredExitCode(int exitCode) => exitCode is 3010 or 1641;

    public static bool IsUserCancelledExitCode(int exitCode) => exitCode is 1223 or 1602;

    public static bool IsProductAbsentUninstallExitCode(int exitCode) => exitCode is 0 or 1605 or 1614;

    public static bool IsLocationInsideSystemProgramFiles(string? installLocation, string? systemDrive = null)
    {
        if (string.IsNullOrWhiteSpace(installLocation))
        {
            return true;
        }

        var trimmed = installLocation.Trim().Trim('"');
        if (!Path.IsPathRooted(trimmed))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = Path.GetFullPath(trimmed).TrimEnd('\\', '/') + "\\";
        }
        catch
        {
            return false;
        }

        var drive = string.IsNullOrWhiteSpace(systemDrive)
            ? (Environment.GetEnvironmentVariable("SystemDrive") ?? "C:")
            : systemDrive.Trim();
        drive = drive.TrimEnd('\\', '/');

        var pf64 = $"{drive}\\Program Files\\";
        var pf86 = $"{drive}\\Program Files (x86)\\";

        return normalized.StartsWith(pf64, StringComparison.OrdinalIgnoreCase) ||
               normalized.StartsWith(pf86, StringComparison.OrdinalIgnoreCase);
    }

    public static WireSockEnvironmentDiagnosis ClassifyEnvironment(
        WireSockResolution locatorResult,
        IReadOnlyList<WireSockUninstallEntry> uninstallEntries,
        bool hasKernelDriver,
        string? systemDrive = null)
    {
        foreach (var entry in uninstallEntries)
        {
            if (!string.IsNullOrWhiteSpace(entry.InstallLocation) &&
                !IsLocationInsideSystemProgramFiles(entry.InstallLocation, systemDrive))
            {
                return new WireSockEnvironmentDiagnosis(
                    WireSockInstallState.ForeignLocationBlocked,
                    locatorResult,
                    uninstallEntries,
                    hasKernelDriver,
                    ForeignLocationPath: entry.InstallLocation);
            }
        }

        if (locatorResult.Found && locatorResult.Candidate is not null && !locatorResult.IsFallbackVersion)
        {
            return new WireSockEnvironmentDiagnosis(
                WireSockInstallState.Compatible,
                locatorResult,
                uninstallEntries,
                hasKernelDriver);
        }

        if (locatorResult.Found || uninstallEntries.Count > 0 || hasKernelDriver)
        {
            return new WireSockEnvironmentDiagnosis(
                WireSockInstallState.Stale,
                locatorResult,
                uninstallEntries,
                hasKernelDriver);
        }

        return new WireSockEnvironmentDiagnosis(
            WireSockInstallState.None,
            locatorResult,
            uninstallEntries,
            hasKernelDriver);
    }

    public WireSockEnvironmentDiagnosis DiagnoseInstalledEnvironment()
    {
        var locator = WireSockLocator.ResolveInstalled();
        var entries = ReadWireSockUninstallEntries();
        var driver = HasWireSockKernelDriver();
        return ClassifyEnvironment(locator, entries, driver);
    }

    public DateTimeOffset GetCurrentBootTimeUtc()
    {
        var uptimeMs = Math.Max(0L, _tickCount64());
        return _utcNow() - TimeSpan.FromMilliseconds(uptimeMs);
    }

    public bool IsRebootPendingInCurrentBoot(out WireSockRebootMarker? marker)
    {
        marker = null;
        if (!File.Exists(_paths.WireSockRebootMarkerPath))
        {
            return false;
        }

        try
        {
            var json = File.ReadAllText(_paths.WireSockRebootMarkerPath);
            var parsed = JsonSerializer.Deserialize<WireSockRebootMarker>(json, JsonOptions);
            if (parsed is null)
            {
                return false;
            }

            var currentBoot = GetCurrentBootTimeUtc();
            var drift = (currentBoot - parsed.LastBootUtc).Duration();
            if (drift <= TimeSpan.FromSeconds(60))
            {
                marker = parsed;
                return true;
            }

            // Different boot: clean up stale marker.
            TryDeleteFile(_paths.WireSockRebootMarkerPath);
            return false;
        }
        catch
        {
            return false;
        }
    }

    public void WriteRebootPendingMarker(int exitCode)
    {
        try
        {
            Directory.CreateDirectory(_paths.DataDirectory);
            var marker = new WireSockRebootMarker(GetCurrentBootTimeUtc(), _utcNow(), exitCode);
            var tmp = _paths.WireSockRebootMarkerPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(marker, JsonOptions));
            File.Move(tmp, _paths.WireSockRebootMarkerPath, overwrite: true);
        }
        catch (Exception ex)
        {
            _logger?.Warn("wiresock", $"Não foi possível gravar marcador de reinicialização: {ex.Message}");
        }
    }

    public async Task<WireSockInstallOutcome> InstallOrUpdateAsync(
        IProgress<WireSockInstallProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (IsRebootPendingInCurrentBoot(out _))
        {
            return new WireSockInstallOutcome(
                WireSockInstallOutcomeStatus.RebootRequired,
                "Uma instalação anterior do WireSock pediu para reiniciar o Windows. Reinicie o computador e tente novamente.");
        }

        progress?.Report(new WireSockInstallProgress("diagnose", 5, "Verificando instalação atual do WireSock..."));
        var diagnosis = await Task.Run(DiagnoseInstalledEnvironment, cancellationToken);

        if (diagnosis.State == WireSockInstallState.ForeignLocationBlocked)
        {
            return new WireSockInstallOutcome(
                WireSockInstallOutcomeStatus.ForeignLocationBlocked,
                $"Por segurança, o SharpLiveBypass bloqueou a instalação automática porque existe um WireSock registrado fora de C:\\Program Files ({diagnosis.ForeignLocationPath}). Desinstale-o manualmente pelo Painel de Controle antes de continuar.");
        }

        if (diagnosis.State == WireSockInstallState.Compatible)
        {
            return new WireSockInstallOutcome(
                WireSockInstallOutcomeStatus.AlreadyCompatible,
                $"WireSock SDK {diagnosis.LocatorResult.Candidate?.ExecutableVersion} já está instalado e pronto.");
        }

        var (downloadUrl, expectedSha256) = GetPinnedRelease(RuntimeInformation.OSArchitecture);
        Directory.CreateDirectory(_paths.RuntimeDirectory);
        var installerPath = Path.Combine(_paths.RuntimeDirectory, $"wiresock-sdk-{TargetVersion}-{Guid.NewGuid():N}.exe");

        try
        {
            progress?.Report(new WireSockInstallProgress("download", 15, $"Baixando instalador oficial do WireSock SDK {TargetVersion}..."));
            await DownloadAndVerifyAsync(downloadUrl, expectedSha256, installerPath, progress, cancellationToken);

            if (diagnosis.State == WireSockInstallState.Stale)
            {
                progress?.Report(new WireSockInstallProgress("uninstall", 50, "Removendo versão anterior do WireSock..."));
                var uninstallExit = await RunElevatedInstallerAsync(
                    installerPath,
                    "/uninstall /quiet /norestart",
                    TimeSpan.FromMinutes(3),
                    cancellationToken);

                if (IsUserCancelledExitCode(uninstallExit))
                {
                    return new WireSockInstallOutcome(WireSockInstallOutcomeStatus.Cancelled, "Instalação cancelada no aviso de permissão (UAC).", uninstallExit);
                }

                if (IsRebootRequiredExitCode(uninstallExit))
                {
                    WriteRebootPendingMarker(uninstallExit);
                    return new WireSockInstallOutcome(
                        WireSockInstallOutcomeStatus.RebootRequired,
                        "A remoção da versão anterior do WireSock exige reiniciar o Windows antes de instalar a versão 3.8.2.1.",
                        uninstallExit);
                }

                if (!IsProductAbsentUninstallExitCode(uninstallExit))
                {
                    _logger?.Warn("wiresock", $"Desinstalação prévia retornou código {uninstallExit}; seguindo para instalação.");
                }
            }

            progress?.Report(new WireSockInstallProgress("install", 65, $"Instalando WireSock SDK {TargetVersion} (confirme o UAC se solicitado)..."));
            var installExit = await RunElevatedInstallerAsync(
                installerPath,
                "/quiet /norestart",
                TimeSpan.FromMinutes(5),
                cancellationToken);

            if (IsUserCancelledExitCode(installExit))
            {
                return new WireSockInstallOutcome(WireSockInstallOutcomeStatus.Cancelled, "Instalação do WireSock cancelada pelo usuário.", installExit);
            }

            if (IsRebootRequiredExitCode(installExit))
            {
                WriteRebootPendingMarker(installExit);
                return new WireSockInstallOutcome(
                    WireSockInstallOutcomeStatus.RebootRequired,
                    "WireSock SDK instalado, mas o Windows precisa ser reiniciado para concluir o driver de rede.",
                    installExit);
            }

            if (installExit != 0)
            {
                return new WireSockInstallOutcome(
                    WireSockInstallOutcomeStatus.Failed,
                    $"O instalador oficial do WireSock falhou (código {installExit}).",
                    installExit);
            }

            progress?.Report(new WireSockInstallProgress("verify", 80, "Aguardando o Windows concluir o registro do WireSock..."));
            if (await WaitForCompatibleWireSockAsync(TimeSpan.FromSeconds(90), cancellationToken))
            {
                progress?.Report(new WireSockInstallProgress("done", 100, $"WireSock SDK {TargetVersion} instalado com sucesso."));
                return new WireSockInstallOutcome(
                    WireSockInstallOutcomeStatus.Installed,
                    $"WireSock SDK {TargetVersion} instalado e verificado com sucesso!");
            }

            // Fallback: attempt /repair once if MSI settled without binaries.
            progress?.Report(new WireSockInstallProgress("repair", 88, "Executando reparo oficial do WireSock..."));
            var repairExit = await RunElevatedInstallerAsync(
                installerPath,
                "/repair /quiet /norestart",
                TimeSpan.FromMinutes(5),
                cancellationToken);

            if (IsUserCancelledExitCode(repairExit))
            {
                return new WireSockInstallOutcome(WireSockInstallOutcomeStatus.Cancelled, "Reparo do WireSock cancelado pelo usuário.", repairExit);
            }

            if (IsRebootRequiredExitCode(repairExit))
            {
                WriteRebootPendingMarker(repairExit);
                return new WireSockInstallOutcome(
                    WireSockInstallOutcomeStatus.RebootRequired,
                    "Reparo do WireSock concluído, mas é necessário reiniciar o Windows.",
                    repairExit);
            }

            if (await WaitForCompatibleWireSockAsync(TimeSpan.FromSeconds(90), cancellationToken))
            {
                progress?.Report(new WireSockInstallProgress("done", 100, $"WireSock SDK {TargetVersion} pronto após reparo."));
                return new WireSockInstallOutcome(
                    WireSockInstallOutcomeStatus.Installed,
                    $"WireSock SDK {TargetVersion} instalado e reparado com sucesso!");
            }

            return new WireSockInstallOutcome(
                WireSockInstallOutcomeStatus.Failed,
                "O instalador terminou sem erro, mas o WireSock 3.8.2.1 ainda não apareceu em C:\\Program Files. Tente reiniciar o Windows.");
        }
        catch (OperationCanceledException)
        {
            return new WireSockInstallOutcome(WireSockInstallOutcomeStatus.Cancelled, "Instalação do WireSock cancelada.");
        }
        catch (Exception ex)
        {
            _logger?.Error("wiresock", $"Erro ao instalar WireSock SDK: {ex.Message}");
            return new WireSockInstallOutcome(
                WireSockInstallOutcomeStatus.Failed,
                $"Não foi possível instalar o WireSock SDK: {ex.Message}");
        }
        finally
        {
            TryDeleteFile(installerPath);
        }
    }

    private async Task DownloadAndVerifyAsync(
        Uri initialUri,
        string expectedSha256,
        string destinationPath,
        IProgress<WireSockInstallProgress>? progress,
        CancellationToken cancellationToken)
    {
        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(120)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("SharpLiveBypass/1.0");

        Exception? lastError = null;
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                var currentUri = initialUri;
                HttpResponseMessage? response = null;

                for (var redirect = 0; redirect <= MaxRedirects; redirect++)
                {
                    if (!IsAllowedDownloadUri(currentUri))
                    {
                        throw new InvalidOperationException($"Endereço de download bloqueado por segurança: {currentUri.Host}");
                    }

                    response = await client.GetAsync(currentUri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

                    if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is not null)
                    {
                        var nextUri = response.Headers.Location.IsAbsoluteUri
                            ? response.Headers.Location
                            : new Uri(currentUri, response.Headers.Location);
                        response.Dispose();
                        response = null;

                        if (redirect == MaxRedirects)
                        {
                            throw new InvalidOperationException("Muitos redirecionamentos ao baixar o instalador do WireSock.");
                        }

                        currentUri = nextUri;
                        continue;
                    }

                    break;
                }

                if (response is null)
                {
                    throw new InvalidOperationException("Resposta vazia ao baixar o instalador do WireSock.");
                }

                using (response)
                {
                    if (IsTransientHttpStatus(response.StatusCode) && attempt < 3)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(attempt), cancellationToken);
                        continue;
                    }

                    response.EnsureSuccessStatusCode();

                    var totalLength = response.Content.Headers.ContentLength;
                    if (totalLength is > MaxDownloadBytes)
                    {
                        throw new InvalidOperationException("O arquivo do instalador excede o limite de segurança de 512 MB.");
                    }

                    using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    await using var sourceStream = await response.Content.ReadAsStreamAsync(cancellationToken);
                    await using var destStream = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

                    var buffer = new byte[81920];
                    long totalRead = 0;
                    int read;

                    while ((read = await sourceStream.ReadAsync(buffer, cancellationToken)) > 0)
                    {
                        totalRead += read;
                        if (totalRead > MaxDownloadBytes)
                        {
                            throw new InvalidOperationException("O download excedeu o limite máximo permitido de 512 MB.");
                        }

                        sha256.AppendData(buffer, 0, read);
                        await destStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);

                        if (totalLength is > 0)
                        {
                            var pct = 15 + (double)totalRead / totalLength.Value * 30.0;
                            progress?.Report(new WireSockInstallProgress("download", Math.Min(45, pct), $"Baixando WireSock SDK... ({totalRead / (1024 * 1024.0):0.0} MB)"));
                        }
                    }

                    await destStream.FlushAsync(cancellationToken);

                    var actualHash = Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant();
                    if (!string.Equals(actualHash, expectedSha256, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException("A verificação de integridade (SHA-256) do instalador do WireSock falhou.");
                    }

                    _logger?.Info("wiresock", $"Instalador oficial WireSock SDK {TargetVersion} baixado e verificado (SHA-256 OK).");
                    return;
                }
            }
            catch (Exception ex) when (attempt < 3 && ex is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                lastError = ex;
                TryDeleteFile(destinationPath);
                await Task.Delay(TimeSpan.FromSeconds(attempt), cancellationToken);
            }
            catch
            {
                TryDeleteFile(destinationPath);
                throw;
            }
        }

        throw lastError ?? new InvalidOperationException("Falha ao baixar o instalador do WireSock após 3 tentativas.");
    }

    private static async Task<int> RunElevatedInstallerAsync(
        string installerPath,
        string arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        Process? process;
        try
        {
            process = Process.Start(new ProcessStartInfo
            {
                FileName = installerPath,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            });
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return 1223;
        }

        if (process is null)
        {
            return -1;
        }

        using (process)
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);

            try
            {
                await process.WaitForExitAsync(timeoutCts.Token);
                return process.ExitCode;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Ignore kill failure on elevated child process.
                }

                throw new System.TimeoutException($"O instalador do WireSock excedeu o tempo limite de {timeout.TotalMinutes:0} minutos.");
            }
        }
    }

    private static async Task<bool> WaitForCompatibleWireSockAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline && !cancellationToken.IsCancellationRequested)
        {
            var resolved = WireSockLocator.ResolveInstalled();
            if (resolved.Found && resolved.Candidate is not null && !resolved.IsFallbackVersion)
            {
                return true;
            }

            await Task.Delay(1500, cancellationToken);
        }

        return false;
    }

    private static IReadOnlyList<WireSockUninstallEntry> ReadWireSockUninstallEntries()
    {
        var entries = new List<WireSockUninstallEntry>();
        var hives = new (RegistryKey Hive, string SubKey)[]
        {
            (Registry.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.LocalMachine, @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (Registry.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Uninstall")
        };

        foreach (var (hive, subKeyPath) in hives)
        {
            try
            {
                using var root = hive.OpenSubKey(subKeyPath, writable: false);
                if (root is null) continue;

                foreach (var name in root.GetSubKeyNames())
                {
                    try
                    {
                        using var appKey = root.OpenSubKey(name, writable: false);
                        var displayName = appKey?.GetValue("DisplayName") as string;
                        if (string.IsNullOrWhiteSpace(displayName) || !WireSockDisplayNameRegex().IsMatch(displayName))
                        {
                            continue;
                        }

                        var displayVersion = appKey?.GetValue("DisplayVersion") as string;
                        var installLocation = appKey?.GetValue("InstallLocation") as string;
                        entries.Add(new WireSockUninstallEntry(displayName, displayVersion, installLocation));
                    }
                    catch
                    {
                        // Ignore unreadable subkeys.
                    }
                }
            }
            catch
            {
                // Ignore inaccessible registry hives.
            }
        }

        return entries;
    }

    private static bool HasWireSockKernelDriver()
    {
        try
        {
            var devices = ServiceController.GetDevices();
            try
            {
                return devices.Any(d =>
                    KernelDriverNames.Any(name => string.Equals(d.ServiceName, name, StringComparison.OrdinalIgnoreCase)));
            }
            finally
            {
                foreach (var d in devices)
                {
                    d.Dispose();
                }
            }
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore cleanup failures.
        }
    }

    [GeneratedRegex(@"wire\s?sock|wglaunch", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex WireSockDisplayNameRegex();
}
