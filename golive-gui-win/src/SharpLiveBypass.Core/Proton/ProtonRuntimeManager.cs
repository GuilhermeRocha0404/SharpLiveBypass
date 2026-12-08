using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.Proton;

public sealed record ProtonRuntimeAssetEntry(string Asset, string Sha256);

public sealed record ProtonRuntimeManifest(
    string Version,
    ProtonRuntimeAssetEntry Win32X64);

/// <summary>
/// Resolves, SHA-256 validates, and (in release builds) repairs the proton-confgen.exe helper.
/// Strictly restricts remote repair downloads to SharpLiveBypass's own GitHub Releases.
/// </summary>
public sealed partial class ProtonRuntimeManager
{
    public const long MaxDownloadBytes = 100L * 1024 * 1024;
    public const int MaxManifestBytes = 1024 * 1024;
    public const int MaxRedirects = 3;

    private static readonly string RuntimeRepo = $"{AppPaths.GitHubOwner}/{AppPaths.GitHubRepo}";
    private static readonly HttpClient SharedHttpClient = CreateNoRedirectHttpClient();

    private readonly AppPaths _paths;
    private readonly AppLogger? _logger;
    private readonly string _appVersion;
    private readonly string _appBaseDirectory;
    private readonly SemaphoreSlim _ensureLock = new(1, 1);

    [GeneratedRegex(@"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$", RegexOptions.Compiled)]
    private static partial Regex VersionRegex();

    [GeneratedRegex(@"^[a-fA-F0-9]{64}$", RegexOptions.Compiled)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.Compiled)]
    private static partial Regex SafeAssetNameRegex();

    public ProtonRuntimeManager(
        AppPaths paths,
        AppLogger? logger = null,
        string? appVersion = null,
        string? appBaseDirectory = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger;
        _appVersion = NormalizeVersion(appVersion ?? ReadAssemblyVersion());
        _appBaseDirectory = string.IsNullOrWhiteSpace(appBaseDirectory) ? AppContext.BaseDirectory : appBaseDirectory;
    }

    public static bool IsAllowedDownloadHost(string? hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname)) return false;
        var host = hostname.Trim().ToLowerInvariant();
        return host == "github.com" ||
               host == "objects.githubusercontent.com" ||
               host == "release-assets.githubusercontent.com" ||
               host.EndsWith(".githubusercontent.com", StringComparison.Ordinal);
    }

    public static bool TryParseManifest(string json, out ProtonRuntimeManifest? manifest)
    {
        manifest = null;
        if (string.IsNullOrWhiteSpace(json) || json.Length > MaxManifestBytes)
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;

            if (!root.TryGetProperty("version", out var versionProp) || versionProp.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            var version = versionProp.GetString()?.Trim() ?? string.Empty;
            if (!VersionRegex().IsMatch(version)) return false;

            if (!root.TryGetProperty("assets", out var assetsProp) || assetsProp.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!assetsProp.TryGetProperty("win32-x64", out var winProp) || winProp.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            var asset = winProp.TryGetProperty("asset", out var assetProp) && assetProp.ValueKind == JsonValueKind.String
                ? assetProp.GetString()?.Trim() ?? string.Empty
                : string.Empty;
            var sha256 = winProp.TryGetProperty("sha256", out var shaProp) && shaProp.ValueKind == JsonValueKind.String
                ? shaProp.GetString()?.Trim().ToLowerInvariant() ?? string.Empty
                : string.Empty;

            if (!IsSafeAssetName(asset) || !Sha256Regex().IsMatch(sha256))
            {
                return false;
            }

            manifest = new ProtonRuntimeManifest(version, new ProtonRuntimeAssetEntry(asset, sha256));
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool IsSafeAssetName(string? assetName)
    {
        if (string.IsNullOrWhiteSpace(assetName)) return false;
        return SafeAssetNameRegex().IsMatch(assetName) && !assetName.Contains("..", StringComparison.Ordinal);
    }

    public static string BuildReleaseAssetUrl(string version, string assetName)
    {
        if (!VersionRegex().IsMatch(version))
        {
            throw new ArgumentException("Versão do runtime Proton inválida.", nameof(version));
        }

        if (!IsSafeAssetName(assetName))
        {
            throw new ArgumentException("Nome do asset Proton inválido.", nameof(assetName));
        }

        return $"https://github.com/{RuntimeRepo}/releases/download/v{version}/{assetName}";
    }

    public static async Task<string> ComputeSha256Async(string filePath, CancellationToken cancellationToken = default)
    {
        await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    public IReadOnlyList<string> GetCandidateExecutablePaths()
    {
        var candidates = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            var full = Path.GetFullPath(path);
            if (seen.Add(full)) candidates.Add(full);
        }

        // 1. Installed / published bundle paths
        Add(Path.Combine(_appBaseDirectory, "extra", "proton-confgen", "proton-confgen.exe"));
        Add(Path.Combine(_appBaseDirectory, "extra", "proton-confgen.exe"));
        Add(Path.Combine(_appBaseDirectory, "proton-confgen.exe"));

        // 2. Local development paths walking upward from bin/Debug/...
        var current = new DirectoryInfo(_appBaseDirectory);
        for (var depth = 0; depth < 8 && current is not null; depth++, current = current.Parent)
        {
            Add(Path.Combine(current.FullName, ".tools", "proton-confgen.exe"));
            Add(Path.Combine(current.FullName, "golive-gui-win", ".tools", "proton-confgen.exe"));
            Add(Path.Combine(current.FullName, "tools", "proton-confgen", "build", "proton-confgen.exe"));
        }

        // 3. Isolated runtime cache
        Add(Path.Combine(_paths.RuntimeDirectory, _appVersion, "proton-confgen.exe"));
        Add(Path.Combine(_paths.RuntimeDirectory, _appVersion, $"proton-confgen-{_appVersion}-win-x64.exe"));

        return candidates;
    }

    public IReadOnlyList<string> GetCandidateManifestPaths()
    {
        var candidates = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            var full = Path.GetFullPath(path);
            if (seen.Add(full)) candidates.Add(full);
        }

        Add(Path.Combine(_appBaseDirectory, "extra", "proton-confgen", "proton-confgen-manifest.json"));
        Add(Path.Combine(_appBaseDirectory, "extra", "proton-confgen-manifest.json"));
        Add(Path.Combine(_appBaseDirectory, "proton-confgen-manifest.json"));

        var current = new DirectoryInfo(_appBaseDirectory);
        for (var depth = 0; depth < 8 && current is not null; depth++, current = current.Parent)
        {
            Add(Path.Combine(current.FullName, ".tools", "proton-confgen-manifest.json"));
            Add(Path.Combine(current.FullName, "golive-gui-win", ".tools", "proton-confgen-manifest.json"));
            Add(Path.Combine(current.FullName, "tools", "proton-confgen", "build", "proton-confgen-manifest.json"));
        }

        return candidates;
    }

    public ProtonRuntimeManifest? TryReadLocalManifest()
    {
        foreach (var path in GetCandidateManifestPaths())
        {
            if (!File.Exists(path)) continue;
            try
            {
                var raw = File.ReadAllText(path);
                if (TryParseManifest(raw, out var manifest) && manifest is not null)
                {
                    return manifest;
                }
            }
            catch
            {
                // Try next manifest path.
            }
        }

        return null;
    }

    public async Task<string> EnsureHelperExecutableAsync(CancellationToken cancellationToken = default)
    {
        await _ensureLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var localManifest = TryReadLocalManifest();
            var expectedSha = localManifest is not null &&
                              string.Equals(localManifest.Version, _appVersion, StringComparison.OrdinalIgnoreCase)
                ? localManifest.Win32X64.Sha256
                : null;

            foreach (var candidate in GetCandidateExecutablePaths())
            {
                if (!File.Exists(candidate)) continue;
                var info = new FileInfo(candidate);
                if (info.Length <= 0) continue;

                if (expectedSha is not null)
                {
                    var actualSha = await ComputeSha256Async(candidate, cancellationToken).ConfigureAwait(false);
                    if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
                    {
                        _logger?.Warn("proton", $"SHA-256 divergente em {Path.GetFileName(candidate)}; ignorando cópia corrompida.");
                        continue;
                    }
                }

                return candidate;
            }

            // Repair path from SharpLiveBypass's own GitHub Release (requires valid manifest + SHA-256).
            var manifest = localManifest ?? await TryFetchReleaseManifestAsync(_appVersion, cancellationToken).ConfigureAwait(false);
            if (manifest is null)
            {
                throw new FileNotFoundException(
                    "O executável proton-confgen.exe não foi encontrado. Em desenvolvimento local, execute scripts/fetch-proton-confgen.ps1.");
            }

            if (!string.Equals(manifest.Version, _appVersion, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("O manifesto do runtime Proton pertence a outra versão do SharpLiveBypass.");
            }

            var targetDir = Path.Combine(_paths.RuntimeDirectory, _appVersion);
            Directory.CreateDirectory(targetDir);
            var targetPath = Path.Combine(targetDir, manifest.Win32X64.Asset);

            if (File.Exists(targetPath))
            {
                var existingHash = await ComputeSha256Async(targetPath, cancellationToken).ConfigureAwait(false);
                if (string.Equals(existingHash, manifest.Win32X64.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    return targetPath;
                }
            }

            var downloadUrl = BuildReleaseAssetUrl(_appVersion, manifest.Win32X64.Asset);
            var tempPath = Path.Combine(targetDir, $".{manifest.Win32X64.Asset}.{Guid.NewGuid():N}.download");
            try
            {
                _logger?.Info("proton", $"Baixando reparo do runtime Proton ({manifest.Win32X64.Asset})...");
                await DownloadVerifiedAsync(downloadUrl, tempPath, manifest.Win32X64.Sha256, cancellationToken).ConfigureAwait(false);
                File.Move(tempPath, targetPath, overwrite: true);
                return targetPath;
            }
            finally
            {
                try
                {
                    if (File.Exists(tempPath)) File.Delete(tempPath);
                }
                catch
                {
                    // Ignore cleanup error.
                }
            }
        }
        finally
        {
            _ensureLock.Release();
        }
    }

    private static async Task<ProtonRuntimeManifest?> TryFetchReleaseManifestAsync(string version, CancellationToken cancellationToken)
    {
        try
        {
            var url = BuildReleaseAssetUrl(version, "proton-confgen-manifest.json");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(15));

            using var response = await SendWithValidatedRedirectsAsync(url, "application/json", cts.Token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK) return null;

            var body = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            return TryParseManifest(body, out var manifest) ? manifest : null;
        }
        catch
        {
            return null;
        }
    }

    private static async Task DownloadVerifiedAsync(
        string url,
        string targetPath,
        string expectedSha256,
        CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(120));

        using var response = await SendWithValidatedRedirectsAsync(url, "application/octet-stream", cts.Token).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new InvalidOperationException($"Download do runtime Proton retornou HTTP {(int)response.StatusCode}.");
        }

        await using var input = await response.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
        await using var output = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        var buffer = new byte[81920];
        long total = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, cts.Token).ConfigureAwait(false)) > 0)
        {
            total += read;
            if (total > MaxDownloadBytes)
            {
                throw new InvalidOperationException("O runtime Proton excede o limite de tamanho permitido.");
            }

            hasher.AppendData(buffer, 0, read);
            await output.WriteAsync(buffer.AsMemory(0, read), cts.Token).ConfigureAwait(false);
        }

        var actualSha = Convert.ToHexStringLower(hasher.GetHashAndReset());
        if (!string.Equals(actualSha, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("SHA-256 do runtime Proton não corresponde ao manifesto.");
        }
    }

    private static async Task<HttpResponseMessage> SendWithValidatedRedirectsAsync(
        string startUrl,
        string acceptHeader,
        CancellationToken cancellationToken)
    {
        var currentUrl = startUrl;
        for (var redirectCount = 0; redirectCount <= MaxRedirects; redirectCount++)
        {
            if (!Uri.TryCreate(currentUrl, UriKind.Absolute, out var uri) ||
                !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
                !IsAllowedDownloadHost(uri.Host))
            {
                throw new InvalidOperationException("O download do runtime Proton foi redirecionado para um host não autorizado.");
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.TryAddWithoutValidation("User-Agent", "SharpLiveBypass-ProtonRuntime");
            request.Headers.TryAddWithoutValidation("Accept", acceptHeader);

            var response = await SharedHttpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var status = (int)response.StatusCode;
            if (status is >= 300 and < 400 && response.Headers.Location is { } location)
            {
                var nextUri = location.IsAbsoluteUri ? location : new Uri(uri, location);
                response.Dispose();
                currentUrl = nextUri.ToString();
                continue;
            }

            return response;
        }

        throw new InvalidOperationException("Muitos redirecionamentos ao baixar o runtime Proton.");
    }

    private static HttpClient CreateNoRedirectHttpClient() =>
        new(new HttpClientHandler { AllowAutoRedirect = false });

    private static string ReadAssemblyVersion()
    {
        var infoVersion = Assembly.GetEntryAssembly()
            ?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVersion))
        {
            var plusIdx = infoVersion.IndexOf('+');
            return plusIdx > 0 ? infoVersion[..plusIdx] : infoVersion;
        }

        return "0.1.0-alpha.1";
    }

    private static string NormalizeVersion(string raw)
    {
        var trimmed = raw.Trim().TrimStart('v', 'V');
        return VersionRegex().IsMatch(trimmed) ? trimmed : "0.1.0-alpha.1";
    }
}
