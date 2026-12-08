using System.Text;
using System.Text.Json;

namespace SharpLiveBypass.Core.Proton;

public sealed record ProtonRoutePoolManifest(
    int Version,
    string Username,
    string Country,
    bool FreeOnly,
    bool AutoPing,
    DateTimeOffset CreatedAt,
    ProtonRouteMetadata? Active,
    IReadOnlyList<ProtonRouteMetadata> Reserves,
    IReadOnlyList<string> Quarantined,
    bool RenewalUsed,
    bool Disabled = false);

/// <summary>
/// Manages %LocalAppData%\SharpLiveBypass\proton-route-pool (manifest + reserve .conf files)
/// with strict path-traversal guards, expiry checks, and quarantine tracking.
/// </summary>
public sealed class ProtonRoutePoolStore
{
    public const int PoolVersion = 1;
    public const int ReserveCount = 2;
    public const int MaxQuarantined = 32;
    public const int ExpiryMarginSeconds = 120;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly AppPaths _paths;

    public ProtonRoutePoolStore(AppPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public static string NormalizeUsername(string? value) =>
        (value ?? string.Empty).Trim().ToLowerInvariant();

    public static string? SafeRoutePoolPath(string poolDir, string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate) ||
            candidate.IndexOfAny(['\r', '\n', '\0']) >= 0)
        {
            return null;
        }

        try
        {
            var baseFull = Path.GetFullPath(poolDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            var resolved = Path.GetFullPath(candidate);
            if (!resolved.StartsWith(baseFull, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            return resolved;
        }
        catch
        {
            return null;
        }
    }

    public static bool IsCandidateUsable(ProtonRouteMetadata? candidate, DateTimeOffset now)
    {
        if (candidate is null || string.IsNullOrWhiteSpace(candidate.Server) || !candidate.Success)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(candidate.ConfFile) ||
            string.IsNullOrWhiteSpace(candidate.Endpoint) ||
            candidate.PingMs <= 0)
        {
            return false;
        }

        if (candidate.ExpiresAt is long expRaw)
        {
            var expiryMs = expRaw < 1_000_000_000_000L ? expRaw * 1000L : expRaw;
            var expiry = DateTimeOffset.FromUnixTimeMilliseconds(expiryMs);
            if (expiry <= now.AddSeconds(ExpiryMarginSeconds))
            {
                return false;
            }
        }

        return true;
    }

    public static bool MatchesFilter(
        ProtonRoutePoolManifest? manifest,
        string username,
        string country,
        bool freeOnly,
        bool autoPing)
    {
        return manifest is not null &&
               manifest.Version == PoolVersion &&
               NormalizeUsername(manifest.Username) == NormalizeUsername(username) &&
               string.Equals(manifest.Country, (country ?? string.Empty).Trim().ToUpperInvariant(), StringComparison.OrdinalIgnoreCase) &&
               manifest.FreeOnly &&
               freeOnly &&
               manifest.AutoPing == autoPing &&
               !manifest.Disabled;
    }

    public ProtonRoutePoolManifest? Load()
    {
        if (!File.Exists(_paths.ProtonRoutePoolManifestPath)) return null;

        try
        {
            var json = File.ReadAllText(_paths.ProtonRoutePoolManifestPath, Encoding.UTF8);
            var parsed = JsonSerializer.Deserialize<ProtonRoutePoolManifest>(json, JsonOptions);
            if (parsed is null || parsed.Version != PoolVersion || !parsed.FreeOnly)
            {
                return null;
            }

            return parsed with
            {
                Quarantined = (parsed.Quarantined ?? Array.Empty<string>())
                    .Where(s => !string.IsNullOrWhiteSpace(s))
                    .TakeLast(MaxQuarantined)
                    .ToList(),
                Reserves = parsed.Reserves ?? Array.Empty<ProtonRouteMetadata>()
            };
        }
        catch
        {
            return null;
        }
    }

    public void Save(ProtonRoutePoolManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        Directory.CreateDirectory(_paths.ProtonRoutePoolDirectory);
        var normalized = manifest with
        {
            Version = PoolVersion,
            Username = NormalizeUsername(manifest.Username),
            Country = (manifest.Country ?? string.Empty).Trim().ToUpperInvariant(),
            Quarantined = manifest.Quarantined.TakeLast(MaxQuarantined).ToList()
        };

        var tempPath = $"{_paths.ProtonRoutePoolManifestPath}.{Guid.NewGuid():N}.tmp";
        var json = JsonSerializer.Serialize(normalized, JsonOptions);
        try
        {
            File.WriteAllText(tempPath, json, new UTF8Encoding(false));
            File.Move(tempPath, _paths.ProtonRoutePoolManifestPath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
            }
            catch
            {
                // Ignore.
            }
        }
    }

    public IReadOnlyList<ProtonRouteMetadata> PromoteStagedReserves(
        string stagingDirectory,
        IReadOnlyList<ProtonRouteMetadata> stagedRoutes)
    {
        Directory.CreateDirectory(_paths.ProtonRoutePoolDirectory);
        var promoted = new List<ProtonRouteMetadata>();

        try
        {
            for (var i = 0; i < stagedRoutes.Count; i++)
            {
                var route = stagedRoutes[i];
                var safeSource = SafeRoutePoolPath(stagingDirectory, route.ConfFile);
                if (safeSource is null || !File.Exists(safeSource)) continue;

                var destFile = Path.Combine(_paths.ProtonRoutePoolDirectory, $"route-{i:D2}.conf");
                var tmpDest = $"{destFile}.{Guid.NewGuid():N}.tmp";
                File.Copy(safeSource, tmpDest, overwrite: true);
                File.Move(tmpDest, destFile, overwrite: true);
                promoted.Add(route with { ConfFile = destFile });
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(stagingDirectory)) Directory.Delete(stagingDirectory, recursive: true);
            }
            catch
            {
                // Ignore cleanup failure.
            }
        }

        return promoted;
    }

    public void Clear()
    {
        try
        {
            if (Directory.Exists(_paths.ProtonRoutePoolDirectory))
            {
                Directory.Delete(_paths.ProtonRoutePoolDirectory, recursive: true);
            }
        }
        catch
        {
            // Ignore.
        }
    }
}
