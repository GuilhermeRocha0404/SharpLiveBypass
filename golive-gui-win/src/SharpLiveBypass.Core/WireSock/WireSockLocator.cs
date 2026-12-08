using System.Diagnostics;

namespace SharpLiveBypass.Core.WireSock;

public readonly record struct WireSockVersion(int Major, int Minor, int Patch, int Build) : IComparable<WireSockVersion>
{
    public static readonly WireSockVersion MinimumRecommended = new(3, 8, 2, 1);
    public static readonly WireSockVersion MinimumFallback = new(3, 4, 8, 1);

    public int CompareTo(WireSockVersion other)
    {
        var c = Major.CompareTo(other.Major);
        if (c != 0) return c;
        c = Minor.CompareTo(other.Minor);
        if (c != 0) return c;
        c = Patch.CompareTo(other.Patch);
        if (c != 0) return c;
        return Build.CompareTo(other.Build);
    }

    public static bool operator >=(WireSockVersion left, WireSockVersion right) => left.CompareTo(right) >= 0;
    public static bool operator <=(WireSockVersion left, WireSockVersion right) => left.CompareTo(right) <= 0;

    public static bool TryParse(string? raw, out WireSockVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        var parts = raw.Trim().Split('.');
        if (parts.Length != 4) return false;

        if (int.TryParse(parts[0], out var major) &&
            int.TryParse(parts[1], out var minor) &&
            int.TryParse(parts[2], out var patch) &&
            int.TryParse(parts[3], out var build))
        {
            version = new WireSockVersion(major, minor, patch, build);
            return true;
        }

        return false;
    }

    public override string ToString() => $"{Major}.{Minor}.{Patch}.{Build}";
}

public sealed record WireSockCandidate(
    string ExecutablePath,
    string BoosterPath,
    WireSockVersion ExecutableVersion,
    WireSockVersion BoosterVersion);

public sealed record WireSockResolution(
    bool Found,
    WireSockCandidate? Candidate = null,
    bool IsFallbackVersion = false,
    string? Error = null);

/// <summary>
/// Locates an official WireSock Secure Connect SDK pair (wiresock-client.exe + wgbooster.dll)
/// using native FileVersionInfo without spawning PowerShell.
/// </summary>
public static class WireSockLocator
{
    public static IReadOnlyList<string> GetOfficialSearchRoots()
    {
        var programFiles = new[]
        {
            Environment.GetEnvironmentVariable("ProgramW6432"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            @"C:\Program Files"
        };

        var roots = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var dir in programFiles)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            var wsRoot = Path.Combine(dir, "WireSock Secure Connect");
            if (seen.Add(wsRoot))
            {
                roots.Add(wsRoot);
            }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var wingetPackages = Path.Combine(localAppData, "Microsoft", "WinGet", "Packages");
            if (seen.Add(wingetPackages))
            {
                roots.Add(wingetPackages);
            }
        }

        return roots;
    }

    public static IReadOnlyList<WireSockCandidate> EnumerateCandidates(IEnumerable<string>? roots = null)
    {
        var pairs = new List<(string Exe, string Booster)>();
        var seenExes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddPair(string dir)
        {
            var exe = Path.Combine(dir, "wiresock-client.exe");
            var booster = Path.Combine(dir, "wgbooster.dll");
            if (File.Exists(exe) && File.Exists(booster))
            {
                var fullExe = Path.GetFullPath(exe);
                if (seenExes.Add(fullExe))
                {
                    pairs.Add((fullExe, Path.GetFullPath(booster)));
                }
            }
        }

        foreach (var root in roots ?? GetOfficialSearchRoots())
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;

            TryAddPair(root);
            TryAddPair(Path.Combine(root, "sdk"));

            if (root.EndsWith("Packages", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    foreach (var pkgDir in Directory.EnumerateDirectories(root))
                    {
                        var name = Path.GetFileName(pkgDir);
                        if (!name.Contains("wiresock", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        foreach (var sub in new[] { pkgDir, Path.Combine(pkgDir, "x64"), Path.Combine(pkgDir, "x86"), Path.Combine(pkgDir, "arm64") })
                        {
                            TryAddPair(sub);
                            TryAddPair(Path.Combine(sub, "sdk"));
                        }
                    }
                }
                catch
                {
                    // Ignore unreadable package directories.
                }
            }
        }

        var candidates = new List<WireSockCandidate>();
        foreach (var (exe, booster) in pairs)
        {
            try
            {
                var exeInfo = FileVersionInfo.GetVersionInfo(exe);
                var boosterInfo = FileVersionInfo.GetVersionInfo(booster);

                if (WireSockVersion.TryParse(exeInfo.FileVersion, out var exeVer) &&
                    WireSockVersion.TryParse(boosterInfo.FileVersion, out var boosterVer))
                {
                    candidates.Add(new WireSockCandidate(exe, booster, exeVer, boosterVer));
                }
            }
            catch
            {
                // Skip unreadable binary metadata.
            }
        }

        return candidates;
    }

    public static WireSockCandidate? PickBest(IEnumerable<WireSockCandidate> candidates, WireSockVersion minimum)
    {
        return candidates
            .Where(c => c.ExecutableVersion >= minimum &&
                        c.BoosterVersion >= minimum &&
                        c.ExecutableVersion == c.BoosterVersion)
            .OrderByDescending(c => c.ExecutableVersion)
            .FirstOrDefault();
    }

    public static WireSockResolution ResolveInstalled(IEnumerable<WireSockCandidate>? candidates = null)
    {
        var all = (candidates ?? EnumerateCandidates()).ToList();

        var recommended = PickBest(all, WireSockVersion.MinimumRecommended);
        if (recommended is not null)
        {
            return new WireSockResolution(true, recommended, IsFallbackVersion: false);
        }

        var fallback = PickBest(all, WireSockVersion.MinimumFallback);
        if (fallback is not null)
        {
            return new WireSockResolution(true, fallback, IsFallbackVersion: true);
        }

        return new WireSockResolution(
            Found: false,
            Error: $"Nenhuma instalação compatível do WireSock Secure Connect SDK foi encontrada (mínimo recomendado {WireSockVersion.MinimumRecommended}).");
    }
}
