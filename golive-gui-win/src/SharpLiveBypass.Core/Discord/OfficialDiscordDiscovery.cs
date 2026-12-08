using System.Diagnostics;
using Microsoft.Win32;

namespace SharpLiveBypass.Core.Discord;

public enum OfficialDiscordChannel
{
    Stable,
    Ptb,
    Canary
}

public sealed record DiscordInstallation(
    OfficialDiscordChannel Channel,
    string FlavourName,
    string ExecutablePath,
    string AppDirectory,
    string? SquirrelUpdaterPath,
    string DetectedBy);

/// <summary>
/// Discovers official Discord installations on Windows (Stable, PTB, Canary)
/// using native filesystem, Process, and Registry APIs — without PowerShell.
/// </summary>
public sealed class OfficialDiscordDiscovery
{
    private static readonly (OfficialDiscordChannel Channel, string Name)[] OfficialFlavours =
    [
        (OfficialDiscordChannel.Stable, "Discord"),
        (OfficialDiscordChannel.Ptb, "DiscordPTB"),
        (OfficialDiscordChannel.Canary, "DiscordCanary")
    ];

    public IReadOnlyList<DiscordInstallation> Discover(IEnumerable<string>? customRoots = null)
    {
        var found = new Dictionary<string, DiscordInstallation>(StringComparer.OrdinalIgnoreCase);

        foreach (var root in customRoots ?? GetDefaultSearchRoots())
        {
            ScanRoot(root, "filesystem", found);
        }

        if (customRoots is null)
        {
            ScanRunningProcesses(found);
            ScanUninstallRegistry(found);
        }

        return found.Values
            .OrderBy(i => i.Channel)
            .ThenBy(i => i.ExecutablePath, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<string> BuildAllowedAppEntries(IEnumerable<DiscordInstallation> installations)
    {
        var entries = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var trimmed = value.Trim();
            if (seen.Add(trimmed))
            {
                entries.Add(trimmed);
            }
        }

        foreach (var install in installations)
        {
            if (string.IsNullOrWhiteSpace(install.ExecutablePath)) continue;
            var fullExe = Path.GetFullPath(install.ExecutablePath);
            Add(fullExe);
            Add(Path.GetDirectoryName(fullExe));
            Add(Path.GetFileName(fullExe));

            // Only include Squirrel Update.exe as a full rooted path (never bare "Update.exe").
            if (!string.IsNullOrWhiteSpace(install.SquirrelUpdaterPath) &&
                Path.IsPathRooted(install.SquirrelUpdaterPath))
            {
                Add(Path.GetFullPath(install.SquirrelUpdaterPath));
            }
        }

        return entries;
    }

    public static IReadOnlyList<string> GetDefaultSearchRoots()
    {
        var candidates = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetEnvironmentVariable("ProgramW6432"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };

        var roots = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate)) continue;
            var normalized = Path.GetFullPath(candidate).TrimEnd('\\', '/');
            if (seen.Add(normalized))
            {
                roots.Add(normalized);
                roots.Add(Path.Combine(normalized, "Programs"));
            }
        }

        return roots;
    }

    private static void ScanRoot(string root, string source, Dictionary<string, DiscordInstallation> found)
    {
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            return;
        }

        foreach (var (channel, flavour) in OfficialFlavours)
        {
            var flavourDir = Path.Combine(root, flavour);
            if (!Directory.Exists(flavourDir))
            {
                continue;
            }

            var install = TryResolveFromFlavourDirectory(flavourDir, channel, flavour, source);
            if (install is not null)
            {
                found.TryAdd(install.ExecutablePath, install);
            }
        }
    }

    private static DiscordInstallation? TryResolveFromFlavourDirectory(
        string flavourDir,
        OfficialDiscordChannel channel,
        string flavour,
        string source)
    {
        var exeName = $"{flavour}.exe";
        var updaterCandidate = Path.Combine(flavourDir, "Update.exe");
        var updaterPath = File.Exists(updaterCandidate) ? updaterCandidate : null;

        // 1. Standard Squirrel layout: <Flavour>\app-X.Y.Z\<Flavour>.exe
        try
        {
            var appDirs = Directory.EnumerateDirectories(flavourDir, "app-*")
                .Select(dir => new
                {
                    Dir = dir,
                    Version = ParseSquirrelVersion(Path.GetFileName(dir)),
                    Exe = Path.Combine(dir, exeName)
                })
                .Where(item => File.Exists(item.Exe))
                .OrderByDescending(item => item.Version)
                .ThenByDescending(item => item.Dir, StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (appDirs.Count > 0)
            {
                var best = appDirs[0];
                return new DiscordInstallation(
                    Channel: channel,
                    FlavourName: flavour,
                    ExecutablePath: Path.GetFullPath(best.Exe),
                    AppDirectory: Path.GetFullPath(best.Dir),
                    SquirrelUpdaterPath: updaterPath,
                    DetectedBy: source);
            }
        }
        catch
        {
            // Ignore unreadable directories.
        }

        // 2. Flat layout: <Flavour>\<Flavour>.exe
        var flatExe = Path.Combine(flavourDir, exeName);
        if (File.Exists(flatExe))
        {
            return new DiscordInstallation(
                Channel: channel,
                FlavourName: flavour,
                ExecutablePath: Path.GetFullPath(flatExe),
                AppDirectory: Path.GetFullPath(flavourDir),
                SquirrelUpdaterPath: updaterPath,
                DetectedBy: source);
        }

        return null;
    }

    private static void ScanRunningProcesses(Dictionary<string, DiscordInstallation> found)
    {
        foreach (var (channel, flavour) in OfficialFlavours)
        {
            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(flavour);
            }
            catch
            {
                continue;
            }

            foreach (var process in processes)
            {
                try
                {
                    var exePath = process.MainModule?.FileName;
                    if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
                    {
                        continue;
                    }

                    var fullExe = Path.GetFullPath(exePath);
                    var appDir = Path.GetDirectoryName(fullExe) ?? string.Empty;
                    var parentDir = Directory.GetParent(appDir)?.FullName;
                    var updater = parentDir is not null && File.Exists(Path.Combine(parentDir, "Update.exe"))
                        ? Path.Combine(parentDir, "Update.exe")
                        : null;

                    found.TryAdd(fullExe, new DiscordInstallation(
                        Channel: channel,
                        FlavourName: flavour,
                        ExecutablePath: fullExe,
                        AppDirectory: appDir,
                        SquirrelUpdaterPath: updater,
                        DetectedBy: "process"));
                }
                catch
                {
                    // Process exited or access denied.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    private static void ScanUninstallRegistry(Dictionary<string, DiscordInstallation> found)
    {
        const string uninstallPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";

        foreach (var (channel, flavour) in OfficialFlavours)
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey($@"{uninstallPath}\{flavour}");
                if (key is null) continue;

                var installLocation = key.GetValue("InstallLocation") as string;
                if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
                {
                    var install = TryResolveFromFlavourDirectory(installLocation, channel, flavour, "registry");
                    if (install is not null)
                    {
                        found.TryAdd(install.ExecutablePath, install);
                    }
                }
            }
            catch
            {
                // Ignore inaccessible registry keys.
            }
        }
    }

    internal static Version ParseSquirrelVersion(string folderName)
    {
        if (folderName.StartsWith("app-", StringComparison.OrdinalIgnoreCase))
        {
            var raw = folderName[4..];
            if (Version.TryParse(raw, out var parsed))
            {
                return parsed;
            }
        }

        return new Version(0, 0, 0, 0);
    }
}
