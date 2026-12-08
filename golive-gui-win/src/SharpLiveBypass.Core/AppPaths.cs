namespace SharpLiveBypass.Core;

/// <summary>
/// Centralizes isolated local paths and identifiers for SharpLiveBypass so it never
/// conflicts with an existing Electron GoLiveBypass installation on the same PC.
/// </summary>
public sealed class AppPaths
{
    public const string AppName = "SharpLiveBypass";
    public const string GitHubOwner = "GuilhermeRocha0404";
    public const string GitHubRepo = "SharpLiveBypass";
    public const string StartupRegistryValueName = "SharpLiveBypass";

    public string DataDirectory { get; }
    public string LogsDirectory { get; }
    public string RuntimeDirectory { get; }
    public string WireGuardConfigPath { get; }
    public string WireSockProfilePath { get; }
    public string WireSockReloadFlagPath { get; }
    public string WireSockRebootMarkerPath { get; }
    public string SettingsPath { get; }
    public string WebView2UserDataDirectory { get; }
    public string ProtonSessionPath { get; }
    public string ProtonRoutePoolDirectory { get; }
    public string ProtonRoutePoolManifestPath { get; }

    /// <summary>
    /// Optional read-only path to an existing Electron GoLiveBypass wireguard.conf
    /// that the user can explicitly import (copied into SharpLiveBypass's own folder).
    /// </summary>
    public string LegacyGoLiveBypassConfigPath { get; }

    public AppPaths(string dataRoot, string? legacyLocalAppDataRoot = null)
    {
        if (string.IsNullOrWhiteSpace(dataRoot))
        {
            throw new ArgumentException("Data root cannot be empty.", nameof(dataRoot));
        }

        var normalizedDataRoot = Path.GetFullPath(dataRoot);
        var normalizedLegacyRoot = string.IsNullOrWhiteSpace(legacyLocalAppDataRoot)
            ? normalizedDataRoot
            : Path.GetFullPath(legacyLocalAppDataRoot);

        DataDirectory = Path.Combine(normalizedDataRoot, AppName);
        LogsDirectory = Path.Combine(DataDirectory, "logs");
        RuntimeDirectory = Path.Combine(DataDirectory, "runtime");
        WireGuardConfigPath = Path.Combine(DataDirectory, "wireguard.conf");
        WireSockProfilePath = Path.Combine(DataDirectory, "wiresock-discord.conf");
        WireSockReloadFlagPath = Path.Combine(DataDirectory, "wiresock-reload.flag");
        WireSockRebootMarkerPath = Path.Combine(DataDirectory, "wiresock-reboot-pending.json");
        SettingsPath = Path.Combine(DataDirectory, "settings.json");
        WebView2UserDataDirectory = Path.Combine(DataDirectory, "webview2");
        ProtonSessionPath = Path.Combine(DataDirectory, "proton-session.json");
        ProtonRoutePoolDirectory = Path.Combine(DataDirectory, "proton-route-pool");
        ProtonRoutePoolManifestPath = Path.Combine(ProtonRoutePoolDirectory, "manifest.json");
        LegacyGoLiveBypassConfigPath = Path.Combine(normalizedLegacyRoot, "GoLiveBypass", "wireguard.conf");
    }

    public static AppPaths CreateDefault()
    {
        // Use %AppData%\SharpLiveBypass (Roaming) for user data so it never collides with
        // Velopack's install directory (%LocalAppData%\SharpLiveBypass).
        var roamingAppData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return new AppPaths(roamingAppData, localAppData);
    }

    public bool IsPathInsideDataDirectory(string candidatePath)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return false;
        }

        var fullCandidate = Path.GetFullPath(candidatePath);
        var fullDataDir = Path.GetFullPath(DataDirectory)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;

        return fullCandidate.StartsWith(fullDataDir, StringComparison.OrdinalIgnoreCase);
    }
}
