using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.WireGuard;

/// <summary>
/// Produces the sanitized WireSock split-tunnel profile:
/// - Strips dangerous lifecycle command hooks (PreUp/PostUp/PreDown/PostDown/SaveConfig)
///   so an untrusted .conf cannot execute arbitrary commands when WireSock runs elevated.
/// - Strips DNS so Windows keeps host-level DNS outside the split tunnel.
/// - Injects a single #@ws:AllowedApps directive inside [Peer] (WireSock ignores it in [Interface]).
/// </summary>
public static partial class WireSockConfigBuilder
{
    [GeneratedRegex(@"^\s*(?:#@ws:)?AllowedApps\s*=", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex AllowedAppsLineRegex();

    [GeneratedRegex(@"^\s*(?:#@ws:)?(?:PreUp|PostUp|PreDown|PostDown|SaveConfig)\s*=", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex DangerousHookLineRegex();

    [GeneratedRegex(@"^\s*DNS\s*=", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex DnsLineRegex();

    [GeneratedRegex(@"^\s*\[Peer\]\s*$", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex PeerSectionRegex();

    [GeneratedRegex(@"^\s*\[", RegexOptions.Compiled)]
    private static partial Regex AnySectionRegex();

    public static string FormatAllowedApps(IEnumerable<string>? paths)
    {
        var unique = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (paths is not null)
        {
            foreach (var raw in paths)
            {
                var value = raw?.Trim();
                if (string.IsNullOrEmpty(value))
                {
                    continue;
                }

                if (value.Contains('\r') || value.Contains('\n') || value.Contains(','))
                {
                    throw new ArgumentException($"Caminho incompatível com AllowedApps: {value.Replace('\r', ' ').Replace('\n', ' ')}");
                }

                unique.TryAdd(value, value);
            }
        }

        // Without discovered paths, only match official Discord executables — never Update.exe globally.
        if (unique.Count == 0)
        {
            return "Discord, Discord.exe";
        }

        return string.Join(", ", unique.Values);
    }

    public static string BuildWireSockProfile(string rawWireGuardConfig, string allowedApps)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawWireGuardConfig);
        ArgumentException.ThrowIfNullOrWhiteSpace(allowedApps);

        var lines = rawWireGuardConfig
            .Split(["\r\n", "\n"], StringSplitOptions.None)
            .Where(line => !AllowedAppsLineRegex().IsMatch(line))
            .Where(line => !DangerousHookLineRegex().IsMatch(line))
            .Select(line => DnsLineRegex().IsMatch(line) ? string.Empty : line)
            .ToList();

        var peerIndex = lines.FindIndex(line => PeerSectionRegex().IsMatch(line));
        if (peerIndex < 0)
        {
            throw new InvalidOperationException("O perfil WireGuard não contém uma seção [Peer]; recusando gerar perfil sem isolamento por aplicativo.");
        }

        var insertIndex = lines.FindIndex(peerIndex + 1, line => AnySectionRegex().IsMatch(line));
        if (insertIndex < 0)
        {
            insertIndex = lines.Count;
        }

        while (insertIndex - 1 > peerIndex && string.IsNullOrWhiteSpace(lines[insertIndex - 1]))
        {
            insertIndex--;
        }

        lines.Insert(insertIndex, $"#@ws:AllowedApps = {allowedApps}");
        return string.Join("\r\n", lines);
    }

    public static string ComputeShortFingerprint(string content)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
        return Convert.ToHexStringLower(hash)[..16];
    }
}
