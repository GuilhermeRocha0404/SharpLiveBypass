using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.WireSock;

public sealed record WireSockHealthSummary(
    bool HasData,
    double? TunnelStartedAgoSeconds,
    double? LastHandshakeResponseAgoSeconds,
    double? LastLogLineAgoSeconds,
    int HandshakesSent,
    int HandshakesResponded,
    int KeepaliveOkCount,
    int WarningCount,
    string? LastWarning);

/// <summary>
/// Parses wiresock-client.exe stdout log lines (timestamp + JSON/plain text)
/// to report live handshake and keepalive health without exposing endpoints or keys.
/// </summary>
public static partial class WireSockLogAnalyzer
{
    [GeneratedRegex(@"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\s|$)", RegexOptions.Compiled)]
    private static partial Regex LineTimestampRegex();

    [GeneratedRegex(@"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", RegexOptions.Compiled)]
    private static partial Regex IpAddressRegex();

    [GeneratedRegex(@"[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.Compiled)]
    private static partial Regex KeyLikeRegex();

    public static WireSockHealthSummary Summarize(string logContent, DateTimeOffset now, int windowSeconds = 600)
    {
        if (string.IsNullOrWhiteSpace(logContent))
        {
            return new WireSockHealthSummary(false, null, null, null, 0, 0, 0, 0, null);
        }

        var windowStart = now.AddSeconds(-windowSeconds);
        DateTimeOffset? lastLine = null;
        DateTimeOffset? tunnelStarted = null;
        DateTimeOffset? lastHandshake = null;
        var sent = 0;
        var responded = 0;
        var keepaliveOk = 0;
        var warnings = 0;
        string? lastWarning = null;

        foreach (var rawLine in logContent.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
        {
            var match = LineTimestampRegex().Match(rawLine);
            if (!match.Success) continue;

            if (!DateTime.TryParseExact(
                match.Groups[1].Value,
                "yyyy-MM-dd HH:mm:ss",
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out var dt))
            {
                continue;
            }

            var ts = new DateTimeOffset(dt);
            if (lastLine is null || ts > lastLine) lastLine = ts;

            var (level, message) = ExtractMessage(rawLine.Length > 19 ? rawLine[19..].Trim() : string.Empty);

            if (message.Contains("Tunnel has started", StringComparison.OrdinalIgnoreCase))
            {
                if (tunnelStarted is null || ts > tunnelStarted) tunnelStarted = ts;
                continue;
            }

            if (message.Contains("Handshake response received", StringComparison.OrdinalIgnoreCase))
            {
                if (lastHandshake is null || ts > lastHandshake) lastHandshake = ts;
                if (ts >= windowStart) responded++;
                continue;
            }

            if (message.Contains("Handshake initiation sent", StringComparison.OrdinalIgnoreCase))
            {
                if (ts >= windowStart) sent++;
                continue;
            }

            if (message.Contains("Keepalive", StringComparison.OrdinalIgnoreCase))
            {
                if (ts >= windowStart && message.Contains("success", StringComparison.OrdinalIgnoreCase))
                {
                    keepaliveOk++;
                }

                continue;
            }

            if (level is "warn" or "warning" or "error" ||
                message.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
                message.Contains("error", StringComparison.OrdinalIgnoreCase))
            {
                if (ts >= windowStart)
                {
                    warnings++;
                    lastWarning = SanitizeWarning(message);
                }
            }
        }

        return new WireSockHealthSummary(
            HasData: lastLine is not null,
            TunnelStartedAgoSeconds: tunnelStarted is null ? null : Math.Max(0, (now - tunnelStarted.Value).TotalSeconds),
            LastHandshakeResponseAgoSeconds: lastHandshake is null ? null : Math.Max(0, (now - lastHandshake.Value).TotalSeconds),
            LastLogLineAgoSeconds: lastLine is null ? null : Math.Max(0, (now - lastLine.Value).TotalSeconds),
            HandshakesSent: sent,
            HandshakesResponded: responded,
            KeepaliveOkCount: keepaliveOk,
            WarningCount: warnings,
            LastWarning: lastWarning);
    }

    private static (string Level, string Message) ExtractMessage(string rest)
    {
        if (rest.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(rest);
                if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                    doc.RootElement.TryGetProperty("message", out var msgProp) &&
                    msgProp.ValueKind == JsonValueKind.String)
                {
                    var level = doc.RootElement.TryGetProperty("log_level", out var lvlProp) && lvlProp.ValueKind == JsonValueKind.String
                        ? lvlProp.GetString()!.ToLowerInvariant()
                        : "info";
                    return (level, msgProp.GetString() ?? string.Empty);
                }
            }
            catch
            {
                // Fall back to plain line.
            }
        }

        return ("info", rest);
    }

    private static string SanitizeWarning(string message)
    {
        var clean = IpAddressRegex().Replace(message, "<ip>");
        clean = KeyLikeRegex().Replace(clean, "<chave>");
        return clean.Length > 140 ? clean[..140] : clean;
    }
}
