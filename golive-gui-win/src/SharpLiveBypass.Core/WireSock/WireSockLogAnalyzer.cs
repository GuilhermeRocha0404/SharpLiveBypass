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
    string? LastWarning,
    int UnansweredHandshakes = 0,
    int ConsecutiveUnansweredHandshakes = 0,
    int KeepaliveFailureCount = 0,
    double? MaxKeepaliveGapSeconds = null);

/// <summary>
/// Parses wiresock-client.exe stdout log lines (timestamp + JSON/plain text)
/// to report live handshake and keepalive health without exposing endpoints or keys.
/// </summary>
public static partial class WireSockLogAnalyzer
{
    public const int DefaultWindowSeconds = 600;
    public const int PendingHandshakeGraceSeconds = 5;
    public const int StaleLogThresholdSeconds = 60;
    public const int FailoverUnansweredHandshakeThreshold = 6;

    [GeneratedRegex(@"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\s|$)", RegexOptions.Compiled)]
    private static partial Regex LineTimestampRegex();

    [GeneratedRegex(@"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", RegexOptions.Compiled)]
    private static partial Regex IpAddressRegex();

    [GeneratedRegex(@"[A-Za-z0-9+/]{40,}={0,2}", RegexOptions.Compiled)]
    private static partial Regex KeyLikeRegex();

    [GeneratedRegex(@"\{[0-9A-Fa-f-]{36}\}", RegexOptions.Compiled)]
    private static partial Regex GuidRegex();

    public static WireSockHealthSummary Summarize(
        string logContent,
        DateTimeOffset now,
        int windowSeconds = DefaultWindowSeconds,
        string? headContent = null)
    {
        if (string.IsNullOrWhiteSpace(logContent) && string.IsNullOrWhiteSpace(headContent))
        {
            return new WireSockHealthSummary(false, null, null, null, 0, 0, 0, 0, null);
        }

        var windowStart = now.AddSeconds(-windowSeconds);
        var pendingCutoff = now.AddSeconds(-PendingHandshakeGraceSeconds);
        DateTimeOffset? lastLine = null;
        DateTimeOffset? tunnelStarted = null;
        DateTimeOffset? lastHandshake = null;
        var sent = 0;
        var sentOld = 0;
        var responded = 0;
        var keepaliveFailures = 0;
        var warnings = 0;
        string? lastWarning = null;
        var sentTimestamps = new List<DateTimeOffset>();
        var keepaliveTimestamps = new List<DateTimeOffset>();

        // Head chunk is only used to recover "Tunnel has started" in long sessions without double-counting tail lines.
        if (!string.IsNullOrWhiteSpace(headContent))
        {
            foreach (var rawLine in headContent.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
            {
                if (!TryParseTimestamp(rawLine, out var ts)) continue;
                var (_, message) = ExtractMessage(rawLine.Length > 19 ? rawLine[19..].Trim() : string.Empty);
                if (message.Contains("Tunnel has started", StringComparison.OrdinalIgnoreCase))
                {
                    if (tunnelStarted is null || ts > tunnelStarted) tunnelStarted = ts;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(logContent))
        {
            foreach (var rawLine in logContent.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries))
            {
                if (!TryParseTimestamp(rawLine, out var ts)) continue;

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
                    sentTimestamps.Add(ts);
                    if (ts >= windowStart)
                    {
                        sent++;
                        if (ts <= pendingCutoff) sentOld++;
                    }

                    continue;
                }

                if (message.Contains("Keepalive", StringComparison.OrdinalIgnoreCase))
                {
                    if (ts >= windowStart)
                    {
                        if (message.Contains("success", StringComparison.OrdinalIgnoreCase))
                        {
                            keepaliveTimestamps.Add(ts);
                        }
                        else
                        {
                            keepaliveFailures++;
                        }
                    }

                    continue;
                }

                if (ts >= windowStart &&
                    (level is "warn" or "warning" or "error" ||
                     message.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
                     message.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                     message.Contains("timeout", StringComparison.OrdinalIgnoreCase) ||
                     message.Contains("unreach", StringComparison.OrdinalIgnoreCase) ||
                     message.Contains("denied", StringComparison.OrdinalIgnoreCase)))
                {
                    warnings++;
                    lastWarning = SanitizeWarning(message);
                }
            }
        }

        if (lastLine is null)
        {
            return new WireSockHealthSummary(false, null, null, null, 0, 0, 0, 0, null);
        }

        keepaliveTimestamps.Sort();
        double? maxKeepaliveGap = null;
        for (var i = 1; i < keepaliveTimestamps.Count; i++)
        {
            var gap = (keepaliveTimestamps[i] - keepaliveTimestamps[i - 1]).TotalSeconds;
            maxKeepaliveGap = maxKeepaliveGap is null ? gap : Math.Max(maxKeepaliveGap.Value, gap);
        }

        if (keepaliveTimestamps.Count > 0)
        {
            var trailingGap = Math.Max(0, (now - keepaliveTimestamps[^1]).TotalSeconds);
            maxKeepaliveGap = maxKeepaliveGap is null ? trailingGap : Math.Max(maxKeepaliveGap.Value, trailingGap);
        }

        var consecutiveUnanswered = sentTimestamps.Count(ts =>
            (lastHandshake is null || ts > lastHandshake.Value) && ts <= pendingCutoff);

        return new WireSockHealthSummary(
            HasData: true,
            TunnelStartedAgoSeconds: tunnelStarted is null ? null : Math.Max(0, (now - tunnelStarted.Value).TotalSeconds),
            LastHandshakeResponseAgoSeconds: lastHandshake is null ? null : Math.Max(0, (now - lastHandshake.Value).TotalSeconds),
            LastLogLineAgoSeconds: Math.Max(0, (now - lastLine.Value).TotalSeconds),
            HandshakesSent: sent,
            HandshakesResponded: responded,
            KeepaliveOkCount: keepaliveTimestamps.Count,
            WarningCount: warnings,
            LastWarning: lastWarning,
            UnansweredHandshakes: Math.Max(0, sentOld - responded),
            ConsecutiveUnansweredHandshakes: consecutiveUnanswered,
            KeepaliveFailureCount: keepaliveFailures,
            MaxKeepaliveGapSeconds: maxKeepaliveGap is null ? null : Math.Round(maxKeepaliveGap.Value));
    }

    /// <summary>
    /// Windows failover signal: log is alive (updated within 60 s) and at least 6 consecutive
    /// handshake initiations (~30 s) went unanswered after the last handshake response.
    /// </summary>
    public static bool IsPeerUnresponsive(WireSockHealthSummary summary) =>
        summary.HasData &&
        summary.LastLogLineAgoSeconds is double lastAgo &&
        lastAgo <= StaleLogThresholdSeconds &&
        summary.ConsecutiveUnansweredHandshakes >= FailoverUnansweredHandshakeThreshold;

    /// <summary>
    /// True when the peer answered at least one handshake after the current tunnel started.
    /// </summary>
    public static bool HasHandshakeInCurrentSession(WireSockHealthSummary summary) =>
        summary.HasData &&
        summary.LastHandshakeResponseAgoSeconds is double hsAgo &&
        summary.TunnelStartedAgoSeconds is double startedAgo &&
        hsAgo <= startedAgo;

    private static bool TryParseTimestamp(string rawLine, out DateTimeOffset timestamp)
    {
        timestamp = default;
        var match = LineTimestampRegex().Match(rawLine);
        if (!match.Success) return false;

        if (!DateTime.TryParseExact(
            match.Groups[1].Value,
            "yyyy-MM-dd HH:mm:ss",
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeLocal,
            out var dt))
        {
            return false;
        }

        timestamp = new DateTimeOffset(dt);
        return true;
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
        clean = GuidRegex().Replace(clean, "<guid>");
        return clean.Length > 140 ? clean[..140] : clean;
    }
}
