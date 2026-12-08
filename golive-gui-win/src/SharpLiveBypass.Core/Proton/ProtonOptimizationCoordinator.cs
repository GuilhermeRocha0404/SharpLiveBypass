using System.Text;
using SharpLiveBypass.Core.Settings;

namespace SharpLiveBypass.Core.Proton;

public sealed class ProtonOptimizationOperation : IDisposable
{
    public string RequestId { get; }
    public CancellationTokenSource CancellationSource { get; } = new();
    public CancellationToken Token => CancellationSource.Token;

    public ProtonOptimizationOperation(string requestId)
    {
        RequestId = requestId;
    }

    public void Dispose() => CancellationSource.Dispose();
}

/// <summary>
/// Serializes Proton optimization/catalog/probe operations so only one runs at a time,
/// supports clean cancellation, and holds pure route-reuse / excluded-country rules.
/// </summary>
public sealed class ProtonOptimizationCoordinator
{
    public const int MeasurementCriterionVersion = 5;

    private readonly Lock _lock = new();
    private ProtonOptimizationOperation? _current;

    public bool IsRunning
    {
        get
        {
            lock (_lock) return _current is not null;
        }
    }

    public ProtonOptimizationOperation? TryStart(string? requestId = null)
    {
        lock (_lock)
        {
            if (_current is not null) return null;
            _current = new ProtonOptimizationOperation(string.IsNullOrWhiteSpace(requestId) ? Guid.NewGuid().ToString("N") : requestId);
            return _current;
        }
    }

    public bool CancelCurrent()
    {
        lock (_lock)
        {
            if (_current is null) return false;
            try
            {
                _current.CancellationSource.Cancel();
            }
            catch
            {
                // Already disposed.
            }

            return true;
        }
    }

    public bool IsCurrent(ProtonOptimizationOperation operation)
    {
        lock (_lock)
        {
            return ReferenceEquals(_current, operation) && !operation.Token.IsCancellationRequested;
        }
    }

    public void Finish(ProtonOptimizationOperation operation)
    {
        lock (_lock)
        {
            if (ReferenceEquals(_current, operation))
            {
                _current = null;
            }
        }

        operation.Dispose();
    }

    public static bool IdentityMatches(string? left, string? right) =>
        string.Equals((left ?? string.Empty).Trim(), (right ?? string.Empty).Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Excluded countries for automatic Windows route selection: always excludes BR;
    /// excludes MX only when freeOnly && avoidFreeMexico && user did not explicitly request MX.
    /// </summary>
    public static string AutomaticExcludedCountries(string? countries, bool freeOnly, bool avoidFreeMexico)
    {
        if (!freeOnly || !avoidFreeMexico) return "BR";

        var requested = (countries ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(c => c.ToUpperInvariant());

        return requested.Contains("MX") ? "BR" : "BR,MX";
    }

    public static bool CanReuseMeasuredProfile(
        AppPaths paths,
        ProtonMeasuredRouteInfo? previous,
        string username,
        string? country,
        bool freeOnly,
        bool autoPing,
        bool avoidFreeMexico)
    {
        if (previous is null || previous.MeasurementVersion != MeasurementCriterionVersion) return false;

        var excluded = AutomaticExcludedCountries(country, freeOnly, avoidFreeMexico)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (excluded.Contains((previous.Country ?? string.Empty).Trim().ToUpperInvariant())) return false;

        if (!IdentityMatches(previous.MeasurementUsername, username)) return false;
        if (!string.Equals(previous.MeasurementCountry ?? string.Empty, (country ?? string.Empty).Trim().ToUpperInvariant(), StringComparison.OrdinalIgnoreCase)) return false;
        if (previous.MeasurementFreeOnly != freeOnly || previous.MeasurementAutoPing != autoPing) return false;
        if (string.IsNullOrWhiteSpace(previous.Server) || string.IsNullOrWhiteSpace(previous.Endpoint)) return false;
        if (previous.DownloadMbps is not > 0 || previous.UploadMbps is not > 0 || previous.PingMs <= 0) return false;

        return MatchesWireGuardProfile(paths.WireGuardConfigPath, previous.Server, previous.Endpoint);
    }

    public static bool MatchesWireGuardProfile(string wireGuardConfigPath, string server, string endpoint)
    {
        if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(endpoint) || !File.Exists(wireGuardConfigPath))
        {
            return false;
        }

        try
        {
            var lines = File.ReadAllLines(wireGuardConfigPath, Encoding.UTF8);
            var hasServer = lines.Any(l => string.Equals(l, $"# - Name: {server}", StringComparison.Ordinal));
            var hasEndpoint = lines.Any(l => string.Equals(l.Trim(), $"Endpoint = {endpoint}", StringComparison.Ordinal));
            return hasServer && hasEndpoint;
        }
        catch
        {
            return false;
        }
    }
}
