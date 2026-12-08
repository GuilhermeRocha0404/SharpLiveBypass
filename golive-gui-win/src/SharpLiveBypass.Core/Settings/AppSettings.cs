namespace SharpLiveBypass.Core.Settings;

public enum VpnMode
{
    Custom,
    Proton
}

public enum UpdateChannel
{
    Stable,
    Beta
}

public sealed record ProtonMeasuredRouteInfo(
    string Server,
    string Country,
    string City,
    string Tier,
    int Load,
    double Score,
    int PingMs,
    string Endpoint,
    DateTimeOffset UpdatedAt,
    double? DownloadMbps = null,
    double? UploadMbps = null,
    int? MeasurementVersion = null,
    string? MeasurementUsername = null,
    string? MeasurementCountry = null,
    bool? MeasurementFreeOnly = null,
    bool? MeasurementAutoPing = null,
    bool IsManual = false);

/// <summary>
/// Non-secret persisted preferences for SharpLiveBypass (saved in %LocalAppData%\SharpLiveBypass\settings.json).
/// Passwords, 2FA codes, CAPTCHA tokens, and WireGuard private keys are never stored here.
/// </summary>
public sealed record AppSettings
{
    public int SchemaVersion { get; init; } = 1;
    public VpnMode VpnMode { get; init; } = VpnMode.Custom;
    public string ProtonUsername { get; init; } = string.Empty;
    public string ProtonCountry { get; init; } = string.Empty; // "" = Automático
    public bool ProtonFreeOnly { get; init; } = true;
    public bool ProtonAutoPing { get; init; } = true;
    public bool ProtonAvoidFreeMexico { get; init; } = false;
    public bool ProtonAutoFailover { get; init; } = true;
    public ProtonMeasuredRouteInfo? LastProtonRoute { get; init; }

    // Slice 3 desktop preferences (pre-defined so settings.json needs no migration)
    public bool MinimizeToTrayOnClose { get; init; } = true;
    public bool AutoRelaunchDiscord { get; init; } = false;
    public bool RestoreTunnelOnStartup { get; init; } = false;
    public UpdateChannel UpdateChannel { get; init; } = UpdateChannel.Stable;
}
