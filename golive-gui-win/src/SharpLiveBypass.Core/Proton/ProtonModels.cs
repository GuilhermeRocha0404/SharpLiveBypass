namespace SharpLiveBypass.Core.Proton;

public enum ProtonLoginErrorCode
{
    InvalidCredentials,
    TwoFactorRequired,
    TwoFactorInvalid,
    CaptchaRequired,
    CaptchaInvalid,
    CaptchaCancelled,
    NetworkError,
    Timeout,
    MissingExecutable,
    SessionPersistence,
    ConfigurationError,
    AppVersionUnsupported,
    Unknown
}

public sealed record ProtonLoginResult(
    bool Success,
    string? Username = null,
    ProtonLoginErrorCode? Code = null,
    string? Message = null,
    bool Retryable = false,
    string? CaptchaUrl = null);

public enum ProtonSessionCheckCode
{
    InvalidSession,
    NetworkError,
    Timeout,
    MissingExecutable,
    SessionPersistence,
    AppVersionUnsupported,
    Unknown
}

public sealed record ProtonSessionCheckResult(
    bool Valid,
    string? Username = null,
    string? ExpiresIn = null,
    ProtonSessionCheckCode? Code = null,
    bool Retryable = false,
    string? Error = null);

public enum ProtonPlanStatus
{
    Unknown,
    Free,
    Premium
}

public sealed record ProtonPlanResult(
    bool Success,
    ProtonPlanStatus Status,
    int? MaxTier = null,
    string? PlanName = null,
    string? PlanTitle = null,
    DateTimeOffset CheckedAt = default,
    string? Error = null);

public sealed record ProtonOptimizationProgress(
    string Phase,
    int Total,
    int Tested,
    int Succeeded,
    string? Server = null,
    string? Country = null,
    string? City = null,
    string? Tier = null,
    int? Load = null,
    double? Score = null,
    int? PingMs = null,
    double? DownloadMbps = null,
    double? UploadMbps = null,
    int? ElapsedMs = null,
    string? Status = null,
    string? ErrorClass = null,
    string? ErrorStep = null);

public sealed record ProtonRouteGenerationResult(
    bool Success,
    string? Server = null,
    string? Country = null,
    string? City = null,
    string? Tier = null,
    int? Load = null,
    double? Score = null,
    int? PingMs = null,
    double? DownloadMbps = null,
    double? UploadMbps = null,
    int? SpeedTested = null,
    int? SpeedSucceeded = null,
    string? Endpoint = null,
    string? ConfFile = null,
    long? ExpiresAt = null,
    string? Error = null);

public sealed record ProtonManualRouteResult(
    bool Success,
    string? Server = null,
    string? Country = null,
    string? City = null,
    string? Tier = null,
    int? Load = null,
    double? Score = null,
    int? PingMs = null,
    string? Endpoint = null,
    string? Preflight = null,
    string? StagedConfFile = null,
    string? Error = null);

public sealed record ProtonRouteCatalogEntry(
    string Server,
    string Country,
    string City,
    string Tier,
    int Load,
    double Score,
    int? PingMs = null);

public sealed record ProtonRouteCatalogResult(
    bool Success,
    IReadOnlyList<ProtonRouteCatalogEntry> Routes,
    string? Error = null);

public sealed record ProtonRouteMetadata(
    string Server,
    string Country,
    string City,
    string Tier,
    int Load,
    double Score,
    int PingMs,
    string Endpoint,
    string ConfFile,
    long? ExpiresAt = null,
    DateTimeOffset? GeneratedAt = null,
    bool Success = true);

public sealed record ProtonRoutePoolGenerationResult(
    bool Success,
    string? StagingDirectory = null,
    IReadOnlyList<ProtonRouteMetadata>? Routes = null,
    long? ExpiresAt = null,
    string? Error = null);
