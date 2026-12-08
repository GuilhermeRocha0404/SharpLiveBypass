namespace SharpLiveBypass.Core.Proton;

public sealed record ProtonCaptchaChallenge(
    string Url,
    string Origin,
    string Challenge);

public sealed record ProtonCaptchaSolveResult(
    bool Success,
    string? Token = null,
    ProtonLoginErrorCode? ErrorCode = null,
    string? Message = null);

/// <summary>
/// Strict allowlist validator for Proton human-verification CAPTCHA URLs, navigations, and responses.
/// </summary>
public static class ProtonCaptchaValidator
{
    public const int MaxTokenLength = 16_384;
    public const int MinChallengeLength = 3;
    public const int MaxChallengeLength = 4_096;

    public static bool IsOfficialProtonHost(string? hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname)) return false;
        var normalized = hostname.Trim().ToLowerInvariant();
        return normalized == "proton.me" || normalized.EndsWith(".proton.me", StringComparison.Ordinal);
    }

    public static ProtonCaptchaChallenge? ParseChallenge(string? rawUrl)
    {
        if (string.IsNullOrWhiteSpace(rawUrl)) return null;
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri)) return null;

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !IsOfficialProtonHost(uri.Host) ||
            !string.Equals(uri.AbsolutePath, "/core/v4/captcha", StringComparison.Ordinal))
        {
            return null;
        }

        var token = ExtractQueryParam(uri.Query, "Token")?.Trim() ?? string.Empty;
        if (token.Length < MinChallengeLength || token.Length > MaxChallengeLength)
        {
            return null;
        }

        var builder = new UriBuilder(uri) { Fragment = string.Empty };
        var origin = uri.GetLeftPart(UriPartial.Authority);
        return new ProtonCaptchaChallenge(builder.Uri.AbsoluteUri, origin, token);
    }

    public static bool IsAllowedNavigation(string? rawUrl, ProtonCaptchaChallenge expected)
    {
        if (string.IsNullOrWhiteSpace(rawUrl) || expected is null) return false;
        if (!Uri.TryCreate(rawUrl.Trim(), UriKind.Absolute, out var uri)) return false;

        return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(uri.GetLeftPart(UriPartial.Authority), expected.Origin, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(uri.AbsolutePath, "/core/v4/captcha", StringComparison.Ordinal);
    }

    public static bool ValidateResponse(string? token, string expectedChallenge)
    {
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(expectedChallenge)) return false;
        if (token.Length > MaxTokenLength) return false;

        var prefix = expectedChallenge + ":";
        return token.StartsWith(prefix, StringComparison.Ordinal) && token.Length > prefix.Length;
    }

    private static string? ExtractQueryParam(string query, string key)
    {
        if (string.IsNullOrEmpty(query)) return null;
        var trimmed = query.TrimStart('?');
        foreach (var pair in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = pair.IndexOf('=');
            var rawName = idx >= 0 ? pair[..idx] : pair;
            var name = Uri.UnescapeDataString(rawName);
            if (!string.Equals(name, key, StringComparison.Ordinal)) continue;
            var rawValue = idx >= 0 ? pair[(idx + 1)..] : string.Empty;
            return Uri.UnescapeDataString(rawValue.Replace('+', ' '));
        }

        return null;
    }
}
