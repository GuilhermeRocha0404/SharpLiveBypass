using SharpLiveBypass.Core.Settings;

namespace SharpLiveBypass.Core.Updates;

/// <summary>
/// Pure update-channel and repository policy for SharpLiveBypass.
/// Hardcoded to GuilhermeRocha0404/SharpLiveBypass (never bezumiya/GoLiveBypass).
/// </summary>
public static class UpdateChannelPolicy
{
    public const string RepositoryUrl = $"https://github.com/{AppPaths.GitHubOwner}/{AppPaths.GitHubRepo}";

    public static bool IncludePrereleases(UpdateChannel channel) => channel == UpdateChannel.Beta;

    public static string GetChannelDisplayName(UpdateChannel channel) => channel switch
    {
        UpdateChannel.Beta => "Beta (pré-lançamentos)",
        _ => "Estável"
    };

    public static bool IsRepositoryUrlAllowed(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return false;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var normalizedPath = uri.AbsolutePath.Trim('/');
        var expectedPath = $"{AppPaths.GitHubOwner}/{AppPaths.GitHubRepo}";
        return string.Equals(normalizedPath, expectedPath, StringComparison.OrdinalIgnoreCase);
    }
}
