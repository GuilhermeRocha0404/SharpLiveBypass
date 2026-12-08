using System.Text;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.Security;

/// <summary>
/// Layered secret redaction for logs and diagnostics:
/// L1: known patterns (credentials in URLs, auth headers, WireGuard keys, Discord tokens, emails, user paths).
/// L2: known literal secrets configured by the user.
/// L3: verification helper to detect any surviving secret before exporting diagnostics.
/// </summary>
public static partial class SecretRedactor
{
    [GeneratedRegex(@"(\w[\w+.-]*://)([^\s/:@]+):([^\s/@]+)@", RegexOptions.Compiled)]
    private static partial Regex CredsInUrlRegex();

    [GeneratedRegex(@"^((?:proxy-)?authorization\s*:\s*).+$", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline)]
    private static partial Regex AuthHeaderRegex();

    [GeneratedRegex(@"^(\s*(?:PrivateKey|PresharedKey)\s*=\s*).+$", RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.Multiline)]
    private static partial Regex WireGuardSecretLineRegex();

    [GeneratedRegex(@"\b(mfa\.[\w-]{20,}|[MN][\w-]{23}\.[\w-]{6}\.[\w-]{27,40})\b", RegexOptions.Compiled)]
    private static partial Regex DiscordTokenRegex();

    [GeneratedRegex(@"(https://gateway[^?\s]+)\?\S*", RegexOptions.Compiled)]
    private static partial Regex GatewayQueryRegex();

    [GeneratedRegex(@"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(\/(?:home|var\/home|Users)\/)[^/\s]+", RegexOptions.Compiled)]
    private static partial Regex PosixHomeRegex();

    [GeneratedRegex(@"([A-Z]:\\Users\\)[^\\\s""']+", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex WindowsHomeRegex();

    [GeneratedRegex(@"\b(?<!another\s)(nome|name|usu[aá]rio|username|user)\s*([:=])\s*[^\s,;]+", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex IdentityLabelRegex();

    public static string RedactPatterns(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        var output = CredsInUrlRegex().Replace(text, "$1$2:***@");
        output = AuthHeaderRegex().Replace(output, "$1***");
        output = WireGuardSecretLineRegex().Replace(output, "$1<chave-privada>");
        output = DiscordTokenRegex().Replace(output, "***");
        output = GatewayQueryRegex().Replace(output, "$1?<params>");
        output = EmailRegex().Replace(output, "<email>");
        output = PosixHomeRegex().Replace(output, "$1<usuario>");
        output = WindowsHomeRegex().Replace(output, "$1<usuario>");
        output = IdentityLabelRegex().Replace(output, "$1$2<usuario>");
        return output;
    }

    public static string RedactKnownSecrets(string text, IEnumerable<string>? secrets)
    {
        if (string.IsNullOrEmpty(text) || secrets is null)
        {
            return text ?? string.Empty;
        }

        var output = text;
        foreach (var secret in secrets)
        {
            if (string.IsNullOrEmpty(secret) || secret.Length < 3)
            {
                continue;
            }

            output = output.Replace(secret, "<segredo>", StringComparison.Ordinal);
        }

        return output;
    }

    public static string Redact(string text, IEnumerable<string>? knownSecrets = null)
    {
        var l1 = RedactPatterns(text);
        return RedactKnownSecrets(l1, knownSecrets);
    }

    public static IReadOnlyList<string> FindRemainingSecrets(string text, IEnumerable<string>? knownSecrets)
    {
        if (string.IsNullOrEmpty(text) || knownSecrets is null)
        {
            return Array.Empty<string>();
        }

        var remaining = new List<string>();
        foreach (var secret in knownSecrets)
        {
            if (!string.IsNullOrEmpty(secret) && secret.Length >= 3 && text.Contains(secret, StringComparison.Ordinal))
            {
                remaining.Add(secret);
            }
        }

        return remaining;
    }

    public static string TrimFromEndUtf8(string text, int maxBytes)
    {
        if (string.IsNullOrEmpty(text) || maxBytes <= 0)
        {
            return string.Empty;
        }

        var bytes = Encoding.UTF8.GetBytes(text);
        if (bytes.Length <= maxBytes)
        {
            return text;
        }

        var start = bytes.Length - maxBytes;
        var newlineIdx = Array.IndexOf(bytes, (byte)'\n', start);
        var sliceStart = newlineIdx >= 0 ? newlineIdx + 1 : start;
        return "[...] " + Encoding.UTF8.GetString(bytes, sliceStart, bytes.Length - sliceStart);
    }
}
