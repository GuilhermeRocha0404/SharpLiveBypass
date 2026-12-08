using System.Text.Json;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.Proton;

public static partial class ProtonErrorClassifier
{
    public const string AppVersionUnsupportedMessage =
        "A Proton deixou de aceitar esta versão do SharpLiveBypass. Atualize o aplicativo para continuar.";

    public const string GenericPlanErrorMessage = "Não foi possível confirmar o plano Proton.";
    public const string InvalidSessionMessage = "Sessão inválida ou não encontrada.";

    [GeneratedRegex(@"app_version_unsupported|with code:\s*50(01|03|05)\b|no longer (supported|accepts)", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex AppVersionRegex();

    [GeneratedRegex(@"captcha_invalid|captcha.*expired|human verification.*(invalid|expired)", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex CaptchaInvalidRegex();

    [GeneratedRegex(@"captcha_required|captcha verification required|human verification required|code 9001", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex CaptchaRequiredRegex();

    [GeneratedRegex(@"2fa_required|two.?factor.*required|required.*2fa", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex TwoFactorRequiredRegex();

    [GeneratedRegex(@"two_factor_invalid|2fa|two.?factor|totp|verification code", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex TwoFactorInvalidRegex();

    [GeneratedRegex(@"invalid credential|invalid password|wrong password|incorrect", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex InvalidCredentialsRegex();

    [GeneratedRegex(@"session persistence|session storage could not be updated|failed to (?:migrate|commit|write) session file", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex SessionPersistenceRegex();

    [GeneratedRegex(@"timeout|tempo limite|timed out", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex TimeoutRegex();

    [GeneratedRegex(@"encontrado|not found|enoent|spawn|missing_executable", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex MissingExeRegex();

    [GeneratedRegex(@"network|connection|dns|tls|temporary|unreachable|reset", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex NetworkRegex();

    public static (ProtonLoginErrorCode Code, string Message, bool Retryable)? TryMapStructuredCode(string? code)
    {
        return code?.Trim().ToUpperInvariant() switch
        {
            "INVALID_CREDENTIALS" => (ProtonLoginErrorCode.InvalidCredentials, "Usuário ou senha incorretos.", false),
            "TWO_FACTOR_REQUIRED" => (ProtonLoginErrorCode.TwoFactorRequired, "Esta conta exige autenticação em duas etapas (2FA).", false),
            "TWO_FACTOR_INVALID" => (ProtonLoginErrorCode.TwoFactorInvalid, "O código 2FA está incorreto ou expirou.", false),
            "CAPTCHA_REQUIRED" => (ProtonLoginErrorCode.CaptchaRequired, "O Proton solicitou uma verificação de segurança (CAPTCHA).", true),
            "CAPTCHA_INVALID" => (ProtonLoginErrorCode.CaptchaInvalid, "A verificação de segurança expirou ou foi recusada. Tente novamente.", true),
            "NETWORK_ERROR" => (ProtonLoginErrorCode.NetworkError, "Não foi possível conectar aos servidores ProtonVPN. Verifique sua internet e tente novamente.", true),
            "SESSION_PERSISTENCE" => (ProtonLoginErrorCode.SessionPersistence, "A sessão Proton já salva não pôde ser atualizada neste computador. Feche outras versões do app e tente novamente.", true),
            "APP_VERSION_UNSUPPORTED" => (ProtonLoginErrorCode.AppVersionUnsupported, AppVersionUnsupportedMessage, false),
            _ => null
        };
    }

    public static (ProtonLoginErrorCode Code, string Message, bool Retryable) ClassifyText(string? errorText, string? stderr = null, string? stdout = null)
    {
        var raw = $"{errorText} {stderr} {stdout}";

        if (AppVersionRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.AppVersionUnsupported, AppVersionUnsupportedMessage, false);
        }

        if (CaptchaInvalidRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.CaptchaInvalid, "A verificação de segurança expirou ou foi recusada. Abra um novo CAPTCHA e tente novamente.", true);
        }

        if (CaptchaRequiredRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.CaptchaRequired, "O Proton solicitou uma verificação de segurança. Resolva o CAPTCHA para continuar.", true);
        }

        if (TwoFactorRequiredRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.TwoFactorRequired, "Esta conta exige autenticação em duas etapas (2FA).", false);
        }

        if (TwoFactorInvalidRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.TwoFactorInvalid, "O código 2FA está incorreto ou expirou.", false);
        }

        // Generic "authentication failed" must NEVER be classified as wrong password unless explicit credential text is present.
        if (InvalidCredentialsRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.InvalidCredentials, "Usuário ou senha incorretos.", false);
        }

        if (SessionPersistenceRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.SessionPersistence, "A sessão Proton já salva não pôde ser atualizada neste computador. Feche outras versões do aplicativo e tente novamente.", true);
        }

        if (TimeoutRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.Timeout, "O ProtonVPN demorou demais para responder. Tente novamente em alguns instantes.", true);
        }

        if (MissingExeRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.MissingExecutable, "O componente proton-confgen.exe não foi encontrado ou não pôde ser preparado.", true);
        }

        if (NetworkRegex().IsMatch(raw))
        {
            return (ProtonLoginErrorCode.NetworkError, "Não foi possível conectar aos servidores ProtonVPN. Verifique sua internet e tente novamente.", true);
        }

        return (ProtonLoginErrorCode.Unknown, "Não foi possível concluir o login ProtonVPN. Verifique os logs e tente novamente.", true);
    }

    public static ProtonSessionCheckResult NormalizeSessionCheckJson(JsonElement root, string fallbackUsername = "")
    {
        if (root.ValueKind != JsonValueKind.Object)
        {
            return SessionFailure(ProtonSessionCheckCode.Unknown, InvalidSessionMessage);
        }

        if (root.TryGetProperty("valid", out var validProp) && validProp.ValueKind == JsonValueKind.True)
        {
            var user = root.TryGetProperty("username", out var uProp) && uProp.ValueKind == JsonValueKind.String
                ? uProp.GetString()?.Trim()
                : null;
            var expiresIn = root.TryGetProperty("expiresIn", out var expProp) && expProp.ValueKind == JsonValueKind.String
                ? expProp.GetString()
                : null;

            return new ProtonSessionCheckResult(
                Valid: true,
                Username: string.IsNullOrWhiteSpace(user) ? (string.IsNullOrWhiteSpace(fallbackUsername) ? null : fallbackUsername.Trim()) : user,
                ExpiresIn: expiresIn);
        }

        var message = root.TryGetProperty("error", out var errProp) && errProp.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(errProp.GetString())
            ? errProp.GetString()!.Trim()
            : InvalidSessionMessage;

        var rawCode = root.TryGetProperty("code", out var codeProp) && codeProp.ValueKind == JsonValueKind.String
            ? codeProp.GetString()?.Trim().ToUpperInvariant()
            : null;

        var code = rawCode switch
        {
            "INVALID_SESSION" => ProtonSessionCheckCode.InvalidSession,
            "NETWORK_ERROR" => ProtonSessionCheckCode.NetworkError,
            "TIMEOUT" => ProtonSessionCheckCode.Timeout,
            "MISSING_EXECUTABLE" => ProtonSessionCheckCode.MissingExecutable,
            "SESSION_PERSISTENCE" => ProtonSessionCheckCode.SessionPersistence,
            "APP_VERSION_UNSUPPORTED" => ProtonSessionCheckCode.AppVersionUnsupported,
            "UNKNOWN" => ProtonSessionCheckCode.Unknown,
            _ => message.Contains("temporariamente", StringComparison.OrdinalIgnoreCase)
                ? ProtonSessionCheckCode.NetworkError
                : ProtonSessionCheckCode.InvalidSession
        };

        var retryable = IsRetryableSessionCode(code);
        if (root.TryGetProperty("retryable", out var retryProp) && retryProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            retryable = retryProp.GetBoolean();
        }

        return new ProtonSessionCheckResult(
            Valid: false,
            Code: code,
            Retryable: retryable,
            Error: code == ProtonSessionCheckCode.AppVersionUnsupported ? AppVersionUnsupportedMessage : message);
    }

    public static ProtonSessionCheckResult SessionFailure(ProtonSessionCheckCode code, string message) =>
        new(Valid: false, Code: code, Retryable: IsRetryableSessionCode(code), Error: message);

    public static bool IsRetryableSessionCode(ProtonSessionCheckCode code) => code switch
    {
        ProtonSessionCheckCode.NetworkError => true,
        ProtonSessionCheckCode.Timeout => true,
        ProtonSessionCheckCode.MissingExecutable => true,
        ProtonSessionCheckCode.SessionPersistence => true,
        ProtonSessionCheckCode.AppVersionUnsupported => true,
        _ => false
    };

    public static ProtonPlanResult NormalizePlanJson(JsonElement root, DateTimeOffset checkedAt)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("success", out var successProp) ||
            successProp.ValueKind != JsonValueKind.True)
        {
            return new ProtonPlanResult(false, ProtonPlanStatus.Unknown, CheckedAt: checkedAt, Error: GenericPlanErrorMessage);
        }

        if (!root.TryGetProperty("maxTier", out var tierProp) ||
            tierProp.ValueKind != JsonValueKind.Number ||
            !tierProp.TryGetInt32(out var maxTier) ||
            maxTier < 0)
        {
            return new ProtonPlanResult(false, ProtonPlanStatus.Unknown, CheckedAt: checkedAt, Error: GenericPlanErrorMessage);
        }

        var planName = ReadBoundedString(root, "planName", 120);
        var planTitle = ReadBoundedString(root, "planTitle", 120);

        return new ProtonPlanResult(
            Success: true,
            Status: maxTier == 0 ? ProtonPlanStatus.Free : ProtonPlanStatus.Premium,
            MaxTier: maxTier,
            PlanName: planName,
            PlanTitle: planTitle,
            CheckedAt: checkedAt);
    }

    public static string? TryExtractAppVersionRouteError(JsonElement? root, string? rawError)
    {
        if (root is { ValueKind: JsonValueKind.Object } obj &&
            obj.TryGetProperty("code", out var codeProp) &&
            codeProp.ValueKind == JsonValueKind.String &&
            string.Equals(codeProp.GetString(), "APP_VERSION_UNSUPPORTED", StringComparison.OrdinalIgnoreCase))
        {
            return AppVersionUnsupportedMessage;
        }

        if (!string.IsNullOrWhiteSpace(rawError) && ClassifyText(rawError).Code == ProtonLoginErrorCode.AppVersionUnsupported)
        {
            return AppVersionUnsupportedMessage;
        }

        return null;
    }

    public static string RedactUsernameFromMessage(string? message, string? username, int maxLength = 500)
    {
        var text = (message ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(text))
        {
            return "Não foi possível concluir a operação ProtonVPN.";
        }

        var account = (username ?? string.Empty).Trim();
        if (!string.IsNullOrEmpty(account))
        {
            text = Regex.Replace(text, Regex.Escape(account), "[account]", RegexOptions.IgnoreCase);
        }

        return text.Length > maxLength ? text[..maxLength] : text;
    }

    private static string? ReadBoundedString(JsonElement obj, string property, int maxLength)
    {
        if (!obj.TryGetProperty(property, out var prop) || prop.ValueKind != JsonValueKind.String)
        {
            return null;
        }

        var value = prop.GetString()?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > maxLength)
        {
            return null;
        }

        return value;
    }
}
