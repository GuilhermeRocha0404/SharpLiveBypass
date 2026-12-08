using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using Microsoft.Web.WebView2.Core;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Proton;

namespace SharpLiveBypass.App.Views;

/// <summary>
/// Non-elevated WebView2 modal hosting Proton's official /core/v4/captcha page with strict
/// InPrivate isolation, navigation allowlisting, and token validation.
/// </summary>
public partial class ProtonCaptchaWindow : Window
{
    private const int MaxInvalidMessages = 10;
    private static readonly TimeSpan ChallengeTimeout = TimeSpan.FromSeconds(120);

    private const string CaptchaBridgeScript = """
        window.addEventListener("message", function (event) {
            try {
                const data = event && event.data;
                if (!data || (data.type !== "pm_captcha" && data.type !== "proton_captcha")) return;
                if (typeof data.token !== "string" || data.token.length > 16384) return;
                if (window.chrome && window.chrome.webview) {
                    window.chrome.webview.postMessage({ type: data.type, token: data.token });
                }
            } catch (_) {}
        });
        """;

    private readonly ProtonCaptchaChallenge _challenge;
    private readonly AppPaths _paths;
    private readonly DispatcherTimer _timeoutTimer;
    private int _invalidMessages;
    private bool _settled;

    public ProtonCaptchaSolveResult SolveResult { get; private set; } =
        new(false, ErrorCode: ProtonLoginErrorCode.CaptchaCancelled, Message: "Verificação de segurança cancelada.");

    private ProtonCaptchaWindow(ProtonCaptchaChallenge challenge, AppPaths paths)
    {
        InitializeComponent();
        _challenge = challenge;
        _paths = paths;

        _timeoutTimer = new DispatcherTimer { Interval = ChallengeTimeout };
        _timeoutTimer.Tick += (_, _) =>
        {
            Complete(new ProtonCaptchaSolveResult(
                false,
                ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                Message: "A verificação de segurança expirou. Inicie o login novamente."));
        };

        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    public static ProtonCaptchaSolveResult ShowCaptcha(Window? owner, string rawUrl, AppPaths paths)
    {
        var challenge = ProtonCaptchaValidator.ParseChallenge(rawUrl);
        if (challenge is null)
        {
            return new ProtonCaptchaSolveResult(
                false,
                ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                Message: "A Proton retornou um endereço de CAPTCHA inválido.");
        }

        var window = new ProtonCaptchaWindow(challenge, paths);
        if (owner is not null && owner.IsLoaded)
        {
            window.Owner = owner;
        }

        window.ShowDialog();
        return window.SolveResult;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        _timeoutTimer.Start();

        try
        {
            Directory.CreateDirectory(_paths.WebView2UserDataDirectory);
            var env = await CoreWebView2Environment.CreateAsync(userDataFolder: _paths.WebView2UserDataDirectory);
            var controllerOptions = env.CreateCoreWebView2ControllerOptions();
            controllerOptions.IsInPrivateModeEnabled = true;

            await CaptchaWebView.EnsureCoreWebView2Async(env, controllerOptions);

            var core = CaptchaWebView.CoreWebView2;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsZoomControlEnabled = false;
            core.Settings.IsWebMessageEnabled = true;

            core.NewWindowRequested += (_, args) => args.Handled = true;
            core.DownloadStarting += (_, args) => args.Cancel = true;
            core.PermissionRequested += (_, args) => args.State = CoreWebView2PermissionState.Deny;

            core.NavigationStarting += (_, args) =>
            {
                if (!ProtonCaptchaValidator.IsAllowedNavigation(args.Uri, _challenge))
                {
                    args.Cancel = true;
                }
            };

            core.NavigationCompleted += (_, args) =>
            {
                if (args.IsSuccess)
                {
                    StatusText.Text = "Complete a verificação abaixo para concluir o login Proton.";
                }
                else if (args.WebErrorStatus != CoreWebView2WebErrorStatus.OperationCanceled)
                {
                    Complete(new ProtonCaptchaSolveResult(
                        false,
                        ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                        Message: "Não foi possível carregar o CAPTCHA oficial da Proton."));
                }
            };

            core.WebMessageReceived += OnWebMessageReceived;
            await core.AddScriptToExecuteOnDocumentCreatedAsync(CaptchaBridgeScript);
            core.Navigate(_challenge.Url);
        }
        catch (WebView2RuntimeNotFoundException)
        {
            Complete(new ProtonCaptchaSolveResult(
                false,
                ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                Message: "O componente Microsoft Edge WebView2 Runtime não está instalado neste Windows. Instale o WebView2 Evergreen Runtime para resolver o CAPTCHA da Proton."));
        }
        catch (Exception ex)
        {
            Complete(new ProtonCaptchaSolveResult(
                false,
                ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                Message: $"Não foi possível abrir o CAPTCHA da Proton: {ex.Message}"));
        }
    }

    private void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (_settled) return;

        var currentUrl = CaptchaWebView.CoreWebView2?.Source;
        if (!ProtonCaptchaValidator.IsAllowedNavigation(currentUrl, _challenge))
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;

            var type = root.TryGetProperty("type", out var tProp) && tProp.ValueKind == JsonValueKind.String
                ? tProp.GetString()
                : null;
            var token = root.TryGetProperty("token", out var tokProp) && tokProp.ValueKind == JsonValueKind.String
                ? tokProp.GetString()
                : null;

            if (type is not ("pm_captcha" or "proton_captcha")) return;

            if (ProtonCaptchaValidator.ValidateResponse(token, _challenge.Challenge))
            {
                Complete(new ProtonCaptchaSolveResult(true, Token: token));
                return;
            }

            _invalidMessages++;
            if (_invalidMessages >= MaxInvalidMessages)
            {
                Complete(new ProtonCaptchaSolveResult(
                    false,
                    ErrorCode: ProtonLoginErrorCode.CaptchaInvalid,
                    Message: "O CAPTCHA retornou uma resposta inválida. Tente novamente."));
            }
        }
        catch
        {
            // Ignore malformed message.
        }
    }

    private void OnClosing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _timeoutTimer.Stop();
        if (!_settled)
        {
            _settled = true;
            SolveResult = new ProtonCaptchaSolveResult(
                false,
                ErrorCode: ProtonLoginErrorCode.CaptchaCancelled,
                Message: "Verificação de segurança cancelada pelo usuário.");
        }
    }

    private void Complete(ProtonCaptchaSolveResult result)
    {
        if (_settled) return;
        _settled = true;
        _timeoutTimer.Stop();
        SolveResult = result;
        Close();
    }
}
