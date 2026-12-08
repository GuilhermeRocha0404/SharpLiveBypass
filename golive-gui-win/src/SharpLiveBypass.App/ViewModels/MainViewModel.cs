using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Discord;
using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.Proton;
using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.WireGuard;
using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.App.ViewModels;

public sealed record CountryOption(string Code, string Label)
{
    public override string ToString() => Label;
}

public sealed record CatalogRouteDisplayItem(
    string Server,
    string Country,
    string City,
    string Tier,
    int Load,
    double Score,
    int? PingMs)
{
    public string DisplayText =>
        PingMs is int p
            ? $"{Server} ({Country}{(string.IsNullOrWhiteSpace(City) ? "" : $" - {City}")}) • {p} ms • carga {Load}%"
            : $"{Server} ({Country}{(string.IsNullOrWhiteSpace(City) ? "" : $" - {City}")}) • carga {Load}%";

    public override string ToString() => DisplayText;
}

public sealed partial class MainViewModel : ObservableObject, IAsyncDisposable
{
    private readonly AppPaths _paths;
    private readonly AppLogger _logger;
    private readonly AppSettingsStore _settingsStore;
    private readonly WireGuardConfigStore _configStore;
    private readonly OfficialDiscordDiscovery _discordDiscovery;
    private readonly WireSockTunnelController _tunnelController;
    private readonly ProtonRuntimeManager _protonRuntime;
    private readonly ProtonHelperClient _protonClient;
    private readonly ProtonOptimizationCoordinator _optimizationCoordinator;
    private readonly ProtonRoutePoolStore _routePoolStore;
    private readonly RouteFailoverMonitor _failoverMonitor;
    private readonly DispatcherTimer _healthTimer;

    private AppSettings _settings = new();
    private bool _suppressSettingsSave;

    /// <summary>
    /// Host window hook for launching the non-elevated WebView2 CAPTCHA modal when Proton returns CAPTCHA_REQUIRED.
    /// </summary>
    public Func<string, AppPaths, ProtonCaptchaSolveResult>? CaptchaPromptHandler { get; set; }

    public IReadOnlyList<CountryOption> CountryOptions { get; } =
    [
        new("", "Automático (melhor rota fora do BR)"),
        new("US", "Estados Unidos (US)"),
        new("NL", "Holanda (NL)"),
        new("JP", "Japão (JP)"),
        new("RO", "Romênia (RO)"),
        new("PL", "Polônia (PL)"),
        new("CA", "Canadá (CA)"),
        new("MX", "México (MX)")
    ];

    [ObservableProperty] private string _statusTitle = "Inativo";
    [ObservableProperty] private string _statusDetail = "Pronto para ativar o túnel WireGuard do Discord oficial.";
    [ObservableProperty] private Brush _statusAccentBrush = new SolidColorBrush(Color.FromRgb(130, 130, 140));
    [ObservableProperty] private string _actionButtonText = "Ativar Túnel";
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _isTunnelActive;
    [ObservableProperty] private string _wireSockSummary = "Verificando WireSock...";
    [ObservableProperty] private string _discordSummary = "Procurando Discord oficial...";
    [ObservableProperty] private string _configSummary = "Nenhum perfil .conf carregado";
    [ObservableProperty] private bool _canImportFromLegacyGoLive;
    [ObservableProperty] private bool _hasValidConfig;
    [ObservableProperty] private bool _hasCompatibleWireSock;
    [ObservableProperty] private string? _bannerMessage;
    [ObservableProperty] private bool _isBannerError;

    // Slice 2 — Mode & Proton state
    [ObservableProperty] private bool _isProtonMode;
    [ObservableProperty] private bool _isProtonLoggedIn;
    [ObservableProperty] private string _protonUsernameInput = string.Empty;
    [ObservableProperty] private string _protonTwoFactorCode = string.Empty;
    [ObservableProperty] private bool _needsTwoFactor;
    [ObservableProperty] private string _protonLoggedUsername = string.Empty;
    [ObservableProperty] private string _protonPlanBadge = "Plano: verificando...";
    [ObservableProperty] private ProtonPlanStatus _protonPlanStatus = ProtonPlanStatus.Unknown;
    [ObservableProperty] private CountryOption _selectedCountry;
    [ObservableProperty] private bool _protonAvoidFreeMexico;
    [ObservableProperty] private bool _protonAutoFailover = true;
    [ObservableProperty] private bool _isOptimizing;
    [ObservableProperty] private double _optimizationProgressPercent;
    [ObservableProperty] private string _optimizationProgressText = string.Empty;
    [ObservableProperty] private string _protonRouteSummary = "Nenhuma rota Proton otimizada ainda.";
    [ObservableProperty] private CatalogRouteDisplayItem? _selectedCatalogRoute;

    public ObservableCollection<string> LogLines { get; } = [];
    public ObservableCollection<CatalogRouteDisplayItem> CatalogRoutes { get; } = [];

    public bool IsCustomMode => !IsProtonMode;
    public bool IsProtonLoggedOut => !IsProtonLoggedIn;
    public bool CanToggleTunnel => !IsBusy && !IsOptimizing && (IsTunnelActive || (HasValidConfig && HasCompatibleWireSock));
    public bool CanRunProtonAction => !IsBusy && !IsOptimizing && IsProtonLoggedIn;
    public bool CanApplySelectedCatalogRoute => CanRunProtonAction && SelectedCatalogRoute is not null;
    public bool ShowFreeOnlyOptions => ProtonPlanStatus != ProtonPlanStatus.Premium;

    public MainViewModel()
    {
        _paths = AppPaths.CreateDefault();
        _logger = new AppLogger(_paths.LogsDirectory);
        _settingsStore = new AppSettingsStore(_paths, _logger);
        _configStore = new WireGuardConfigStore(_paths, _logger);
        _discordDiscovery = new OfficialDiscordDiscovery();
        _tunnelController = new WireSockTunnelController(_paths, _logger, _discordDiscovery);
        _protonRuntime = new ProtonRuntimeManager(_paths, _logger);
        _protonClient = new ProtonHelperClient(_paths, _protonRuntime, _logger);
        _optimizationCoordinator = new ProtonOptimizationCoordinator();
        _routePoolStore = new ProtonRoutePoolStore(_paths);
        _failoverMonitor = new RouteFailoverMonitor(_paths, _logger, _protonClient, _routePoolStore, _configStore, _tunnelController);

        _selectedCountry = CountryOptions[0];

        _logger.EntryLogged += OnLogEntry;
        _failoverMonitor.NoticeRaised += OnFailoverNotice;
        _failoverMonitor.RouteSwitched += OnFailoverRouteSwitched;

        _healthTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(2)
        };
        _healthTimer.Tick += (_, _) => RefreshLiveHealth();
    }

    partial void OnIsBusyChanged(bool value) => RaiseActionStates();
    partial void OnIsOptimizingChanged(bool value) => RaiseActionStates();
    partial void OnIsTunnelActiveChanged(bool value) => RaiseActionStates();
    partial void OnHasValidConfigChanged(bool value) => RaiseActionStates();
    partial void OnHasCompatibleWireSockChanged(bool value) => RaiseActionStates();
    partial void OnIsProtonLoggedInChanged(bool value)
    {
        OnPropertyChanged(nameof(IsProtonLoggedOut));
        RaiseActionStates();
    }
    partial void OnProtonPlanStatusChanged(ProtonPlanStatus value) => OnPropertyChanged(nameof(ShowFreeOnlyOptions));
    partial void OnSelectedCatalogRouteChanged(CatalogRouteDisplayItem? value) => OnPropertyChanged(nameof(CanApplySelectedCatalogRoute));

    partial void OnIsProtonModeChanged(bool value)
    {
        OnPropertyChanged(nameof(IsCustomMode));
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { VpnMode = value ? VpnMode.Proton : VpnMode.Custom });
        }
    }

    partial void OnSelectedCountryChanged(CountryOption value)
    {
        if (!_suppressSettingsSave && value is not null)
        {
            SaveSettings(_settings with { ProtonCountry = value.Code });
        }
    }

    partial void OnProtonAvoidFreeMexicoChanged(bool value)
    {
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { ProtonAvoidFreeMexico = value });
        }
    }

    partial void OnProtonAutoFailoverChanged(bool value)
    {
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { ProtonAutoFailover = value });
            if (IsTunnelActive)
            {
                if (value) _failoverMonitor.Start(_settings, ProtonPlanStatus);
                else _failoverMonitor.Stop();
            }
        }
    }

    public async Task InitializeAsync()
    {
        _logger.Info("app", "SharpLiveBypass iniciado.");
        LoadSettingsIntoViewModel();
        await RefreshEnvironmentAsync();
        await RestoreProtonSessionInBackgroundAsync();
    }

    [RelayCommand]
    private void SelectProtonMode() => IsProtonMode = true;

    [RelayCommand]
    private void SelectCustomMode() => IsProtonMode = false;

    [RelayCommand]
    public async Task RefreshEnvironmentAsync()
    {
        CanImportFromLegacyGoLive = _configStore.CanImportFromLegacyGoLiveBypass();

        var ws = await Task.Run(() => WireSockLocator.ResolveInstalled());
        HasCompatibleWireSock = ws.Found && ws.Candidate is not null;
        WireSockSummary = ws.Found && ws.Candidate is not null
            ? (ws.IsFallbackVersion
                ? $"WireSock SDK {ws.Candidate.ExecutableVersion} (fallback — recomendado 3.8.2.1+)"
                : $"WireSock SDK {ws.Candidate.ExecutableVersion} pronto")
            : "WireSock SDK não encontrado (instale o WireSock Secure Connect)";

        var installs = await Task.Run(() => _discordDiscovery.Discover());
        DiscordSummary = installs.Count > 0
            ? string.Join(", ", installs.Select(i => i.FlavourName))
            : "Nenhuma instalação local detectada (fallback Discord.exe)";

        var config = await _configStore.InspectCurrentAsync(resolveDns: false);
        HasValidConfig = config.Exists && string.IsNullOrEmpty(config.Error);
        if (!config.Exists)
        {
            ConfigSummary = CanImportFromLegacyGoLive
                ? "Nenhum .conf importado (GoLiveBypass detectado neste PC)"
                : "Nenhum perfil .conf importado";
        }
        else if (!string.IsNullOrEmpty(config.Error))
        {
            ConfigSummary = $"Perfil inválido: {config.Error}";
        }
        else
        {
            ConfigSummary = $"Endpoint {config.Endpoint} • IP {config.InterfaceAddress}";
        }

        UpdateProtonRouteSummary();
        UpdateVisualState();
    }

    public async Task LoginProtonAsync(string password)
    {
        if (IsBusy || IsOptimizing) return;

        ClearBanner();
        var user = ProtonUsernameInput.Trim();
        if (string.IsNullOrWhiteSpace(user) || string.IsNullOrEmpty(password))
        {
            ShowBanner("Informe seu usuário e senha ProtonVPN.", isError: true);
            return;
        }

        IsBusy = true;
        try
        {
            string? hvToken = null;
            for (var attempt = 0; attempt < 2; attempt++)
            {
                var result = await _protonClient.LoginAsync(
                    username: user,
                    password: password,
                    twoFactorCode: NeedsTwoFactor ? ProtonTwoFactorCode : null,
                    humanVerificationToken: hvToken);

                if (result.Success)
                {
                    var confirmedUser = result.Username ?? user;
                    IsProtonLoggedIn = true;
                    ProtonLoggedUsername = confirmedUser;
                    NeedsTwoFactor = false;
                    ProtonTwoFactorCode = string.Empty;
                    SaveSettings(_settings with { VpnMode = VpnMode.Proton, ProtonUsername = confirmedUser });
                    ShowBanner("Login ProtonVPN concluído! Agora clique em 'Otimizar melhor rota' ou escolha um servidor.", isError: false);
                    await RefreshProtonPlanAsync(confirmedUser);
                    return;
                }

                if (result.Code == ProtonLoginErrorCode.TwoFactorRequired)
                {
                    NeedsTwoFactor = true;
                    ShowBanner("Esta conta exige código 2FA (autenticador). Digite o código e clique em Entrar novamente.", isError: true);
                    return;
                }

                if (result.Code is ProtonLoginErrorCode.CaptchaRequired or ProtonLoginErrorCode.CaptchaInvalid &&
                    !string.IsNullOrWhiteSpace(result.CaptchaUrl) &&
                    CaptchaPromptHandler is not null &&
                    attempt == 0)
                {
                    ShowBanner("A Proton pediu verificação de segurança (CAPTCHA). Complete na janela aberta.", isError: false);
                    var solve = CaptchaPromptHandler(result.CaptchaUrl, _paths);
                    if (solve.Success && !string.IsNullOrWhiteSpace(solve.Token))
                    {
                        hvToken = solve.Token;
                        continue;
                    }

                    ShowBanner(solve.Message ?? "Verificação de segurança não concluída.", isError: true);
                    return;
                }

                ShowBanner(result.Message ?? "Não foi possível entrar na conta ProtonVPN.", isError: true);
                return;
            }
        }
        finally
        {
            IsBusy = false;
            UpdateVisualState();
        }
    }

    [RelayCommand]
    private void LogoutProton()
    {
        if (IsBusy) return;
        _optimizationCoordinator.CancelCurrent();
        _failoverMonitor.Stop();
        _protonClient.Logout();

        IsProtonLoggedIn = false;
        ProtonLoggedUsername = string.Empty;
        ProtonPlanStatus = ProtonPlanStatus.Unknown;
        ProtonPlanBadge = "Desconectado";
        NeedsTwoFactor = false;
        ProtonTwoFactorCode = string.Empty;
        CatalogRoutes.Clear();

        SaveSettings(_settings with { ProtonUsername = string.Empty, LastProtonRoute = null });
        UpdateProtonRouteSummary();
        ShowBanner("Sessão Proton encerrada neste computador.", isError: false);
    }

    [RelayCommand]
    private async Task OptimizeProtonRouteAsync()
    {
        if (!CanRunProtonAction) return;

        var operation = _optimizationCoordinator.TryStart();
        if (operation is null) return;

        ClearBanner();
        IsOptimizing = true;
        OptimizationProgressPercent = 5;
        OptimizationProgressText = "Iniciando triagem de rotas ProtonVPN...";

        var progress = new Progress<ProtonOptimizationProgress>(p =>
        {
            if (!_optimizationCoordinator.IsCurrent(operation)) return;
            UpdateOptimizationProgressUi(p);
        });

        try
        {
            var freeOnly = ProtonPlanStatus != ProtonPlanStatus.Premium;
            var country = SelectedCountry.Code;

            var result = await _protonClient.GenerateOptimalConfigAsync(
                username: ProtonLoggedUsername,
                countries: string.IsNullOrWhiteSpace(country) ? null : country,
                freeOnly: freeOnly,
                autoPing: true,
                avoidFreeMexico: ProtonAvoidFreeMexico,
                speedTest: true,
                progress: progress,
                cancellationToken: operation.Token);

            if (!_optimizationCoordinator.IsCurrent(operation)) return;

            if (result.Success && !string.IsNullOrWhiteSpace(result.Server) && !string.IsNullOrWhiteSpace(result.Endpoint))
            {
                var routeInfo = new ProtonMeasuredRouteInfo(
                    Server: result.Server,
                    Country: result.Country ?? string.Empty,
                    City: result.City ?? string.Empty,
                    Tier: result.Tier ?? (freeOnly ? "Free" : "Plus"),
                    Load: result.Load ?? 0,
                    Score: result.Score ?? 0,
                    PingMs: result.PingMs ?? 0,
                    Endpoint: result.Endpoint,
                    UpdatedAt: DateTimeOffset.UtcNow,
                    DownloadMbps: result.DownloadMbps,
                    UploadMbps: result.UploadMbps,
                    MeasurementVersion: ProtonOptimizationCoordinator.MeasurementCriterionVersion,
                    MeasurementUsername: ProtonLoggedUsername,
                    MeasurementCountry: country,
                    MeasurementFreeOnly: freeOnly,
                    MeasurementAutoPing: true,
                    IsManual: false);

                SaveSettings(_settings with { ProtonFreeOnly = freeOnly, LastProtonRoute = routeInfo });
                await RefreshEnvironmentAsync();

                if (IsTunnelActive)
                {
                    var reload = await _tunnelController.ReloadActiveProfileAsync();
                    if (reload.Success)
                    {
                        IsTunnelActive = true;
                        _healthTimer.Start();
                    }
                    ShowBanner(
                        reload.Success
                            ? $"Rota {result.Server} aplicada sem novo UAC (↓ {result.DownloadMbps:0.0} Mbps • ↑ {result.UploadMbps:0.0} Mbps)."
                            : $"Rota {result.Server} salva, mas a recarga ao vivo falhou: {reload.Message}",
                        isError: !reload.Success);
                }
                else
                {
                    ShowBanner(
                        $"Melhor rota encontrada: {result.Server} ({result.PingMs} ms • ↓ {result.DownloadMbps:0.0} Mbps • ↑ {result.UploadMbps:0.0} Mbps).",
                        isError: false);
                }
            }
            else
            {
                ShowBanner(result.Error ?? "Não foi possível encontrar uma rota Proton válida.", isError: true);
            }
        }
        catch (OperationCanceledException)
        {
            ShowBanner("Otimização de rota cancelada.", isError: false);
        }
        finally
        {
            _optimizationCoordinator.Finish(operation);
            IsOptimizing = false;
            OptimizationProgressPercent = 0;
            OptimizationProgressText = string.Empty;
            UpdateProtonRouteSummary();
            UpdateVisualState();
        }
    }

    [RelayCommand]
    private void CancelProtonOptimization()
    {
        if (_optimizationCoordinator.CancelCurrent())
        {
            OptimizationProgressText = "Cancelando...";
        }
    }

    [RelayCommand]
    private async Task LoadRouteCatalogAsync()
    {
        if (!CanRunProtonAction) return;

        var operation = _optimizationCoordinator.TryStart();
        if (operation is null) return;

        ClearBanner();
        IsOptimizing = true;
        OptimizationProgressPercent = 15;
        OptimizationProgressText = "Carregando catálogo de servidores Proton...";

        try
        {
            var freeOnly = ProtonPlanStatus != ProtonPlanStatus.Premium;
            var country = SelectedCountry.Code;

            var result = await _protonClient.GetRouteCatalogAsync(
                username: ProtonLoggedUsername,
                countries: string.IsNullOrWhiteSpace(country) ? null : country,
                freeOnly: freeOnly,
                measurePing: true,
                cancellationToken: operation.Token);

            if (!_optimizationCoordinator.IsCurrent(operation)) return;

            CatalogRoutes.Clear();
            if (result.Success)
            {
                var ordered = result.Routes
                    .OrderBy(r => r.PingMs ?? int.MaxValue)
                    .ThenBy(r => r.Load)
                    .Take(80);
                foreach (var r in ordered)
                {
                    CatalogRoutes.Add(new CatalogRouteDisplayItem(r.Server, r.Country, r.City, r.Tier, r.Load, r.Score, r.PingMs));
                }

                SelectedCatalogRoute = CatalogRoutes.FirstOrDefault();
                ShowBanner($"{CatalogRoutes.Count} servidores carregados. Escolha um e clique em 'Validar e usar'.", isError: false);
            }
            else
            {
                ShowBanner(result.Error ?? "Não foi possível carregar o catálogo de servidores.", isError: true);
            }
        }
        catch (OperationCanceledException)
        {
            ShowBanner("Carregamento do catálogo cancelado.", isError: false);
        }
        finally
        {
            _optimizationCoordinator.Finish(operation);
            IsOptimizing = false;
            OptimizationProgressPercent = 0;
            OptimizationProgressText = string.Empty;
        }
    }

    [RelayCommand]
    private async Task ApplySelectedCatalogRouteAsync()
    {
        if (!CanApplySelectedCatalogRoute || SelectedCatalogRoute is null) return;

        var target = SelectedCatalogRoute;
        var operation = _optimizationCoordinator.TryStart();
        if (operation is null) return;

        ClearBanner();
        IsOptimizing = true;
        OptimizationProgressPercent = 40;
        OptimizationProgressText = $"Validando rota manual {target.Server}...";

        try
        {
            var freeOnly = ProtonPlanStatus != ProtonPlanStatus.Premium;
            var result = await _protonClient.ProbeManualRouteAsync(
                username: ProtonLoggedUsername,
                serverName: target.Server,
                countries: string.IsNullOrWhiteSpace(SelectedCountry.Code) ? null : SelectedCountry.Code,
                freeOnly: freeOnly,
                autoPing: true,
                cancellationToken: operation.Token);

            if (!_optimizationCoordinator.IsCurrent(operation)) return;

            if (result.Success && !string.IsNullOrWhiteSpace(result.StagedConfFile))
            {
                _protonClient.PromoteStagedManualConfig(result.StagedConfFile);
                var routeInfo = new ProtonMeasuredRouteInfo(
                    Server: result.Server ?? target.Server,
                    Country: result.Country ?? target.Country,
                    City: result.City ?? target.City,
                    Tier: result.Tier ?? target.Tier,
                    Load: result.Load ?? target.Load,
                    Score: result.Score ?? target.Score,
                    PingMs: result.PingMs ?? (target.PingMs ?? 0),
                    Endpoint: result.Endpoint ?? string.Empty,
                    UpdatedAt: DateTimeOffset.UtcNow,
                    IsManual: true);

                SaveSettings(_settings with { LastProtonRoute = routeInfo });
                await RefreshEnvironmentAsync();

                if (IsTunnelActive)
                {
                    var reload = await _tunnelController.ReloadActiveProfileAsync();
                    if (reload.Success)
                    {
                        IsTunnelActive = true;
                        _healthTimer.Start();
                    }
                    ShowBanner(
                        reload.Success
                            ? $"Rota manual {routeInfo.Server} ({routeInfo.PingMs} ms) aplicada sem novo UAC."
                            : $"Rota {routeInfo.Server} salva, mas a recarga ao vivo falhou: {reload.Message}",
                        isError: !reload.Success);
                }
                else
                {
                    ShowBanner($"Rota manual {routeInfo.Server} validada ({routeInfo.PingMs} ms) e pronta para ativar.", isError: false);
                }
            }
            else
            {
                ShowBanner(result.Error ?? $"A rota {target.Server} não passou na validação.", isError: true);
            }
        }
        catch (OperationCanceledException)
        {
            ShowBanner("Validação da rota manual cancelada.", isError: false);
        }
        finally
        {
            _optimizationCoordinator.Finish(operation);
            IsOptimizing = false;
            OptimizationProgressPercent = 0;
            OptimizationProgressText = string.Empty;
            UpdateProtonRouteSummary();
            UpdateVisualState();
        }
    }

    [RelayCommand]
    private async Task ToggleTunnelAsync()
    {
        if (IsBusy || IsOptimizing) return;

        ClearBanner();
        IsBusy = true;

        try
        {
            if (IsTunnelActive)
            {
                _failoverMonitor.Stop();
                StatusTitle = "Desativando...";
                StatusDetail = "Encerrando o WireSock via supervisor (sem novo UAC)...";
                StatusAccentBrush = new SolidColorBrush(Color.FromRgb(230, 175, 45));

                var stopped = await _tunnelController.DeactivateAsync();
                IsTunnelActive = !stopped && _tunnelController.IsTrackedProcessAlive();
                if (!stopped)
                {
                    ShowBanner("O túnel não confirmou o encerramento em 15 s. Confira os logs.", isError: true);
                }
                else
                {
                    _healthTimer.Stop();
                }
            }
            else
            {
                StatusTitle = "Ativando...";
                StatusDetail = "Aguardando aprovação UAC e inicialização do WireSock...";
                StatusAccentBrush = new SolidColorBrush(Color.FromRgb(230, 175, 45));

                var result = await _tunnelController.ActivateAsync();
                if (result.Success)
                {
                    IsTunnelActive = true;
                    _healthTimer.Start();
                    _failoverMonitor.Start(_settings, ProtonPlanStatus);
                    ShowBanner("Túnel ativo! Se o Discord já estava aberto, reinicie o Discord para usar a nova rota.", isError: false);
                }
                else
                {
                    IsTunnelActive = false;
                    ShowBanner(result.Message ?? "Falha ao ativar o túnel.", isError: true);
                }
            }
        }
        finally
        {
            IsBusy = false;
            UpdateVisualState();
        }
    }

    [RelayCommand]
    private async Task ImportFromLegacyGoLiveAsync()
    {
        if (IsBusy) return;
        ClearBanner();
        IsBusy = true;
        try
        {
            var result = await _configStore.ImportFromLegacyGoLiveBypassAsync(resolveDns: false);
            if (result.IsValid)
            {
                ShowBanner($"Perfil copiado do GoLiveBypass para o SharpLiveBypass ({result.Endpoint}).", isError: false);
            }
            else
            {
                ShowBanner(result.Error ?? "Não foi possível importar o perfil do GoLiveBypass.", isError: true);
            }

            await RefreshEnvironmentAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private async Task BrowseConfigFileAsync()
    {
        if (IsBusy) return;

        var dialog = new OpenFileDialog
        {
            Title = "Selecionar perfil WireGuard (.conf)",
            Filter = "Arquivos WireGuard (*.conf)|*.conf|Todos os arquivos (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog() == true)
        {
            await ImportConfigFileAsync(dialog.FileName);
        }
    }

    public async Task ImportConfigFileAsync(string filePath)
    {
        if (IsBusy) return;
        ClearBanner();
        IsBusy = true;
        try
        {
            var result = await _configStore.ImportFromFileAsync(filePath, resolveDns: true);
            if (result.IsValid)
            {
                ShowBanner($"Perfil validado e salvo ({result.Endpoint}).", isError: false);
            }
            else
            {
                ShowBanner(result.Error ?? "Arquivo .conf inválido.", isError: true);
            }

            await RefreshEnvironmentAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void OpenLogsFolder()
    {
        try
        {
            Directory.CreateDirectory(_paths.LogsDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = _paths.LogsDirectory,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            ShowBanner($"Não foi possível abrir a pasta de logs: {ex.Message}", isError: true);
        }
    }

    private void LoadSettingsIntoViewModel()
    {
        _suppressSettingsSave = true;
        try
        {
            _settings = _settingsStore.Load();
            IsProtonMode = _settings.VpnMode == VpnMode.Proton;
            ProtonUsernameInput = _settings.ProtonUsername;
            ProtonAvoidFreeMexico = _settings.ProtonAvoidFreeMexico;
            ProtonAutoFailover = _settings.ProtonAutoFailover;
            SelectedCountry = CountryOptions.FirstOrDefault(c =>
                string.Equals(c.Code, _settings.ProtonCountry, StringComparison.OrdinalIgnoreCase))
                ?? CountryOptions[0];
            UpdateProtonRouteSummary();
        }
        finally
        {
            _suppressSettingsSave = false;
        }
    }

    private async Task RestoreProtonSessionInBackgroundAsync()
    {
        var username = _settings.ProtonUsername;
        if (string.IsNullOrWhiteSpace(username))
        {
            username = await _protonClient.GetSavedSessionUsernameAsync();
        }

        if (string.IsNullOrWhiteSpace(username)) return;

        var check = await _protonClient.CheckSessionAsync(username);
        if (check.Valid)
        {
            IsProtonLoggedIn = true;
            ProtonLoggedUsername = check.Username ?? username;
            ProtonUsernameInput = ProtonLoggedUsername;
            SaveSettings(_settings with { ProtonUsername = ProtonLoggedUsername });
            await RefreshProtonPlanAsync(ProtonLoggedUsername);
        }
        else if (check.Retryable)
        {
            // Keep authenticated on transient network/helper errors so saved profile stays usable.
            IsProtonLoggedIn = true;
            ProtonLoggedUsername = username;
            ProtonPlanBadge = "Plano: verificação adiada (offline)";
            _logger.Warn("proton", $"Verificação de sessão adiada ({check.Code}): {check.Error}");
        }
        else
        {
            IsProtonLoggedIn = false;
            ProtonLoggedUsername = string.Empty;
        }
    }

    private async Task RefreshProtonPlanAsync(string username)
    {
        var plan = await _protonClient.CheckPlanAsync(username);
        ProtonPlanStatus = plan.Status;
        ProtonPlanBadge = plan.Status switch
        {
            ProtonPlanStatus.Free => "Plano: Proton Free",
            ProtonPlanStatus.Premium => string.IsNullOrWhiteSpace(plan.PlanTitle) ? "Plano: Proton Premium" : $"Plano: {plan.PlanTitle}",
            _ => "Plano: não confirmado"
        };
        SaveSettings(_settings with { ProtonFreeOnly = plan.Status != ProtonPlanStatus.Premium });
    }

    private void UpdateOptimizationProgressUi(ProtonOptimizationProgress p)
    {
        switch (p.Phase)
        {
            case "ping":
                OptimizationProgressPercent = p.Total > 0 ? 10 + (30.0 * p.Tested / p.Total) : 10;
                OptimizationProgressText = p.Total > 0
                    ? $"[1/3] Testando ping ({p.Tested}/{p.Total}) {p.Server}..."
                    : "[1/3] Iniciando triagem de ping...";
                break;
            case "preparing":
                OptimizationProgressPercent = p.Total > 0 ? 40 + (25.0 * p.Tested / p.Total) : 45;
                OptimizationProgressText = p.Total > 0
                    ? $"[2/3] Validando túnel ({p.Tested}/{p.Total}) {p.Server}..."
                    : "[2/3] Validando rotas candidatas...";
                break;
            case "testing":
                OptimizationProgressPercent = p.Total > 0 ? 65 + (30.0 * p.Tested / p.Total) : 70;
                OptimizationProgressText = p.Status == "success" && p.DownloadMbps is double dl
                    ? $"[3/3] Velocidade ({p.Tested}/{p.Total}) {p.Server}: ↓ {dl:0.0} Mbps"
                    : $"[3/3] Medindo velocidade ({p.Tested}/{p.Total}) {p.Server}...";
                break;
            case "finalizing":
                OptimizationProgressPercent = 96;
                OptimizationProgressText = "Finalizando configuração WireGuard...";
                break;
        }
    }

    private void UpdateProtonRouteSummary()
    {
        var r = _settings.LastProtonRoute;
        if (r is null)
        {
            ProtonRouteSummary = "Nenhuma rota Proton gerada ainda.";
            return;
        }

        var speedPart = r.DownloadMbps is > 0 && r.UploadMbps is > 0
            ? $" • ↓ {r.DownloadMbps:0.0} / ↑ {r.UploadMbps:0.0} Mbps"
            : string.Empty;
        ProtonRouteSummary = $"{r.Server} ({r.Country}{(string.IsNullOrWhiteSpace(r.City) ? "" : $", {r.City}")}) • {r.PingMs} ms{speedPart}";
    }

    private void OnFailoverNotice(string message)
    {
        Application.Current?.Dispatcher.BeginInvoke(() => ShowBanner(message, isError: false));
    }

    private void OnFailoverRouteSwitched(ProtonRouteMetadata route)
    {
        Application.Current?.Dispatcher.BeginInvoke(async () =>
        {
            var info = new ProtonMeasuredRouteInfo(
                Server: route.Server,
                Country: route.Country,
                City: route.City,
                Tier: route.Tier,
                Load: route.Load,
                Score: route.Score,
                PingMs: route.PingMs,
                Endpoint: route.Endpoint,
                UpdatedAt: DateTimeOffset.UtcNow);
            SaveSettings(_settings with { LastProtonRoute = info });
            await RefreshEnvironmentAsync();
        });
    }

    private void SaveSettings(AppSettings updated)
    {
        _settings = updated;
        _settingsStore.Save(updated);
    }

    private void RefreshLiveHealth()
    {
        if (!IsTunnelActive)
        {
            _healthTimer.Stop();
            return;
        }

        if (_tunnelController.State == TunnelState.Reloading)
        {
            StatusDetail = "Trocando rota no WireSock (sem novo UAC)...";
            return;
        }

        if (!_tunnelController.IsTrackedProcessAlive())
        {
            IsTunnelActive = false;
            _healthTimer.Stop();
            _failoverMonitor.Stop();
            _logger.Warn("wiresock", "O processo WireSock encerrou inesperadamente.");
            ShowBanner("O túnel WireSock foi encerrado inesperadamente. Verifique os logs.", isError: true);
            UpdateVisualState();
            return;
        }

        var health = _tunnelController.ReadLiveHealth();
        if (health.LastHandshakeResponseAgoSeconds is double hsAgo)
        {
            StatusDetail = $"Handshake confirmado há {Math.Round(hsAgo)} s • Keepalives OK: {health.KeepaliveOkCount}";
        }
        else if (health.TunnelStartedAgoSeconds is double startedAgo)
        {
            StatusDetail = $"Túnel iniciado há {Math.Round(startedAgo)} s • Aguardando primeiro handshake do Discord...";
        }
        else
        {
            StatusDetail = $"WireSock ativo (PID {_tunnelController.ActiveWireSockPid})";
        }
    }

    private void UpdateVisualState()
    {
        if (IsBusy) return;

        if (IsTunnelActive)
        {
            StatusTitle = "Túnel Ativo";
            ActionButtonText = "Desativar Túnel";
            StatusAccentBrush = new SolidColorBrush(Color.FromRgb(46, 184, 92));
            RefreshLiveHealth();
        }
        else
        {
            StatusTitle = "Inativo";
            ActionButtonText = "Ativar Túnel";
            StatusAccentBrush = new SolidColorBrush(Color.FromRgb(130, 130, 140));
            StatusDetail = !HasCompatibleWireSock
                ? "WireSock SDK não detectado neste PC."
                : !HasValidConfig
                    ? "Configure sua conta Proton ou importe um arquivo .conf para começar."
                    : "Pronto para ativar o túnel WireGuard apenas para o Discord oficial.";
        }
    }

    private void RaiseActionStates()
    {
        OnPropertyChanged(nameof(CanToggleTunnel));
        OnPropertyChanged(nameof(CanRunProtonAction));
        OnPropertyChanged(nameof(CanApplySelectedCatalogRoute));
    }

    private void ShowBanner(string message, bool isError)
    {
        BannerMessage = message;
        IsBannerError = isError;
    }

    private void ClearBanner()
    {
        BannerMessage = null;
        IsBannerError = false;
    }

    private void OnLogEntry(LogEntry entry)
    {
        var formatted = $"{entry.Timestamp:HH:mm:ss} [{entry.Level}] [{entry.Category}] {entry.Message}";
        Application.Current?.Dispatcher.BeginInvoke(() =>
        {
            LogLines.Add(formatted);
            while (LogLines.Count > 120)
            {
                LogLines.RemoveAt(0);
            }
        });
    }

    public async ValueTask DisposeAsync()
    {
        _healthTimer.Stop();
        _optimizationCoordinator.CancelCurrent();
        await _failoverMonitor.DisposeAsync();
        _logger.EntryLogged -= OnLogEntry;
        _failoverMonitor.NoticeRaised -= OnFailoverNotice;
        _failoverMonitor.RouteSwitched -= OnFailoverRouteSwitched;
        await _tunnelController.DisposeAsync();
    }
}
