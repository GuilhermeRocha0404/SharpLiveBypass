using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using SharpLiveBypass.App.Services;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.Discord;
using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.Proton;
using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.SystemIntegration;
using SharpLiveBypass.Core.Updates;
using SharpLiveBypass.Core.WireGuard;
using SharpLiveBypass.Core.WireSock;
using Velopack;

namespace SharpLiveBypass.App.ViewModels;

public sealed record CountryOption(string Code, string Label)
{
    public override string ToString() => Label;
}

public sealed record UpdateChannelOption(UpdateChannel Channel, string Label)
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
    private readonly DiscordProcessManager _discordProcessManager;
    private readonly WireSockTunnelController _tunnelController;
    private readonly WireSockInstaller _wireSockInstaller;
    private readonly ProtonRuntimeManager _protonRuntime;
    private readonly ProtonHelperClient _protonClient;
    private readonly ProtonOptimizationCoordinator _optimizationCoordinator;
    private readonly ProtonRoutePoolStore _routePoolStore;
    private readonly RouteFailoverMonitor _failoverMonitor;
    private readonly WindowsStartupManager _startupManager;
    private readonly StartupRestoreCoordinator _startupRestoreCoordinator;
    private readonly AppUpdateService _updateService;
    private readonly DispatcherTimer _healthTimer;

    private AppSettings _settings = new();
    private bool _suppressSettingsSave;
    private bool _isWireSockFallbackVersion;
    private UpdateInfo? _pendingUpdateInfo;
    private IReadOnlyList<DiscordInstallation> _detectedDiscordInstalls = [];

    /// <summary>
    /// Host window hook for launching the non-elevated WebView2 CAPTCHA modal when Proton returns CAPTCHA_REQUIRED.
    /// </summary>
    public Func<string, AppPaths, ProtonCaptchaSolveResult>? CaptchaPromptHandler { get; set; }

    public Action? ShowWindowRequested { get; set; }
    public Action? ExitApplicationRequested { get; set; }

    public IReadOnlyList<UpdateChannelOption> UpdateChannelOptions { get; } =
    [
        new(UpdateChannel.Stable, UpdateChannelPolicy.GetChannelDisplayName(UpdateChannel.Stable)),
        new(UpdateChannel.Beta, UpdateChannelPolicy.GetChannelDisplayName(UpdateChannel.Beta))
    ];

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
    [ObservableProperty] private string _statusDetail = "Pronto para ativar o túnel WireGuard do Discord.";
    [ObservableProperty] private Brush _statusAccentBrush = new SolidColorBrush(Color.FromRgb(130, 130, 140));
    [ObservableProperty] private string _actionButtonText = "Ativar Túnel";
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _isTunnelActive;
    [ObservableProperty] private string _wireSockSummary = "Verificando WireSock...";
    [ObservableProperty] private string _discordSummary = "Procurando Discord...";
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
    [ObservableProperty] private string _activeRouteServerName = "Nenhuma rota selecionada";
    [ObservableProperty] private string _activeRoutePingBadge = string.Empty;
    [ObservableProperty] private string _activeRouteLoadBadge = string.Empty;
    [ObservableProperty] private string _activeRouteSpeedBadge = string.Empty;
    [ObservableProperty] private bool _hasActiveRouteMetrics;

    // Slice 3 — Tray, Autostart, WireSock Installer, Velopack Updates & Modal Overlay
    [ObservableProperty] private bool _isSettingsOpen;
    [ObservableProperty] private string _trayTooltip = "SharpLiveBypass — Inativo";
    [ObservableProperty] private string _versionMetaLine = $"GO LIVE · BRASIL · V{AppUpdateService.GetCurrentVersionDisplay().ToUpperInvariant()}";
    [ObservableProperty] private string _heroHeading = "Proteja sua conexão";
    [ObservableProperty] private string _heroButtonLabel = "▶  Ativar Bypass";
    [ObservableProperty] private bool _startWithWindows;
    [ObservableProperty] private bool _minimizeToTrayOnClose = true;
    [ObservableProperty] private bool _autoRelaunchDiscord = true;
    [ObservableProperty] private bool _restoreTunnelOnStartup;
    [ObservableProperty] private UpdateChannelOption _selectedUpdateChannel;
    [ObservableProperty] private string _currentVersionDisplay = $"Versão atual: v{AppUpdateService.GetCurrentVersionDisplay()}";
    [ObservableProperty] private string _updateStatusText = "Clique em 'Verificar atualizações' para consultar o GitHub.";
    [ObservableProperty] private bool _isCheckingUpdates;
    [ObservableProperty] private bool _isInstallingWireSock;
    [ObservableProperty] private string _wireSockInstallProgressText = string.Empty;
    [ObservableProperty] private bool _showInstallWireSockButton;
    [ObservableProperty] private string _installWireSockButtonText = "Instalar WireSock SDK 3.8.2.1";

    public ObservableCollection<string> LogLines { get; } = [];
    public ObservableCollection<CatalogRouteDisplayItem> CatalogRoutes { get; } = [];

    public bool IsCustomMode => !IsProtonMode;
    public string ProtonTabTag => IsProtonMode ? "Active" : string.Empty;
    public string CustomTabTag => IsCustomMode ? "Active" : string.Empty;
    public bool IsProtonLoggedOut => !IsProtonLoggedIn;
    public bool CanToggleTunnel => !IsBusy && !IsOptimizing && !IsInstallingWireSock && (IsTunnelActive || (HasValidConfig && HasCompatibleWireSock));
    public bool CanRunProtonAction => !IsBusy && !IsOptimizing && !IsInstallingWireSock && IsProtonLoggedIn;
    public bool CanApplySelectedCatalogRoute => CanRunProtonAction && SelectedCatalogRoute is not null;
    public bool ShowFreeOnlyOptions => ProtonPlanStatus != ProtonPlanStatus.Premium;
    public bool CanInstallWireSock => !IsBusy && !IsOptimizing && !IsInstallingWireSock && !IsTunnelActive;
    public bool CanCheckUpdates => !IsCheckingUpdates && !IsBusy;
    public bool CanApplyUpdate => _pendingUpdateInfo is not null && !IsCheckingUpdates && !IsBusy;

    public MainViewModel()
    {
        _paths = AppPaths.CreateDefault();
        _logger = new AppLogger(_paths.LogsDirectory);
        _settingsStore = new AppSettingsStore(_paths, _logger);
        _configStore = new WireGuardConfigStore(_paths, _logger);
        _discordDiscovery = new OfficialDiscordDiscovery();
        _discordProcessManager = new DiscordProcessManager(_logger);
        _tunnelController = new WireSockTunnelController(_paths, _logger, _discordDiscovery);
        _wireSockInstaller = new WireSockInstaller(_paths, _logger);
        _protonRuntime = new ProtonRuntimeManager(_paths, _logger);
        _protonClient = new ProtonHelperClient(_paths, _protonRuntime, _logger);
        _optimizationCoordinator = new ProtonOptimizationCoordinator();
        _routePoolStore = new ProtonRoutePoolStore(_paths);
        _failoverMonitor = new RouteFailoverMonitor(_paths, _logger, _protonClient, _routePoolStore, _configStore, _tunnelController);
        _startupManager = new WindowsStartupManager(logger: _logger);
        _startupRestoreCoordinator = new StartupRestoreCoordinator();
        _updateService = new AppUpdateService(_logger);

        _selectedCountry = CountryOptions[0];
        _selectedUpdateChannel = UpdateChannelOptions[0];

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
    partial void OnIsCheckingUpdatesChanged(bool value) => RaiseActionStates();
    partial void OnIsInstallingWireSockChanged(bool value) => RaiseActionStates();
    partial void OnIsProtonLoggedInChanged(bool value)
    {
        OnPropertyChanged(nameof(IsProtonLoggedOut));
        RaiseActionStates();
    }
    partial void OnProtonPlanStatusChanged(ProtonPlanStatus value) => OnPropertyChanged(nameof(ShowFreeOnlyOptions));
    partial void OnSelectedCatalogRouteChanged(CatalogRouteDisplayItem? value) => OnPropertyChanged(nameof(CanApplySelectedCatalogRoute));

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (_suppressSettingsSave) return;

        var result = _startupManager.SetEnabled(value);
        if (!result.Success)
        {
            _suppressSettingsSave = true;
            try
            {
                StartWithWindows = result.Enabled;
            }
            finally
            {
                _suppressSettingsSave = false;
            }

            ShowBanner(result.Error ?? "Não foi possível alterar a inicialização com o Windows.", isError: true);
        }
        else
        {
            ShowBanner(
                value
                    ? "SharpLiveBypass configurado para iniciar com o Windows (minimizado na bandeja)."
                    : "Inicialização automática com o Windows desativada.",
                isError: false);
        }
    }

    partial void OnMinimizeToTrayOnCloseChanged(bool value)
    {
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { MinimizeToTrayOnClose = value });
        }
    }

    partial void OnAutoRelaunchDiscordChanged(bool value)
    {
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { AutoRelaunchDiscord = value });
        }
    }

    partial void OnRestoreTunnelOnStartupChanged(bool value)
    {
        if (!_suppressSettingsSave)
        {
            SaveSettings(_settings with { RestoreTunnelOnStartup = value });
        }
    }

    partial void OnSelectedUpdateChannelChanged(UpdateChannelOption value)
    {
        if (!_suppressSettingsSave && value is not null)
        {
            _pendingUpdateInfo = null;
            OnPropertyChanged(nameof(CanApplyUpdate));
            SaveSettings(_settings with { UpdateChannel = value.Channel });
            UpdateStatusText = $"Canal alterado para {value.Label}. Clique em 'Verificar atualizações'.";
        }
    }

    partial void OnIsProtonModeChanged(bool value)
    {
        OnPropertyChanged(nameof(IsCustomMode));
        OnPropertyChanged(nameof(ProtonTabTag));
        OnPropertyChanged(nameof(CustomTabTag));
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

    public async Task InitializeAsync(bool startedHidden = false)
    {
        _logger.Info("app", startedHidden ? "SharpLiveBypass iniciado em modo bandeja (--hidden)." : "SharpLiveBypass iniciado.");
        LoadSettingsIntoViewModel();
        _startupManager.SyncExecutablePathIfEnabled();
        await RefreshEnvironmentAsync();
        await RestoreProtonSessionInBackgroundAsync();

        if (startedHidden && _settings.RestoreTunnelOnStartup)
        {
            await RunStartupRestoreAsync();
        }
    }

    [RelayCommand]
    private void OpenSettings() => IsSettingsOpen = true;

    [RelayCommand]
    private void CloseSettings() => IsSettingsOpen = false;

    [RelayCommand]
    private void ShowWindow() => ShowWindowRequested?.Invoke();

    [RelayCommand]
    private void ExitApplication() => ExitApplicationRequested?.Invoke();

    [RelayCommand]
    private async Task RelaunchDiscordAsync()
    {
        if (IsBusy) return;
        ClearBanner();
        var installs = _detectedDiscordInstalls.Count > 0
            ? _detectedDiscordInstalls
            : await Task.Run(() => _discordDiscovery.Discover());
        var result = await _discordProcessManager.RelaunchOfficialDiscordAsync(installs, relaunchIfNotRunning: true);
        ShowBanner(result.Message, isError: !result.Success);
    }

    [RelayCommand]
    private async Task InstallWireSockAsync()
    {
        if (!CanInstallWireSock) return;

        ClearBanner();
        IsInstallingWireSock = true;
        WireSockInstallProgressText = "Preparando instalação oficial do WireSock SDK 3.8.2.1...";

        var progress = new Progress<WireSockInstallProgress>(p =>
        {
            WireSockInstallProgressText = p.Message;
        });

        try
        {
            var outcome = await _wireSockInstaller.InstallOrUpdateAsync(progress);
            ShowBanner(
                outcome.Message,
                isError: outcome.Status is WireSockInstallOutcomeStatus.Failed or WireSockInstallOutcomeStatus.ForeignLocationBlocked);
            await RefreshEnvironmentAsync();
        }
        finally
        {
            IsInstallingWireSock = false;
            WireSockInstallProgressText = string.Empty;
        }
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (!CanCheckUpdates) return;

        IsCheckingUpdates = true;
        _pendingUpdateInfo = null;
        OnPropertyChanged(nameof(CanApplyUpdate));
        UpdateStatusText = "Verificando atualizações em GuilhermeRocha0404/SharpLiveBypass...";

        try
        {
            var result = await _updateService.CheckForUpdatesAsync(SelectedUpdateChannel.Channel);
            CurrentVersionDisplay = $"Versão atual: v{result.CurrentVersion}";
            UpdateStatusText = result.Message;
            _pendingUpdateInfo = result.UpdateInfo;
            OnPropertyChanged(nameof(CanApplyUpdate));
        }
        finally
        {
            IsCheckingUpdates = false;
        }
    }

    [RelayCommand]
    private async Task ApplyUpdateAsync()
    {
        if (!CanApplyUpdate || _pendingUpdateInfo is null) return;

        IsCheckingUpdates = true;
        UpdateStatusText = "Baixando atualização...";

        try
        {
            var (success, message) = await _updateService.DownloadAndApplyAsync(
                SelectedUpdateChannel.Channel,
                _pendingUpdateInfo,
                beforeRestartAsync: async () => await DisposeAsync(),
                progress: pct => Application.Current?.Dispatcher.BeginInvoke(() =>
                    UpdateStatusText = $"Baixando atualização... {pct}%"));

            UpdateStatusText = message;
            if (!success)
            {
                ShowBanner(message, isError: true);
            }
        }
        finally
        {
            IsCheckingUpdates = false;
        }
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
        _isWireSockFallbackVersion = ws.Found && ws.IsFallbackVersion;
        ShowInstallWireSockButton = !HasCompatibleWireSock || _isWireSockFallbackVersion;
        InstallWireSockButtonText = _isWireSockFallbackVersion
            ? "Atualizar para WireSock SDK 3.8.2.1"
            : "Instalar WireSock SDK 3.8.2.1";
        WireSockSummary = ws.Found && ws.Candidate is not null
            ? (ws.IsFallbackVersion
                ? $"WireSock SDK {ws.Candidate.ExecutableVersion} (fallback — recomendado 3.8.2.1+)"
                : $"WireSock SDK {ws.Candidate.ExecutableVersion} pronto")
            : "WireSock SDK não encontrado (instale o WireSock Secure Connect)";

        var installs = await Task.Run(() => _discordDiscovery.Discover());
        _detectedDiscordInstalls = installs;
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

                    if (AutoRelaunchDiscord && DiscordProcessManager.IsAnyOfficialDiscordRunning())
                    {
                        var relaunch = await _discordProcessManager.RelaunchOfficialDiscordAsync(
                            _detectedDiscordInstalls,
                            relaunchIfNotRunning: false);
                        ShowBanner(
                            relaunch.Success
                                ? $"Túnel ativo! {relaunch.Message}"
                                : $"Túnel ativo, mas não foi possível reiniciar o Discord: {relaunch.Message}",
                            isError: false);
                    }
                    else
                    {
                        ShowBanner("Túnel ativo! Se o Discord já estava aberto, reinicie o Discord para usar a nova rota.", isError: false);
                    }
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
            MinimizeToTrayOnClose = _settings.MinimizeToTrayOnClose;
            AutoRelaunchDiscord = _settings.AutoRelaunchDiscord;
            RestoreTunnelOnStartup = _settings.RestoreTunnelOnStartup;
            SelectedUpdateChannel = UpdateChannelOptions.FirstOrDefault(o => o.Channel == _settings.UpdateChannel)
                ?? UpdateChannelOptions[0];
            StartWithWindows = _startupManager.IsEnabled();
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
            ActiveRouteServerName = "Nenhuma rota selecionada";
            ActiveRoutePingBadge = string.Empty;
            ActiveRouteLoadBadge = string.Empty;
            ActiveRouteSpeedBadge = string.Empty;
            HasActiveRouteMetrics = false;
            return;
        }

        var speedPart = r.DownloadMbps is > 0 && r.UploadMbps is > 0
            ? $" • ↓ {r.DownloadMbps:0.0} / ↑ {r.UploadMbps:0.0} Mbps"
            : string.Empty;
        ProtonRouteSummary = $"{r.Server} ({r.Country}{(string.IsNullOrWhiteSpace(r.City) ? "" : $", {r.City}")}) • {r.PingMs} ms{speedPart}";

        ActiveRouteServerName = r.Server;
        ActiveRoutePingBadge = r.PingMs > 0 ? $"{r.PingMs} ms" : string.Empty;
        ActiveRouteLoadBadge = r.Load > 0 ? $"{r.Load}% carga" : string.Empty;
        ActiveRouteSpeedBadge = r.DownloadMbps is > 0 ? $"↓ {r.DownloadMbps:0.0} Mbps" : string.Empty;
        HasActiveRouteMetrics = true;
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
            HeroHeading = "Conexão protegida";
            ActionButtonText = "Desativar Túnel";
            HeroButtonLabel = "■  Desativar Bypass";
            TrayTooltip = "SharpLiveBypass — Túnel Ativo";
            StatusAccentBrush = new SolidColorBrush(Color.FromRgb(46, 184, 92));
            RefreshLiveHealth();
        }
        else
        {
            StatusTitle = "Inativo";
            HeroHeading = "Proteja sua conexão";
            ActionButtonText = "Ativar Túnel";
            HeroButtonLabel = "▶  Ativar Bypass";
            TrayTooltip = "SharpLiveBypass — Inativo";
            StatusAccentBrush = new SolidColorBrush(Color.FromRgb(130, 130, 140));
            StatusDetail = !HasCompatibleWireSock
                ? "WireSock SDK não detectado. Abra Configurações (⚙) para instalar."
                : !HasValidConfig
                    ? "Escolha uma rota Proton ou importe um arquivo .conf ao lado."
                    : "Libere o Go Live no Discord usando a rota escolhida ao lado.";
        }
    }

    private async Task RunStartupRestoreAsync()
    {
        var callbacks = new StartupRestoreCallbacks(
            IsTunnelAlreadyActive: () => IsTunnelActive,
            HasValidSavedConfig: () => HasValidConfig && HasCompatibleWireSock,
            CanReuseMeasuredProtonProfile: () => ProtonOptimizationCoordinator.CanReuseMeasuredProfile(
                _paths,
                _settings.LastProtonRoute,
                ProtonLoggedUsername,
                SelectedCountry.Code,
                ProtonPlanStatus != ProtonPlanStatus.Premium,
                autoPing: true,
                avoidFreeMexico: ProtonAvoidFreeMexico),
            TryOptimizeProtonAsync: async ct =>
            {
                await OptimizeProtonRouteAsync();
                return HasValidConfig;
            },
            ActivateTunnelAsync: async ct =>
            {
                var activation = await _tunnelController.ActivateAsync(ct);
                if (activation.Success)
                {
                    IsTunnelActive = true;
                    _healthTimer.Start();
                    _failoverMonitor.Start(_settings, ProtonPlanStatus);

                    if (AutoRelaunchDiscord && DiscordProcessManager.IsAnyOfficialDiscordRunning())
                    {
                        await _discordProcessManager.RelaunchOfficialDiscordAsync(
                            _detectedDiscordInstalls,
                            relaunchIfNotRunning: false,
                            cancellationToken: ct);
                    }

                    UpdateVisualState();
                    return (true, false, null);
                }

                var cancelled = string.Equals(activation.ErrorCode, "UAC_CANCELLED", StringComparison.OrdinalIgnoreCase);
                return (false, cancelled, activation.Message);
            });

        var result = await _startupRestoreCoordinator.ExecuteAsync(
            startedHidden: true,
            settings: _settings,
            isProtonLoggedIn: IsProtonLoggedIn,
            callbacks: callbacks);

        _logger.Info("startup", $"StartupRestore finalizado com estado {result.Status}: {result.Message}");
        if (!string.IsNullOrWhiteSpace(result.Message) && result.Status != StartupRestoreStatus.Skipped)
        {
            ShowBanner(result.Message, isError: result.Status == StartupRestoreStatus.Failed);
        }
    }

    private void RaiseActionStates()
    {
        OnPropertyChanged(nameof(CanToggleTunnel));
        OnPropertyChanged(nameof(CanRunProtonAction));
        OnPropertyChanged(nameof(CanApplySelectedCatalogRoute));
        OnPropertyChanged(nameof(CanInstallWireSock));
        OnPropertyChanged(nameof(CanCheckUpdates));
        OnPropertyChanged(nameof(CanApplyUpdate));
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
