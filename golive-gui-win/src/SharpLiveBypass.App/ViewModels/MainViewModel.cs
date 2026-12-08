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
using SharpLiveBypass.Core.WireGuard;
using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IAsyncDisposable
{
    private readonly AppPaths _paths;
    private readonly AppLogger _logger;
    private readonly WireGuardConfigStore _configStore;
    private readonly OfficialDiscordDiscovery _discordDiscovery;
    private readonly WireSockTunnelController _tunnelController;
    private readonly DispatcherTimer _healthTimer;

    [ObservableProperty]
    private string _statusTitle = "Inativo";

    [ObservableProperty]
    private string _statusDetail = "Pronto para ativar o túnel WireGuard do Discord oficial.";

    [ObservableProperty]
    private Brush _statusAccentBrush = new SolidColorBrush(Color.FromRgb(130, 130, 140));

    [ObservableProperty]
    private string _actionButtonText = "Ativar Túnel";

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private bool _isTunnelActive;

    [ObservableProperty]
    private string _wireSockSummary = "Verificando WireSock...";

    [ObservableProperty]
    private string _discordSummary = "Procurando Discord oficial...";

    [ObservableProperty]
    private string _configSummary = "Nenhum perfil .conf carregado";

    [ObservableProperty]
    private bool _canImportFromLegacyGoLive;

    [ObservableProperty]
    private bool _hasValidConfig;

    [ObservableProperty]
    private bool _hasCompatibleWireSock;

    [ObservableProperty]
    private string? _bannerMessage;

    [ObservableProperty]
    private bool _isBannerError;

    public ObservableCollection<string> LogLines { get; } = [];

    public bool CanToggleTunnel => !IsBusy && (IsTunnelActive || (HasValidConfig && HasCompatibleWireSock));

    public MainViewModel()
    {
        _paths = AppPaths.CreateDefault();
        _logger = new AppLogger(_paths.LogsDirectory);
        _configStore = new WireGuardConfigStore(_paths, _logger);
        _discordDiscovery = new OfficialDiscordDiscovery();
        _tunnelController = new WireSockTunnelController(_paths, _logger, _discordDiscovery);

        _logger.EntryLogged += OnLogEntry;

        _healthTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(2)
        };
        _healthTimer.Tick += (_, _) => RefreshLiveHealth();
    }

    partial void OnIsBusyChanged(bool value) => OnPropertyChanged(nameof(CanToggleTunnel));
    partial void OnIsTunnelActiveChanged(bool value) => OnPropertyChanged(nameof(CanToggleTunnel));
    partial void OnHasValidConfigChanged(bool value) => OnPropertyChanged(nameof(CanToggleTunnel));
    partial void OnHasCompatibleWireSockChanged(bool value) => OnPropertyChanged(nameof(CanToggleTunnel));

    public async Task InitializeAsync()
    {
        _logger.Info("app", "SharpLiveBypass iniciado.");
        await RefreshEnvironmentAsync();
    }

    [RelayCommand]
    public async Task RefreshEnvironmentAsync()
    {
        CanImportFromLegacyGoLive = _configStore.CanImportFromLegacyGoLiveBypass();

        // 1. WireSock check (native, no PowerShell)
        var ws = await Task.Run(() => WireSockLocator.ResolveInstalled());
        HasCompatibleWireSock = ws.Found && ws.Candidate is not null;
        WireSockSummary = ws.Found && ws.Candidate is not null
            ? (ws.IsFallbackVersion
                ? $"WireSock SDK {ws.Candidate.ExecutableVersion} (fallback — recomendado 3.8.2.1+)"
                : $"WireSock SDK {ws.Candidate.ExecutableVersion} pronto")
            : "WireSock SDK não encontrado (instale o WireSock Secure Connect)";

        // 2. Official Discord discovery (native, no PowerShell)
        var installs = await Task.Run(() => _discordDiscovery.Discover());
        DiscordSummary = installs.Count > 0
            ? string.Join(", ", installs.Select(i => i.FlavourName))
            : "Nenhuma instalação local detectada (fallback Discord.exe)";

        // 3. Current isolated WireGuard config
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

        UpdateVisualState();
    }

    [RelayCommand]
    private async Task ToggleTunnelAsync()
    {
        if (IsBusy) return;

        ClearBanner();
        IsBusy = true;

        try
        {
            if (IsTunnelActive)
            {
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

    private void RefreshLiveHealth()
    {
        if (!IsTunnelActive)
        {
            _healthTimer.Stop();
            return;
        }

        if (!_tunnelController.IsTrackedProcessAlive())
        {
            IsTunnelActive = false;
            _healthTimer.Stop();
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
                    ? "Importe um arquivo .conf (ou copie o do GoLiveBypass) para começar."
                    : "Pronto para ativar o túnel WireGuard apenas para o Discord oficial.";
        }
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
        _logger.EntryLogged -= OnLogEntry;
        await _tunnelController.DisposeAsync();
    }
}
