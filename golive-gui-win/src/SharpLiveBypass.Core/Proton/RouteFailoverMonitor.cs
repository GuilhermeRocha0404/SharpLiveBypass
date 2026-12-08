using System.Diagnostics;
using SharpLiveBypass.Core.Logging;
using SharpLiveBypass.Core.Settings;
using SharpLiveBypass.Core.WireGuard;
using SharpLiveBypass.Core.WireSock;

namespace SharpLiveBypass.Core.Proton;

/// <summary>
/// Monitors an active Proton Free tunnel every 3 seconds and automatically switches to a
/// reserve route in proton-route-pool via zero-UAC supervisor reload when the peer stops responding.
/// </summary>
public sealed class RouteFailoverMonitor : IAsyncDisposable
{
    private static readonly string[] OfficialDiscordProcessNames = ["Discord", "DiscordPTB", "DiscordCanary"];

    private readonly AppPaths _paths;
    private readonly AppLogger _logger;
    private readonly ProtonHelperClient _protonClient;
    private readonly ProtonRoutePoolStore _poolStore;
    private readonly WireGuardConfigStore _configStore;
    private readonly WireSockTunnelController _tunnelController;
    private readonly FailoverHealthTracker _tracker = new();

    private CancellationTokenSource? _cts;
    private Task? _loopTask;
    private int _generation;

    public event Action<string>? NoticeRaised;
    public event Action<ProtonRouteMetadata>? RouteSwitched;

    public RouteFailoverMonitor(
        AppPaths paths,
        AppLogger logger,
        ProtonHelperClient protonClient,
        ProtonRoutePoolStore poolStore,
        WireGuardConfigStore configStore,
        WireSockTunnelController tunnelController)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _protonClient = protonClient ?? throw new ArgumentNullException(nameof(protonClient));
        _poolStore = poolStore ?? throw new ArgumentNullException(nameof(poolStore));
        _configStore = configStore ?? throw new ArgumentNullException(nameof(configStore));
        _tunnelController = tunnelController ?? throw new ArgumentNullException(nameof(tunnelController));
    }

    public void Start(AppSettings settings, ProtonPlanStatus planStatus)
    {
        Stop();

        if (settings.VpnMode != VpnMode.Proton ||
            !settings.ProtonAutoFailover ||
            !settings.ProtonFreeOnly ||
            planStatus != ProtonPlanStatus.Free ||
            string.IsNullOrWhiteSpace(settings.ProtonUsername))
        {
            return;
        }

        var gen = Interlocked.Increment(ref _generation);
        var cts = new CancellationTokenSource();
        _cts = cts;
        _tracker.Reset();

        _logger.Info("proton", "Monitor de failover automático iniciado para rota Proton Free.");
        _loopTask = Task.Run(() => RunLoopAsync(gen, settings, cts.Token), cts.Token);
    }

    public void Stop()
    {
        Interlocked.Increment(ref _generation);
        var cts = Interlocked.Exchange(ref _cts, null);
        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    private async Task RunLoopAsync(int generation, AppSettings settings, CancellationToken ct)
    {
        try
        {
            await EnsureReservePoolAsync(generation, settings, forceRenew: false, ct).ConfigureAwait(false);

            using var timer = new PeriodicTimer(FailoverHealthTracker.DefaultSampleInterval);
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (generation != Volatile.Read(ref _generation)) return;

                if (_tunnelController.State == TunnelState.Reloading)
                {
                    continue;
                }

                var sample = new FailoverHealthSample(
                    DiscordRunning: IsAnyOfficialDiscordRunning(),
                    TunnelActive: _tunnelController.IsTrackedProcessAlive(),
                    WireSockLog: _tunnelController.ReadLiveHealth());

                var health = FailoverHealthTracker.Classify(sample);
                var observation = _tracker.Observe(health);

                if (observation.Trigger)
                {
                    await PerformFailoverAsync(generation, settings, ct).ConfigureAwait(false);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (Exception ex)
        {
            _logger.Warn("proton", $"Erro no monitor de failover: {ex.Message}");
        }
    }

    private async Task EnsureReservePoolAsync(int generation, AppSettings settings, bool forceRenew, CancellationToken ct)
    {
        if (generation != Volatile.Read(ref _generation)) return;

        var now = DateTimeOffset.UtcNow;
        var manifest = _poolStore.Load();
        var matches = ProtonRoutePoolStore.MatchesFilter(
            manifest,
            settings.ProtonUsername,
            settings.ProtonCountry,
            settings.ProtonFreeOnly,
            settings.ProtonAutoPing);

        if (!forceRenew && matches && manifest is not null)
        {
            var usableCount = manifest.Reserves.Count(r =>
                ProtonRoutePoolStore.IsCandidateUsable(r, now) &&
                ProtonRoutePoolStore.SafeRoutePoolPath(_paths.ProtonRoutePoolDirectory, r.ConfFile) is string p &&
                File.Exists(p) &&
                !manifest.Quarantined.Contains(r.Server, StringComparer.OrdinalIgnoreCase));
            if (usableCount > 0)
            {
                return;
            }
        }

        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(settings.LastProtonRoute?.Server))
        {
            excluded.Add(settings.LastProtonRoute.Server);
        }

        if (manifest is not null)
        {
            foreach (var q in manifest.Quarantined) excluded.Add(q);
        }

        var result = await _protonClient.GenerateRoutePoolAsync(
            username: settings.ProtonUsername,
            size: ProtonRoutePoolStore.ReserveCount,
            countries: settings.ProtonCountry,
            freeOnly: true,
            avoidFreeMexico: settings.ProtonAvoidFreeMexico,
            excludeServers: excluded,
            cancellationToken: ct).ConfigureAwait(false);

        if (generation != Volatile.Read(ref _generation) || !result.Success || result.StagingDirectory is null || result.Routes is null)
        {
            return;
        }

        var promoted = _poolStore.PromoteStagedReserves(result.StagingDirectory, result.Routes);
        if (promoted.Count == 0) return;

        var updatedManifest = new ProtonRoutePoolManifest(
            Version: ProtonRoutePoolStore.PoolVersion,
            Username: ProtonRoutePoolStore.NormalizeUsername(settings.ProtonUsername),
            Country: settings.ProtonCountry,
            FreeOnly: true,
            AutoPing: settings.ProtonAutoPing,
            CreatedAt: now,
            Active: manifest?.Active,
            Reserves: promoted,
            Quarantined: manifest?.Quarantined ?? Array.Empty<string>(),
            RenewalUsed: forceRenew || (manifest?.RenewalUsed ?? false));

        _poolStore.Save(updatedManifest);
        _logger.Info("proton", $"Pool de failover preparado com {promoted.Count} rotas reserva.");
    }

    private async Task PerformFailoverAsync(int generation, AppSettings settings, CancellationToken ct)
    {
        if (generation != Volatile.Read(ref _generation)) return;

        var now = DateTimeOffset.UtcNow;
        var manifest = _poolStore.Load();
        if (manifest is null)
        {
            NoticeRaised?.Invoke("A rota Proton atual parou de responder, mas não há rotas reserva disponíveis.");
            _tracker.Reset();
            return;
        }

        var quarantined = manifest.Quarantined.ToList();
        var currentServer = manifest.Active?.Server ?? settings.LastProtonRoute?.Server;
        if (!string.IsNullOrWhiteSpace(currentServer) && !quarantined.Contains(currentServer, StringComparer.OrdinalIgnoreCase))
        {
            quarantined.Add(currentServer);
        }

        var remainingReserves = new List<ProtonRouteMetadata>();
        ProtonRouteMetadata? selected = null;
        foreach (var candidate in manifest.Reserves)
        {
            var safePath = ProtonRoutePoolStore.SafeRoutePoolPath(_paths.ProtonRoutePoolDirectory, candidate.ConfFile);
            var usable = safePath is not null &&
                         File.Exists(safePath) &&
                         ProtonRoutePoolStore.IsCandidateUsable(candidate, now) &&
                         !quarantined.Contains(candidate.Server, StringComparer.OrdinalIgnoreCase);

            if (selected is null && usable)
            {
                selected = candidate with { ConfFile = safePath! };
            }
            else if (usable)
            {
                remainingReserves.Add(candidate);
            }
        }

        if (selected is null)
        {
            if (!manifest.RenewalUsed)
            {
                _logger.Warn("proton", "Sem reservas utilizáveis; renovando pool de rotas uma vez...");
                await EnsureReservePoolAsync(generation, settings, forceRenew: true, ct).ConfigureAwait(false);
            }
            else
            {
                NoticeRaised?.Invoke("A rota Proton atual falhou e as reservas do failover se esgotaram. Otimize uma nova rota.");
            }

            _tracker.Reset();
            return;
        }

        _logger.Warn("proton", $"Rota atual sem resposta; trocando automaticamente para reserva {selected.Server} (0 UAC)...");

        var importResult = await _configStore.ImportFromFileAsync(selected.ConfFile, resolveDns: false, ct).ConfigureAwait(false);
        if (!importResult.IsValid)
        {
            _logger.Warn("proton", $"Reserva {selected.Server} inválida: {importResult.Error}");
            _tracker.Reset();
            return;
        }

        var reload = await _tunnelController.ReloadActiveProfileAsync(ct).ConfigureAwait(false);
        if (!reload.Success)
        {
            _logger.Warn("proton", $"Falha ao recarregar rota reserva {selected.Server}: {reload.Message}");
            NoticeRaised?.Invoke($"Falha na troca automática de rota: {reload.Message}");
            _tracker.Reset();
            return;
        }

        _poolStore.Save(manifest with
        {
            Active = selected,
            Reserves = remainingReserves,
            Quarantined = quarantined
        });

        _tracker.Reset();
        RouteSwitched?.Invoke(selected);
        NoticeRaised?.Invoke($"Rota trocada automaticamente para {selected.Server} ({selected.Country}, {selected.PingMs} ms) sem novo UAC.");
    }

    private static bool IsAnyOfficialDiscordRunning()
    {
        foreach (var name in OfficialDiscordProcessNames)
        {
            try
            {
                var procs = Process.GetProcessesByName(name);
                var any = procs.Length > 0;
                foreach (var p in procs) p.Dispose();
                if (any) return true;
            }
            catch
            {
                // Ignore.
            }
        }

        return false;
    }

    public async ValueTask DisposeAsync()
    {
        Stop();
        if (_loopTask is not null)
        {
            try { await _loopTask.ConfigureAwait(false); } catch { }
        }
    }
}
