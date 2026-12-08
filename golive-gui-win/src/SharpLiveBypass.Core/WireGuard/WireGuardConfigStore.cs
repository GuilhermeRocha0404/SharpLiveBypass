using System.Text;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.WireGuard;

public sealed record StoredConfigSummary(
    bool Exists,
    string? Endpoint = null,
    string? InterfaceAddress = null,
    string? Fingerprint = null,
    string? Error = null);

/// <summary>
/// Manages SharpLiveBypass's isolated wireguard.conf file and read-only import
/// from an existing Electron GoLiveBypass installation or user-provided file/text.
/// </summary>
public sealed class WireGuardConfigStore
{
    private readonly AppPaths _paths;
    private readonly AppLogger? _logger;
    private readonly IDnsResolver? _dnsResolver;

    public WireGuardConfigStore(AppPaths paths, AppLogger? logger = null, IDnsResolver? dnsResolver = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger;
        _dnsResolver = dnsResolver;
    }

    public bool HasConfiguredProfile() => File.Exists(_paths.WireGuardConfigPath);

    public bool CanImportFromLegacyGoLiveBypass() => File.Exists(_paths.LegacyGoLiveBypassConfigPath);

    public async Task<StoredConfigSummary> InspectCurrentAsync(bool resolveDns = false, CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_paths.WireGuardConfigPath))
        {
            return new StoredConfigSummary(false);
        }

        var content = await File.ReadAllTextAsync(_paths.WireGuardConfigPath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        RegisterPrivateKeySecret(content);

        var validation = await WireGuardConfigValidator.ValidateAsync(content, resolveDns, _dnsResolver, cancellationToken).ConfigureAwait(false);
        return new StoredConfigSummary(
            Exists: true,
            Endpoint: validation.Endpoint,
            InterfaceAddress: validation.InterfaceAddress,
            Fingerprint: WireSockConfigBuilder.ComputeShortFingerprint(content),
            Error: validation.IsValid ? null : validation.Error);
    }

    public async Task<WireGuardValidationResult> ImportFromLegacyGoLiveBypassAsync(
        bool resolveDns = false,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(_paths.LegacyGoLiveBypassConfigPath))
        {
            return new WireGuardValidationResult(false, "Nenhum wireguard.conf do GoLiveBypass original foi encontrado neste PC.");
        }

        var content = await File.ReadAllTextAsync(_paths.LegacyGoLiveBypassConfigPath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        var result = await SaveValidatedAsync(content, resolveDns, cancellationToken).ConfigureAwait(false);
        if (result.IsValid)
        {
            _logger?.Info("config", $"Perfil WireGuard importado (cópia isolada) do GoLiveBypass original. Endpoint={result.Endpoint}");
        }

        return result;
    }

    public async Task<WireGuardValidationResult> ImportFromFileAsync(
        string sourceFilePath,
        bool resolveDns = true,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sourceFilePath) || !File.Exists(sourceFilePath))
        {
            return new WireGuardValidationResult(false, "Arquivo .conf não encontrado.");
        }

        var content = await File.ReadAllTextAsync(sourceFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        var result = await SaveValidatedAsync(content, resolveDns, cancellationToken).ConfigureAwait(false);
        if (result.IsValid)
        {
            _logger?.Info("config", $"Perfil WireGuard importado de arquivo. Endpoint={result.Endpoint}");
        }

        return result;
    }

    public async Task<WireGuardValidationResult> SaveValidatedAsync(
        string content,
        bool resolveDns = true,
        CancellationToken cancellationToken = default)
    {
        RegisterPrivateKeySecret(content);

        var validation = await WireGuardConfigValidator.ValidateAsync(content, resolveDns, _dnsResolver, cancellationToken).ConfigureAwait(false);
        if (!validation.IsValid)
        {
            return validation;
        }

        Directory.CreateDirectory(_paths.DataDirectory);
        var tempPath = _paths.WireGuardConfigPath + ".tmp";
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        await File.WriteAllTextAsync(tempPath, content, utf8NoBom, cancellationToken).ConfigureAwait(false);
        File.Move(tempPath, _paths.WireGuardConfigPath, overwrite: true);

        return validation;
    }

    private void RegisterPrivateKeySecret(string content)
    {
        if (_logger is null)
        {
            return;
        }

        var parsed = WireGuardConfigValidator.Parse(content);
        _logger.RegisterSecret(parsed.PrivateKey);
    }
}
