using System.Net;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.WireGuard;

public interface IDnsResolver
{
    Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default);
}

public sealed class SystemDnsResolver : IDnsResolver
{
    public Task<IPAddress[]> ResolveHostAddressesAsync(string host, CancellationToken cancellationToken = default) =>
        Dns.GetHostAddressesAsync(host, cancellationToken);
}

public sealed class ParsedWireGuardConfig
{
    public Dictionary<string, string> InterfaceValues { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, string> PeerValues { get; } = new(StringComparer.OrdinalIgnoreCase);

    public string? PrivateKey => InterfaceValues.GetValueOrDefault("PrivateKey");
    public string? Address => InterfaceValues.GetValueOrDefault("Address");
    public string? Dns => InterfaceValues.GetValueOrDefault("DNS");

    public string? PublicKey => PeerValues.GetValueOrDefault("PublicKey");
    public string? Endpoint => PeerValues.GetValueOrDefault("Endpoint");
    public string? AllowedIPs => PeerValues.GetValueOrDefault("AllowedIPs");
    public string? PersistentKeepalive => PeerValues.GetValueOrDefault("PersistentKeepalive");
}

public sealed record WireGuardValidationResult(
    bool IsValid,
    string? Error = null,
    string? InterfaceAddress = null,
    string? Endpoint = null,
    string? ResolvedIp = null,
    string? Dns = null);

public static partial class WireGuardConfigValidator
{
    [GeneratedRegex(@"^[A-Za-z0-9+/]{43}=$", RegexOptions.Compiled)]
    private static partial Regex Base64WireGuardKeyRegex();

    public static bool IsValidKey(string? key)
    {
        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        var trimmed = key.Trim();
        if (trimmed.Length != 44 || !Base64WireGuardKeyRegex().IsMatch(trimmed))
        {
            return false;
        }

        Span<byte> decoded = stackalloc byte[32];
        return Convert.TryFromBase64String(trimmed, decoded, out var bytesWritten) && bytesWritten == 32;
    }

    public static ParsedWireGuardConfig Parse(string content)
    {
        var result = new ParsedWireGuardConfig();
        if (string.IsNullOrWhiteSpace(content))
        {
            return result;
        }

        var currentSection = string.Empty;
        var seenPeer = false;

        foreach (var rawLine in content.Split(["\r\n", "\n"], StringSplitOptions.None))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var section = line[1..^1].Trim().ToLowerInvariant();
                if (section == "peer")
                {
                    if (seenPeer)
                    {
                        currentSection = "peer-extra";
                        continue;
                    }

                    seenPeer = true;
                }

                currentSection = section;
                continue;
            }

            var eqIndex = line.IndexOf('=');
            if (eqIndex <= 0)
            {
                continue;
            }

            var key = line[..eqIndex].Trim();
            var value = line[(eqIndex + 1)..].Trim();

            if (currentSection == "interface")
            {
                result.InterfaceValues[key] = value;
            }
            else if (currentSection == "peer")
            {
                result.PeerValues[key] = value;
            }
        }

        return result;
    }

    public static async Task<WireGuardValidationResult> ValidateAsync(
        string content,
        bool resolveDns = true,
        IDnsResolver? dnsResolver = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return new WireGuardValidationResult(false, "Arquivo de configuração está vazio.");
        }

        var parsed = Parse(content);

        if (string.IsNullOrWhiteSpace(parsed.PrivateKey) && string.IsNullOrWhiteSpace(parsed.Address))
        {
            return new WireGuardValidationResult(false, "Falta a seção [Interface] no arquivo de configuração.");
        }

        if (string.IsNullOrWhiteSpace(parsed.PrivateKey))
        {
            return new WireGuardValidationResult(false, "Chave privada (PrivateKey) ausente na seção [Interface].");
        }

        if (!IsValidKey(parsed.PrivateKey))
        {
            return new WireGuardValidationResult(false, "Chave privada (PrivateKey) inválida. Deve ser uma chave Base64 de 32 bytes (44 caracteres).");
        }

        if (string.IsNullOrWhiteSpace(parsed.Address))
        {
            return new WireGuardValidationResult(false, "Endereço IP (Address) ausente na seção [Interface].");
        }

        if (string.IsNullOrWhiteSpace(parsed.PublicKey) && string.IsNullOrWhiteSpace(parsed.Endpoint))
        {
            return new WireGuardValidationResult(false, "Falta a seção [Peer] no arquivo de configuração.");
        }

        if (string.IsNullOrWhiteSpace(parsed.PublicKey))
        {
            return new WireGuardValidationResult(false, "Chave pública do servidor (PublicKey) ausente na seção [Peer].");
        }

        if (!IsValidKey(parsed.PublicKey))
        {
            return new WireGuardValidationResult(false, "Chave pública do servidor (PublicKey) inválida. Deve ser uma chave Base64 de 32 bytes (44 caracteres).");
        }

        if (string.IsNullOrWhiteSpace(parsed.Endpoint))
        {
            return new WireGuardValidationResult(false, "Endereço do servidor (Endpoint) ausente na seção [Peer].");
        }

        if (!TryParseEndpoint(parsed.Endpoint, out var host, out var port, out var endpointError))
        {
            return new WireGuardValidationResult(false, endpointError);
        }

        var resolvedIp = host;
        var isDirectIp = IPAddress.TryParse(host, out _);
        if (!isDirectIp && resolveDns)
        {
            try
            {
                var resolver = dnsResolver ?? new SystemDnsResolver();
                var addresses = await resolver.ResolveHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
                if (addresses.Length == 0)
                {
                    return new WireGuardValidationResult(false, $"Não foi possível resolver o domínio do Endpoint \"{host}\" via DNS.");
                }

                resolvedIp = addresses[0].ToString();
            }
            catch
            {
                return new WireGuardValidationResult(false, $"Não foi possível resolver o domínio do Endpoint \"{host}\" via DNS.");
            }
        }

        var formattedEndpoint = host.Contains(':') ? $"[{host}]:{port}" : $"{host}:{port}";
        return new WireGuardValidationResult(
            IsValid: true,
            InterfaceAddress: parsed.Address,
            Endpoint: formattedEndpoint,
            ResolvedIp: resolvedIp,
            Dns: parsed.Dns);
    }

    private static bool TryParseEndpoint(string endpoint, out string host, out int port, out string? error)
    {
        host = string.Empty;
        port = 0;
        error = null;

        string portText;
        if (endpoint.StartsWith('['))
        {
            var closeBracket = endpoint.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 1 >= endpoint.Length || endpoint[closeBracket + 1] != ':')
            {
                error = "Formato de Endpoint IPv6 inválido. Use [ipv6]:porta.";
                return false;
            }

            host = endpoint[1..closeBracket].Trim();
            portText = endpoint[(closeBracket + 2)..].Trim();
        }
        else
        {
            var parts = endpoint.Split(':');
            if (parts.Length != 2 || string.IsNullOrWhiteSpace(parts[0]))
            {
                error = "Formato de Endpoint inválido. Deve ser host:porta ou ip:porta.";
                return false;
            }

            host = parts[0].Trim();
            portText = parts[1].Trim();
        }

        if (!int.TryParse(portText, out port) || port <= 0 || port > 65535)
        {
            error = $"Porta do Endpoint inválida: \"{portText}\". Deve estar entre 1 e 65535.";
            return false;
        }

        return true;
    }
}
