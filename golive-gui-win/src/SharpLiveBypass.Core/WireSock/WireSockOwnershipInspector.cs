using System.Management;
using System.Text;
using System.Text.RegularExpressions;

namespace SharpLiveBypass.Core.WireSock;

public sealed record WireSockServiceSnapshot(string Name, string State, string? Command, int ProcessId);
public sealed record WireSockProcessSnapshot(int ProcessId, string? CommandLine);
public sealed record WireSockSystemSnapshot(
    IReadOnlyList<WireSockServiceSnapshot> Services,
    IReadOnlyList<WireSockProcessSnapshot> Processes);

public sealed record WireSockOwnershipResult(
    bool IsActive,
    bool IsOwnedByApp,
    bool IsReliable,
    IReadOnlyList<string> ActiveServices,
    IReadOnlyList<int> ProcessIds,
    string? Reason);

/// <summary>
/// Strict fail-closed ownership inspection for WireSock services and processes.
/// Never claims ownership of an external or unknown WireSock instance (including an active
/// Electron GoLiveBypass session).
/// </summary>
public static partial class WireSockOwnershipInspector
{
    public static readonly string[] KnownServiceNames =
    [
        "wiresock-client-service",
        "wiresock-pro-client-service"
    ];

    private static readonly HashSet<string> ValidServiceStates = new(StringComparer.Ordinal)
    {
        "Missing", "Stopped", "Running", "Start Pending", "Stop Pending", "Paused", "Pause Pending", "Continue Pending"
    };

    [GeneratedRegex(@"\\+""", RegexOptions.Compiled)]
    private static partial Regex EscapedQuoteRegex();

    [GeneratedRegex(@"^--?config=", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex InlineConfigFlagRegex();

    [GeneratedRegex(@"^--?config$", RegexOptions.Compiled | RegexOptions.IgnoreCase)]
    private static partial Regex ConfigFlagRegex();

    public static string NormalizePath(string value) =>
        value.Replace('/', '\\').Trim().ToLowerInvariant();

    /// <summary>
    /// Extracts the exact -config / --config argument from a Windows command line.
    /// Fails closed (returns null) on escaped quotes, inline --config=, unbalanced quotes, or duplicate flags.
    /// </summary>
    public static string? ExtractConfigArgument(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine) || EscapedQuoteRegex().IsMatch(commandLine))
        {
            return null;
        }

        var tokens = new List<string>();
        var current = new StringBuilder();
        var quoted = false;
        var started = false;

        foreach (var ch in commandLine)
        {
            if (ch == '"')
            {
                quoted = !quoted;
                started = true;
            }
            else if (char.IsWhiteSpace(ch) && !quoted)
            {
                if (started)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                    started = false;
                }
            }
            else
            {
                current.Append(ch);
                started = true;
            }
        }

        if (quoted) return null;
        if (started) tokens.Add(current.ToString());

        var flagIndices = new List<int>();
        for (var i = 0; i < tokens.Count; i++)
        {
            if (InlineConfigFlagRegex().IsMatch(tokens[i])) return null;
            if (ConfigFlagRegex().IsMatch(tokens[i])) flagIndices.Add(i);
        }

        if (flagIndices.Count != 1 || flagIndices[0] + 1 >= tokens.Count)
        {
            return null;
        }

        return NormalizePath(tokens[flagIndices[0] + 1]);
    }

    public static WireSockOwnershipResult Evaluate(WireSockSystemSnapshot snapshot, string expectedConfigPath)
    {
        static WireSockOwnershipResult Unknown(string reason) =>
            new(false, false, false, Array.Empty<string>(), Array.Empty<int>(), reason);

        if (string.IsNullOrWhiteSpace(expectedConfigPath))
        {
            return Unknown("Caminho do perfil WireSock inválido.");
        }

        var servicesByName = snapshot.Services
            .GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        if (servicesByName.Count != KnownServiceNames.Length ||
            KnownServiceNames.Any(name => !servicesByName.ContainsKey(name)))
        {
            return Unknown("Consulta de serviços WireSock incompleta; estado desconhecido.");
        }

        var activeServices = new List<WireSockServiceSnapshot>();
        foreach (var service in snapshot.Services)
        {
            if (!ValidServiceStates.Contains(service.State))
            {
                return Unknown("Estado de serviço WireSock desconhecido.");
            }

            if (service.State is not ("Missing" or "Stopped"))
            {
                activeServices.Add(service);
            }
        }

        if (snapshot.Processes.Any(p => p.ProcessId <= 0))
        {
            return Unknown("PID inválido na inspeção de processos WireSock.");
        }

        var normalizedExpected = NormalizePath(expectedConfigPath);
        var ownServicePids = new HashSet<int>();
        var ownCount = 0;
        var externalCount = 0;

        foreach (var service in activeServices)
        {
            if (string.IsNullOrWhiteSpace(service.Command))
            {
                return Unknown("Configuração do serviço WireSock desconhecida.");
            }

            if (ExtractConfigArgument(service.Command) == normalizedExpected)
            {
                ownCount++;
                if (service.ProcessId > 0) ownServicePids.Add(service.ProcessId);
            }
            else
            {
                externalCount++;
            }
        }

        foreach (var process in snapshot.Processes)
        {
            if (!string.IsNullOrWhiteSpace(process.CommandLine))
            {
                if (ExtractConfigArgument(process.CommandLine) == normalizedExpected)
                {
                    ownCount++;
                }
                else
                {
                    externalCount++;
                }
            }
            else if (ownServicePids.Contains(process.ProcessId))
            {
                ownCount++;
            }
            else
            {
                return Unknown("Não foi possível confirmar o perfil do processo WireSock em execução (processo elevado ou protegido).");
            }
        }

        var active = activeServices.Count + snapshot.Processes.Count > 0;
        return new WireSockOwnershipResult(
            IsActive: active,
            IsOwnedByApp: active && externalCount == 0 && ownCount > 0,
            IsReliable: true,
            ActiveServices: activeServices.Select(s => s.Name).ToList(),
            ProcessIds: snapshot.Processes.Select(p => p.ProcessId).ToList(),
            Reason: externalCount > 0
                ? "WireSock externo ou misto detectado (ex.: GoLiveBypass original ou outro app). O SharpLiveBypass não irá interrompê-lo."
                : null);
    }

    /// <summary>
    /// Captures running WireSock services and processes directly via Windows WMI (in-process, no PowerShell).
    /// </summary>
    public static WireSockSystemSnapshot CaptureNativeSnapshot()
    {
        var services = new List<WireSockServiceSnapshot>();
        foreach (var serviceName in KnownServiceNames)
        {
            using var searcher = new ManagementObjectSearcher(
                $"SELECT Name, State, PathName, ProcessId FROM Win32_Service WHERE Name = '{serviceName}'");

            WireSockServiceSnapshot? found = null;
            foreach (ManagementObject obj in searcher.Get())
            {
                using (obj)
                {
                    var state = obj["State"]?.ToString() ?? "Unknown";
                    var pathName = obj["PathName"]?.ToString();
                    var pid = obj["ProcessId"] is uint u ? (int)u : 0;
                    found = new WireSockServiceSnapshot(serviceName, state, pathName, pid);
                    break;
                }
            }

            services.Add(found ?? new WireSockServiceSnapshot(serviceName, "Missing", null, 0));
        }

        var processes = new List<WireSockProcessSnapshot>();
        using (var procSearcher = new ManagementObjectSearcher(
            "SELECT ProcessId, CommandLine FROM Win32_Process WHERE Name = 'wiresock-client.exe'"))
        {
            foreach (ManagementObject obj in procSearcher.Get())
            {
                using (obj)
                {
                    var pid = obj["ProcessId"] is uint u ? (int)u : 0;
                    var cmdLine = obj["CommandLine"]?.ToString();
                    processes.Add(new WireSockProcessSnapshot(pid, cmdLine));
                }
            }
        }

        return new WireSockSystemSnapshot(services, processes);
    }
}
