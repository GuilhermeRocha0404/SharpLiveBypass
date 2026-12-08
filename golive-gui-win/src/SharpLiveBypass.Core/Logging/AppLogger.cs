using System.Collections.Concurrent;
using System.Text;
using SharpLiveBypass.Core.Security;

namespace SharpLiveBypass.Core.Logging;

public sealed record LogEntry(
    DateTimeOffset Timestamp,
    string Level,
    string Category,
    string Message);

/// <summary>
/// Thread-safe file and in-memory ring-buffer logger that automatically redacts
/// secrets before persisting or broadcasting entries to the UI.
/// </summary>
public sealed class AppLogger
{
    private const long MaxLogFileBytes = 5 * 1024 * 1024;
    private const int MaxInMemoryEntries = 400;

    private readonly string _logFilePath;
    private readonly Lock _fileLock = new();
    private readonly ConcurrentQueue<LogEntry> _recent = new();
    private readonly ConcurrentDictionary<string, byte> _knownSecrets = new(StringComparer.Ordinal);

    public event Action<LogEntry>? EntryLogged;

    public string LogFilePath => _logFilePath;

    public AppLogger(string logsDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(logsDirectory);
        Directory.CreateDirectory(logsDirectory);
        _logFilePath = Path.Combine(logsDirectory, "gui.log");
    }

    public void RegisterSecret(string? secret)
    {
        if (!string.IsNullOrWhiteSpace(secret) && secret.Length >= 3)
        {
            _knownSecrets.TryAdd(secret, 0);
        }
    }

    public IReadOnlyList<LogEntry> GetRecentEntries() => _recent.ToArray();

    public void Info(string category, string message) => Write("INFO", category, message);
    public void Warn(string category, string message) => Write("WARN", category, message);
    public void Error(string category, string message) => Write("ERROR", category, message);

    private void Write(string level, string category, string message)
    {
        var safeCategory = string.IsNullOrWhiteSpace(category) ? "app" : category.Trim();
        var safeMessage = SecretRedactor.Redact(message ?? string.Empty, _knownSecrets.Keys)
            .Replace("\r\n", " ")
            .Replace('\n', ' ')
            .Replace('\r', ' ');

        var entry = new LogEntry(DateTimeOffset.Now, level, safeCategory, safeMessage);
        _recent.Enqueue(entry);
        while (_recent.Count > MaxInMemoryEntries && _recent.TryDequeue(out _))
        {
        }

        var line = $"{entry.Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{entry.Level}] [{entry.Category}] {entry.Message}{Environment.NewLine}";

        lock (_fileLock)
        {
            try
            {
                RotateIfNeeded();
                File.AppendAllText(_logFilePath, line, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch
            {
                // Logging must never crash the application.
            }
        }

        EntryLogged?.Invoke(entry);
    }

    private void RotateIfNeeded()
    {
        if (!File.Exists(_logFilePath))
        {
            return;
        }

        var info = new FileInfo(_logFilePath);
        if (info.Length < MaxLogFileBytes)
        {
            return;
        }

        var backupPath = _logFilePath + ".old";
        File.Move(_logFilePath, backupPath, overwrite: true);
    }
}
