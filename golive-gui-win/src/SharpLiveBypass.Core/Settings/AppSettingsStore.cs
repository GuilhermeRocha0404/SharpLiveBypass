using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SharpLiveBypass.Core.Logging;

namespace SharpLiveBypass.Core.Settings;

/// <summary>
/// Atomic JSON settings store for SharpLiveBypass. Falls back safely to defaults on corruption.
/// </summary>
public sealed class AppSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) }
    };

    private readonly AppPaths _paths;
    private readonly AppLogger? _logger;
    private readonly Lock _lock = new();

    public AppSettingsStore(AppPaths paths, AppLogger? logger = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger;
    }

    public AppSettings Load()
    {
        lock (_lock)
        {
            if (!File.Exists(_paths.SettingsPath))
            {
                return new AppSettings();
            }

            try
            {
                var json = File.ReadAllText(_paths.SettingsPath, Encoding.UTF8);
                var parsed = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                return Normalize(parsed);
            }
            catch (Exception ex)
            {
                _logger?.Warn("settings", $"Arquivo settings.json inválido ou corrompido; usando padrões ({ex.Message}).");
                return new AppSettings();
            }
        }
    }

    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        lock (_lock)
        {
            var normalized = Normalize(settings);
            Directory.CreateDirectory(_paths.DataDirectory);
            var tempPath = $"{_paths.SettingsPath}.{Guid.NewGuid():N}.tmp";
            var json = JsonSerializer.Serialize(normalized, JsonOptions);
            var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

            try
            {
                File.WriteAllText(tempPath, json, utf8NoBom);
                File.Move(tempPath, _paths.SettingsPath, overwrite: true);
            }
            finally
            {
                try
                {
                    if (File.Exists(tempPath)) File.Delete(tempPath);
                }
                catch
                {
                    // Ignore temp cleanup failure.
                }
            }
        }
    }

    private static AppSettings Normalize(AppSettings? raw)
    {
        if (raw is null)
        {
            return new AppSettings();
        }

        return raw with
        {
            SchemaVersion = 1,
            ProtonUsername = (raw.ProtonUsername ?? string.Empty).Trim(),
            ProtonCountry = (raw.ProtonCountry ?? string.Empty).Trim().ToUpperInvariant()
        };
    }
}
