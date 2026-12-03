using System.Text.Json;

namespace Vaultee.Core.Storage;
public sealed class AppSettings
{
    public string? EncThumbprint { get; set; }
    public string? SignThumbprint { get; set; }
    public string? RecoveryThumbprint { get; set; }
    public bool LaunchAtLogin { get; set; }
    public int DefaultPasswordLength { get; set; } = 24;
    public int PinCacheMinutes { get; set; } = 10;

    public int IdleLockMinutes { get; set; } = 5;
    public int PasswordMaxAgeDays { get; set; } = 30;
    public int PasswordRevealSeconds { get; set; } = 15;
    // Optional local browser integration. Default off; restrictive machine
    // policy always wins (see BrowserIntegrationPolicy).
    public bool BrowserIntegrationEnabled { get; set; }
    public int EffectiveIdleLockMinutes() => Math.Clamp(IdleLockMinutes, 1, 120);

    public int EffectivePinCacheMinutes() => Math.Clamp(PinCacheMinutes, 0, 120);
    public int EffectivePasswordMaxAgeDays() => Math.Clamp(PasswordMaxAgeDays, 1, 3650);
    public int EffectivePasswordRevealSeconds() => Math.Clamp(PasswordRevealSeconds, 1, 300);
    public static string DefaultDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Vaultee");

    public static AppSettings Load(string path) => File.Exists(path) ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? throw new InvalidDataException("Invalid preferences.") : new();
    public void Save(string path) => LocalVaultStore.Publish(path, JsonSerializer.SerializeToUtf8Bytes(this));
}
