using System.Reflection;
using Microsoft.Win32;
using Vaultee.BrowserProtocol;

namespace Vaultee.Services;

// Central machine-policy and build-identity gate for browser integration.
// Restrictive machine policy always wins over the per-user opt-in setting.
// Never enable integration just because a native host registration exists.
internal static class BrowserIntegrationPolicy
{
    private const string PolicyKey = @"Software\Policies\Vaultee";

    // Production store extension IDs, baked in at release time (Phase 4).
    // Empty until then, which fail-closes normal integration. Development
    // IDs never appear here; see BrowserPairingForm.DevelopmentIds.
    internal static readonly IReadOnlySet<string> ProductionIds = typeof(BrowserIntegrationPolicy).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Where(item => item.Key is "BrowserProductionChromeId" or "BrowserProductionEdgeId")
        .Select(item => item.Value)
        .OfType<string>()
        .Where(value => value.Length == 32 && value.All(ch => ch is >= 'a' and <= 'p'))
        .ToHashSet(StringComparer.Ordinal);

    internal static string? MetadataId(string key) => typeof(BrowserIntegrationPolicy).Assembly
        .GetCustomAttributes<AssemblyMetadataAttribute>()
        .Where(item => item.Key == key)
        .Select(item => item.Value)
        .OfType<string>()
        .FirstOrDefault(value => value.Length == 32 && value.All(ch => ch is >= 'a' and <= 'p'));

    internal static string? ProductionChromeId => MetadataId("BrowserProductionChromeId");
    internal static string? ProductionEdgeId => MetadataId("BrowserProductionEdgeId");
    internal static string? DevelopmentChromeId => MetadataId("BrowserDevelopmentChromeId");
    internal static string? DevelopmentEdgeId => MetadataId("BrowserDevelopmentEdgeId");

    internal static bool IsDisabledByMachinePolicy => ReadPolicy("DisableBrowserIntegration", defaultDisabled: false);

    // Absent policy means hardware required (fail closed). IT may explicitly
    // set RequireHardwareBrowserIdentity=0 for test machines; the UI must then
    // label the software channel identity explicitly. This never authorizes
    // software vault keys.
    internal static bool IsHardwareIdentityRequired => ReadPolicy("RequireHardwareBrowserIdentity", defaultDisabled: true);

    internal static bool IsEffectivelyEnabled(bool userOptIn) =>
        userOptIn && !IsDisabledByMachinePolicy && WindowsStatusPipe.IsUnelevatedInteractive();

    internal static void RequireAllowed()
    {
        if (!WindowsStatusPipe.IsUnelevatedInteractive())
            throw new InvalidOperationException("Browser integration requires an unelevated interactive Windows session.");
        if (IsDisabledByMachinePolicy)
            throw new InvalidOperationException("Browser integration is disabled by machine policy.");
    }

    internal static void RequireEnabled(bool userOptIn)
    {
        RequireAllowed();
        if (!userOptIn)
            throw new InvalidOperationException("Browser integration is not enabled in Settings.");
    }

    // Descriptive status only, never browser attestation. Distinguishes host
    // registration (a registry value pointing at an existing manifest file)
    // from extension installation, pairing, and live connections.
    internal static (bool Registered, string? ManifestPath) HostRegistration(bool development)
    {
        string host = development ? "com.vaultee.browser_dev" : "com.vaultee.browser";
        foreach (string vendor in new[] { @"Software\Google\Chrome", @"Software\Microsoft\Edge" })
        {
            using var key = Registry.CurrentUser.OpenSubKey($@"{vendor}\NativeMessagingHosts\{host}");
            string? path = key?.GetValue(null) as string;
            if (path is { Length: > 0 } && File.Exists(path))
                return (true, path);
        }
        return (false, null);
    }

    private static bool ReadPolicy(string name, bool defaultDisabled)
    {
        try
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = machine.OpenSubKey(PolicyKey);
            object? value = policy?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return value switch
            {
                null => defaultDisabled,
                int i => i != 0,
                _ => defaultDisabled,
            };
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Unreadable machine policy fails closed for the disable switch,
            // open for the software opt-out (hardware stays required).
            return name == "DisableBrowserIntegration" || name == "RequireHardwareBrowserIdentity";
        }
    }
}
